
import ipaddress
import os

from mitigation.decision_schema import MitigationAction


class SecurityPolicyValidator:
    """
    Validates AI mitigation recommendations against
    security policies before further processing.
    """

    DISRUPTIVE_ACTIONS = {
        MitigationAction.BLOCK_SOURCE.value,
        MitigationAction.RATE_LIMIT.value,
        MitigationAction.ISOLATE_HOST.value,
    }

    SUPPORTED_ACTIONS = {
        action.value for action in MitigationAction
    }

    def __init__(self, protected_ips=None, permitted_actions=None):

        # 1. Load and validate protected IP addresses
        configured_ips = os.getenv("AI_PROTECTED_IPS", "")

        all_protected_ips = list(protected_ips or [])
        all_protected_ips.extend(configured_ips.split(","))

        self.protected_ips = set()

        for ip in all_protected_ips:
            ip = str(ip).strip()

            if ip:
                try:
                    normalized_ip = str(ipaddress.ip_address(ip))
                    self.protected_ips.add(normalized_ip)

                except ValueError:
                    raise ValueError(
                        f"Invalid protected IP configuration: {ip}"
                    )

        # 2. Load permitted mitigation actions
        configured_actions = os.getenv("AI_PERMITTED_ACTIONS")

        if permitted_actions is not None:
            allowed_actions = set(permitted_actions)

        elif configured_actions is not None:
            allowed_actions = {
                action.strip()
                for action in configured_actions.split(",")
                if action.strip()
            }

        else:
            # Backward-compatible default:
            # Allow all supported actions.
            allowed_actions = self.SUPPORTED_ACTIONS.copy()

        if not allowed_actions:
            raise ValueError(
                "Permitted action list cannot be empty"
            )

        unsupported = allowed_actions - self.SUPPORTED_ACTIONS

        if unsupported:
            raise ValueError(
                f"Unknown permitted actions: {sorted(unsupported)}"
            )

        self.permitted_actions = allowed_actions

    def validate(self, context, result):

        errors = []

        # 3. Validate input format
        if not isinstance(context, dict) or not isinstance(result, dict):
            return self._rejected(
                "Invalid context or result format"
            )

        decision = result.get("decision")

        if not isinstance(decision, dict):
            return self._rejected(
                "Missing or invalid decision"
            )

        action = decision.get("action")
        target_ip = decision.get("target_ip")
        duration = decision.get("duration_seconds", 0)

        incident = context.get("incident", {})

        if not isinstance(incident, dict):
            incident = {}

        source_ip = incident.get("source_ip")

        # 4. Validate supported mitigation action
        if (
            not isinstance(action, str)
            or action not in self.SUPPORTED_ACTIONS
        ):
            errors.append(
                "Unsupported mitigation action"
            )

        # 5. Validate permitted mitigation action
        if (
            isinstance(action, str)
            and action in self.SUPPORTED_ACTIONS
        ):
            if action not in self.permitted_actions:
                errors.append(
                    "Mitigation action is not permitted by policy"
                )

        is_disruptive = (
            isinstance(action, str)
            and action in self.DISRUPTIVE_ACTIONS
        )

        # 6. Validate disruptive action target
        normalized_target = None
        normalized_source = None

        if is_disruptive:

            try:
                normalized_target = str(
                    ipaddress.ip_address(target_ip)
                )

            except (ValueError, TypeError):
                errors.append(
                    "Invalid or missing target IP"
                )

            try:
                normalized_source = str(
                    ipaddress.ip_address(source_ip)
                )

            except (ValueError, TypeError):
                errors.append(
                    "Invalid incident source IP"
                )

            # Target must match the incident source
            if normalized_target and normalized_source:
                if normalized_target != normalized_source:
                    errors.append(
                        "Disruptive action must target the incident source"
                    )

            # 7. Protected-host whitelist validation
            if (
                normalized_target
                and normalized_target in self.protected_ips
            ):
                errors.append(
                    "Target IP belongs to the protected IP list"
                )

            # 8. Validate disruptive action duration
            if (
                not isinstance(duration, int)
                or isinstance(duration, bool)
                or not 1 <= duration <= 3600
            ):
                errors.append(
                    "Invalid mitigation duration"
                )

        # 9. Validate independent behavioural evidence
        detection = context.get("detection", {})

        if not isinstance(detection, dict):
            detection = {}

        behavioural_evidence = detection.get(
            "behavioural_evidence", {}
        )

        if action != MitigationAction.MANUAL_REVIEW.value:
            if (
                not isinstance(behavioural_evidence, dict)
                or not behavioural_evidence
            ):
                errors.append(
                    "Independent behavioural evidence is unavailable"
                )

        # 10. Validate manual review flag
        requires_manual_review = decision.get(
            "requires_manual_review", True
        )

        if not isinstance(requires_manual_review, bool):
            errors.append(
                "Invalid manual review flag"
            )

        # 11. Determine policy status
        if errors:
            status = "Rejected"

        elif (
            action == MitigationAction.MANUAL_REVIEW.value
            or is_disruptive
            or requires_manual_review
        ):
            status = "PendingReview"

        else:
            status = "Approved"

        return {
            "policy_status": status,
            "policy_errors": errors,
            "requires_manual_approval": status == "PendingReview",
        }

    @staticmethod
    def _rejected(error):
        """
        Return a rejected result when input validation fails.
        """

        return {
            "policy_status": "Rejected",
            "policy_errors": [error],
            "requires_manual_approval": False,
        }
