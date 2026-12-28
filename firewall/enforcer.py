
"""Safe firewall enforcement module for IR-NwIDF.

Supports simulation mode only.

Features:
- Validate attacker IP addresses.
- Create simulated firewall block rules.
- Prevent duplicate active rules.
- Automatically expire temporary rules.
- Track active and expired rules.
- Check whether an IP is blocked.
"""

import ipaddress
import math
import uuid

from datetime import datetime, timezone


class FirewallEnforcer:

    def __init__(self, mode="simulation", rule_duration_seconds=300):
        """Initialize the firewall enforcer."""

        if mode != "simulation":
            raise ValueError(
                "Only simulation mode is currently supported."
            )

        self._validate_duration(rule_duration_seconds)

        self.mode = mode
        self.rule_duration_seconds = rule_duration_seconds

        # Stores all simulated firewall rules.
        self.active_rules = {}

    @staticmethod
    def _validate_duration(duration):
        """Ensure rule duration is a positive finite number."""

        if (
            isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(duration)
            or duration <= 0
        ):
            raise ValueError(
                "Rule duration must be a positive finite number."
            )

    @staticmethod
    def _validate_ip(source_ip):
        """Validate an IP address before creating a block rule."""

        try:
            address = ipaddress.ip_address(str(source_ip))
        except ValueError:
            raise ValueError(
                f"Invalid source IP address: {source_ip}"
            )

        if (
            address.is_loopback
            or address.is_multicast
            or address.is_unspecified
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError(
                f"Unsafe source IP address for blocking: {source_ip}"
            )

        return str(address)

    def apply_block(
        self,
        source_ip,
        incident_id,
        reason="Detected attack",
        duration_seconds=None
    ):
        """Create a temporary simulated firewall block."""

        source_ip = self._validate_ip(source_ip)

        if not incident_id or not str(incident_id).strip():
            raise ValueError("A valid incident ID is required.")

        duration = (
            self.rule_duration_seconds
            if duration_seconds is None
            else duration_seconds
        )

        self._validate_duration(duration)

        # Expire old rules before checking for duplicates.
        self.expire_rules()

        incident_id = str(incident_id)

        # Avoid duplicate active rules for the same incident and IP.
        for rule in self.active_rules.values():
            if (
                rule["source_ip"] == source_ip
                and rule["incident_id"] == incident_id
                and rule["status"] == "active"
            ):
                return rule

        now = datetime.now(timezone.utc)

        expires_at = datetime.fromtimestamp(
            now.timestamp() + duration,
            timezone.utc
        )

        rule_id = str(uuid.uuid4())

        rule = {
            "rule_id": rule_id,
            "incident_id": incident_id,
            "source_ip": source_ip,
            "action": "BLOCK",
            "reason": str(reason),
            "mode": self.mode,
            "status": "active",
            "duration_seconds": duration,
            "created_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        }

        self.active_rules[rule_id] = rule

        print(
            f"[FIREWALL SIMULATION] "
            f"Would block {source_ip} "
            f"for incident {incident_id}"
        )

        print(
            f"[FIREWALL SIMULATION] "
            f"Rule expires after {duration} seconds."
        )

        return rule

    def expire_rules(self, now=None):
        """Automatically expire rules whose duration has elapsed.

        Args:
            now: Optional timezone-aware datetime for testing.

        Returns:
            List of expired rule IDs.
        """

        current_time = now or datetime.now(timezone.utc)

        if current_time.tzinfo is None:
            current_time = current_time.replace(
                tzinfo=timezone.utc
            )

        expired_rule_ids = []

        for rule_id, rule in self.active_rules.items():

            if rule["status"] != "active":
                continue

            expiry_time = datetime.fromisoformat(
                rule["expires_at"]
            )

            if current_time >= expiry_time:

                rule["status"] = "expired"

                rule["expired_at"] = current_time.isoformat()

                expired_rule_ids.append(rule_id)

                print(
                    f"[FIREWALL EXPIRY] "
                    f"Temporary block expired for "
                    f"{rule['source_ip']}"
                )

        return expired_rule_ids

    def get_active_rules(self):
        """Return only rules that are still active."""

        self.expire_rules()

        return [
            rule
            for rule in self.active_rules.values()
            if rule["status"] == "active"
        ]

    def is_ip_blocked(self, source_ip):
        """Check whether an IP has an active simulated block."""

        source_ip = self._validate_ip(source_ip)

        self.expire_rules()

        return any(
            rule["source_ip"] == source_ip
            and rule["status"] == "active"
            for rule in self.active_rules.values()
        )
