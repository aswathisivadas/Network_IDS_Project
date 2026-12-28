
"""Rollback support for IR-NwIDF firewall rules.

Currently supports simulation mode only.
"""

from datetime import datetime, timezone


class FirewallRollback:

    def __init__(self, enforcer):
        self.enforcer = enforcer

    def rollback_rule(self, rule_id):
        """Deactivate a previously applied simulated firewall rule."""

        # Expire outdated rules before attempting rollback.
        self.enforcer.expire_rules()

        rule = self.enforcer.active_rules.get(rule_id)

        if rule is None:
            return {
                "success": False,
                "message": "Firewall rule not found."
            }

        if rule["status"] != "active":
            return {
                "success": False,
                "message": "Rule is not active."
            }

        rule["status"] = "rolled_back"
        rule["rolled_back_at"] = datetime.now(
            timezone.utc
        ).isoformat()

        print(
            f"[FIREWALL ROLLBACK] "
            f"Removed simulated block for {rule['source_ip']}"
        )

        return {
            "success": True,
            "rule_id": rule_id,
            "source_ip": rule["source_ip"],
            "status": rule["status"]
        }

    def rollback_incident(self, incident_id):
        """Rollback all active simulated rules for an incident."""

        self.enforcer.expire_rules()

        results = []

        for rule_id, rule in list(
            self.enforcer.active_rules.items()
        ):
            if (
                rule["incident_id"] == str(incident_id)
                and rule["status"] == "active"
            ):
                results.append(
                    self.rollback_rule(rule_id)
                )

        return results
