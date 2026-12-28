
"""Mitigation verification for IR-NwIDF.

Checks simulated firewall decisions.
Does not generate or inspect real network traffic.
"""


class FirewallVerifier:

    def __init__(self, enforcer):
        self.enforcer = enforcer

    def is_blocked(self, source_ip):
        """Check whether an IP has an active simulated block."""

        return self.enforcer.is_ip_blocked(source_ip)

    def verify_mitigation(self, attacker_ip, legitimate_ip):
        """Verify attacker blocking and legitimate-IP allowance."""

        attacker_blocked = self.is_blocked(attacker_ip)
        legitimate_allowed = not self.is_blocked(legitimate_ip)

        return {
            "attacker_ip": attacker_ip,
            "attacker_blocked": attacker_blocked,
            "legitimate_ip": legitimate_ip,
            "legitimate_allowed": legitimate_allowed,
            "verification_passed": (
                attacker_blocked and legitimate_allowed
            ),
            "mode": self.enforcer.mode,
        }
