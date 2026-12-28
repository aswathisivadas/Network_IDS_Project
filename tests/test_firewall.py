
import unittest
from datetime import datetime, timezone, timedelta

from firewall.enforcer import FirewallEnforcer
from firewall.rollback import FirewallRollback
from firewall.verifier import FirewallVerifier


class TestFirewallSystem(unittest.TestCase):

    def setUp(self):
        self.enforcer = FirewallEnforcer()
        self.rollback = FirewallRollback(self.enforcer)
        self.verifier = FirewallVerifier(self.enforcer)

    def test_block_and_verify(self):
        rule = self.enforcer.apply_block(
            "192.168.10.10",
            "TEST-001",
            "Port Scan"
        )

        result = self.verifier.verify_mitigation(
            "192.168.10.10",
            "192.168.10.11"
        )

        self.assertEqual(rule["status"], "active")
        self.assertTrue(result["attacker_blocked"])
        self.assertTrue(result["legitimate_allowed"])
        self.assertTrue(result["verification_passed"])

    def test_rollback(self):
        rule = self.enforcer.apply_block(
            "192.168.10.10",
            "TEST-002"
        )

        result = self.rollback.rollback_rule(rule["rule_id"])

        self.assertTrue(result["success"])
        self.assertEqual(rule["status"], "rolled_back")
        self.assertEqual(len(self.enforcer.get_active_rules()), 0)

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            self.enforcer.apply_block(
                "invalid-ip",
                "TEST-003"
            )

    def test_simulation_only(self):
        with self.assertRaises(ValueError):
            FirewallEnforcer(mode="production")

    def test_automatic_expiry(self):
        rule = self.enforcer.apply_block(
            "192.168.10.10",
            "TEST-004",
            duration_seconds=10
        )

        future_time = (
            datetime.now(timezone.utc) + timedelta(seconds=11)
        )

        self.enforcer.expire_rules(now=future_time)

        self.assertEqual(rule["status"], "expired")
        self.assertFalse(
            self.enforcer.is_ip_blocked("192.168.10.10")
        )

    def test_rollback_after_expiry(self):
        rule = self.enforcer.apply_block(
            "192.168.10.10",
            "TEST-005",
            duration_seconds=10
        )

        future_time = (
            datetime.now(timezone.utc) + timedelta(seconds=11)
        )

        self.enforcer.expire_rules(now=future_time)

        result = self.rollback.rollback_rule(rule["rule_id"])

        self.assertFalse(result["success"])
        self.assertEqual(rule["status"], "expired")


if __name__ == "__main__":
    unittest.main(verbosity=2)
