
import unittest

from mitigation.policy_validator import SecurityPolicyValidator


class TestSecurityPolicyValidator(unittest.TestCase):

    def setUp(self):

        self.validator = SecurityPolicyValidator(
            protected_ips=["192.168.10.5"]
        )

        self.context = {
            "incident": {
                "source_ip": "192.168.10.20"
            },
            "detection": {
                "behavioural_evidence": {
                    "unique_destination_ports": 15,
                    "connection_attempts": 100
                }
            }
        }

    def make_result(
        self,
        action="monitor",
        target_ip=None,
        duration=0,
        manual_review=False
    ):

        return {
            "decision": {
                "action": action,
                "target_ip": target_ip,
                "duration_seconds": duration,
                "requires_manual_review": manual_review
            }
        }

    def test_valid_monitor_action(self):

        validation = self.validator.validate(
            self.context,
            self.make_result()
        )

        self.assertEqual(
            validation["policy_status"],
            "Approved"
        )

    def test_disruptive_action_requires_manual_review(self):

        result = self.make_result(
            action="block_source",
            target_ip="192.168.10.20",
            duration=60
        )

        validation = self.validator.validate(
            self.context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "PendingReview"
        )

        self.assertTrue(
            validation["requires_manual_approval"]
        )

    def test_protected_ip_is_rejected(self):

        context = {
            "incident": {
                "source_ip": "192.168.10.5"
            },
            "detection": {
                "behavioural_evidence": {
                    "connection_attempts": 100
                }
            }
        }

        result = self.make_result(
            action="block_source",
            target_ip="192.168.10.5",
            duration=60
        )

        validation = self.validator.validate(
            context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

        self.assertIn(
            "Target IP belongs to the protected IP list",
            validation["policy_errors"]
        )

    def test_invalid_target_ip_is_rejected(self):

        result = self.make_result(
            action="block_source",
            target_ip="invalid-ip",
            duration=60
        )

        validation = self.validator.validate(
            self.context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

    def test_missing_behavioural_evidence_is_rejected(self):

        context = {
            "incident": {
                "source_ip": "192.168.10.20"
            },
            "detection": {
                "behavioural_evidence": {}
            }
        }

        validation = self.validator.validate(
            context,
            self.make_result()
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

    def test_manual_review_without_evidence_is_pending(self):

        context = {
            "incident": {
                "source_ip": "192.168.10.20"
            },
            "detection": {
                "behavioural_evidence": {}
            }
        }

        result = self.make_result(
            action="manual_review",
            manual_review=True
        )

        validation = self.validator.validate(
            context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "PendingReview"
        )

    # New test: manual_review must never become Approved
    def test_manual_review_cannot_be_approved(self):

        result = self.make_result(
            action="manual_review",
            manual_review=False
        )

        validation = self.validator.validate(
            self.context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "PendingReview"
        )

        self.assertTrue(
            validation["requires_manual_approval"]
        )

    def test_unsupported_action_is_rejected(self):

        validation = self.validator.validate(
            self.context,
            self.make_result(action="delete_network")
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

    def test_action_not_in_allowlist_is_rejected(self):

        validator = SecurityPolicyValidator(
            permitted_actions={"monitor", "alert"}
        )

        result = self.make_result(
            action="block_source",
            target_ip="192.168.10.20",
            duration=60
        )

        validation = validator.validate(
            self.context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

        self.assertIn(
            "Mitigation action is not permitted by policy",
            validation["policy_errors"]
        )

    def test_allowed_action_is_accepted(self):

        validator = SecurityPolicyValidator(
            permitted_actions={"monitor"}
        )

        validation = validator.validate(
            self.context,
            self.make_result(action="monitor")
        )

        self.assertEqual(
            validation["policy_status"],
            "Approved"
        )

    def test_protected_ip_normalization(self):

        validator = SecurityPolicyValidator(
            protected_ips=[
                "2001:0db8:0000:0000:0000:0000:0000:0001"
            ]
        )

        context = {
            "incident": {
                "source_ip": "2001:db8::1"
            },
            "detection": {
                "behavioural_evidence": {
                    "connection_attempts": 100
                }
            }
        }

        result = self.make_result(
            action="block_source",
            target_ip="2001:db8::1",
            duration=60
        )

        validation = validator.validate(
            context,
            result
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )

    def test_invalid_context_is_rejected(self):

        validation = self.validator.validate(
            None,
            self.make_result()
        )

        self.assertEqual(
            validation["policy_status"],
            "Rejected"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
