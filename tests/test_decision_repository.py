
from mitigation.decision_repository import DecisionRepository


def test_database_storage():

    repository = DecisionRepository()

    context = {
        "incident_id": 2394,
        "incident": {
            "attack_type": "Port Scan"
        }
    }

    result = {
        "decision": {
            "action": "manual_review",
            "risk_level": "medium",
            "target_ip": None,
            "duration_seconds": 0,
            "reasoning": "TEST ONLY: Database storage verification.",
            "evidence_used": [
                "Synthetic test evidence"
            ],
            "requires_manual_review": True
        },
        "decision_source": "test",
        "model": None,
        "latency_seconds": None
    }

    decision_id = repository.save_decision(
        context,
        result
    )

    assert decision_id is not None, "Database storage failed"

    print("Database storage test passed")
    print("Decision ID:", decision_id)


if __name__ == "__main__":
    test_database_storage()
