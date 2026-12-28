
import sys
import time
import json
import threading
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent)
)

from mitigation.ai_worker import AIMitigationWorker
from mitigation.context_builder import ContextBuilder


class MockEngine:

    def __init__(self):
        self.calls = 0
        self.started = threading.Event()
        self.release = threading.Event()

    def recommend(self, context):

        self.calls += 1
        self.started.set()

        if not self.release.wait(timeout=10):
            raise TimeoutError("Test release timed out")

        time.sleep(3)

        return {
            "decision": {
                "action": "manual_review",
                "risk_level": "medium",
                "target_ip": None,
                "duration_seconds": 0,
                "reasoning": "Simulated AI response",
                "evidence_used": [],
                "requires_manual_review": True
            },
            "decision_source": "mock",
            "model": "test-model",
            "latency_seconds": 3.0
        }


class MockRepository:

    def __init__(self):
        self.saved_decisions = []

    def save_decision(self, context, result):

        self.saved_decisions.append({
            "incident_id": context["incident_id"],
            "result": result
        })

        return len(self.saved_decisions)


builder = ContextBuilder()
engine = MockEngine()
repository = MockRepository()

worker = AIMitigationWorker(
    engine=engine,
    repository=repository,
    max_queue_size=1
)


def make_context(incident_id):

    return builder.build(
        incident_id=incident_id,
        attack_type="Port Scan",
        source_ip="192.0.2.20",
        destination_ip="192.0.2.12",
        source_port=45678,
        destination_port=22,
        ml_prediction="Port Scan",
        ml_confidence=0.96
    )


context = make_context(3001)

print("\n=== ASYNCHRONOUS WORKER TEST ===\n")

try:
    start = time.perf_counter()

    accepted = worker.submit(context)

    submission_time = time.perf_counter() - start

    print("Incident accepted:", accepted)
    print("Submission time:", round(submission_time, 6))

    assert accepted is True
    assert submission_time < 0.5

    assert engine.started.wait(timeout=2)

    duplicate = worker.submit(context)

    assert duplicate is False

    print("Duplicate rejected: PASS")

    assert worker.submit(make_context(3002)) is True
    assert worker.submit(make_context(3003)) is False

    print("Full queue handled: PASS")

    for i in range(1, 6):

        print(f"Simulated packet {i} processed")
        time.sleep(0.1)

finally:
    engine.release.set()


deadline = time.monotonic() + 10

result = None

while time.monotonic() < deadline:

    result = worker.get_result(3001)

    if result is not None:
        break

    time.sleep(0.1)


assert result is not None
assert worker.submit(context) is False

assert result["database_saved"] is True
assert result["decision_id"] == 1

assert len(repository.saved_decisions) >= 1

assert repository.saved_decisions[0]["incident_id"] == 3001

print("Mock database storage: PASS")
print("Decision ID retrieval: PASS")

print("\nRetrieved AI result:")
print(json.dumps(result, indent=4))

print("\nCompleted incident deduplication: PASS")
print("Asynchronous processing: PASS")
print("\nALL WORKER TESTS PASSED!")
