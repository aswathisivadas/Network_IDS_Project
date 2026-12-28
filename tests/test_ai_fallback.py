
import sys
import json
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent)
)

from mitigation.context_builder import ContextBuilder
from mitigation.gemini_engine import GeminiMitigationEngine
from mitigation.decision_schema import MitigationDecision


builder = ContextBuilder()

context = builder.build(
    incident_id=1002,
    attack_type="Brute Force",
    source_ip="192.0.2.20",
    destination_ip="192.0.2.12",
    source_port=45678,
    destination_port=22,
    ml_prediction="Brute Force",
    ml_confidence=0.94,
    behavioural_evidence=[
        "Repeated suspicious connection attempts"
    ]
)

engine = GeminiMitigationEngine()

# Simulate Gemini API unavailability
engine.client = None

result = engine.recommend(context)

print("=" * 60)
print("       OFFLINE FALLBACK TEST")
print("=" * 60)

print(json.dumps(result, indent=4))

decision = MitigationDecision.model_validate(
    result["decision"]
)

assert result["decision_source"] == "safe_fallback"
assert decision.action.value == "manual_review"
assert decision.requires_manual_review is True
assert decision.target_ip is None
assert decision.duration_seconds == 0

print("\nOffline fallback test PASSED!")
