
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

# Synthetic SHAP explanation
xai_result = {
    "prediction": "Port Scan",
    "contributions": [
        {
            "feature": "Flow Packets/s",
            "shap_value": 0.82
        },
        {
            "feature": "SYN Flag Count",
            "shap_value": 0.65
        },
        {
            "feature": "Flow Duration",
            "shap_value": -0.31
        }
    ]
}

# Synthetic Collective Memory records
memory_rows = [
    (
        "Port Scan",
        "High",
        0.92,
        "Previous scanning activity",
        "Multiple ports accessed",
        "SYN count",
        4
    )
]

# Synthetic Digital Twin result
simulation_result = {
    "impact_score": 85.0,
    "impact_level": "HIGH",
    "affected_nodes": [
        {
            "ip": "192.0.2.12",
            "impact_score": 85.0,
            "connectivity": 4,
            "packet_count": 120
        }
    ],
    "impact_path": [
        "192.0.2.20",
        "192.0.2.12"
    ]
}

# Build synthetic incident context
context = builder.build(
    incident_id=1001,
    attack_type="Port Scan",
    source_ip="192.0.2.20",
    destination_ip="192.0.2.12",
    source_port=45678,
    destination_port=22,
    ml_prediction="Port Scan",
    ml_confidence=0.96,
    behavioural_evidence=[
        "Multiple destination ports observed",
        "Repeated suspicious connection attempts",
        "18 unique ports contacted"
    ],
    xai_result=xai_result,
    memory_rows=memory_rows,
    simulation_result=simulation_result
)

print("=" * 60)
print("       AI MITIGATION ENGINE TEST")
print("=" * 60)

print("\nINCIDENT CONTEXT:\n")

print(json.dumps(context, indent=4))

engine = GeminiMitigationEngine()

print("\nGenerating mitigation recommendation...\n")

result = engine.recommend(context)

print("=" * 60)
print("       AI MITIGATION RESULT")
print("=" * 60)

print(json.dumps(result, indent=4))

decision = MitigationDecision.model_validate(
    result["decision"]
)

assert decision.target_ip in (
    None,
    "192.0.2.20",
    "192.0.2.12"
)

assert result["latency_seconds"] >= 0

if result["decision_source"] == "gemini":
    print("\nGemini recommendation test PASSED!")
else:
    print("\nSafe fallback returned.")
    print("Gemini generation is not yet verified.")
