
import sys
import json
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent)
)

from mitigation.context_builder import ContextBuilder
from mitigation.gemini_engine import GeminiMitigationEngine

builder = ContextBuilder()
engine = GeminiMitigationEngine()

scenarios = [
    {
        "name": "Scenario A - Weak Evidence",
        "confidence": 0.55,
        "evidence": [],
        "memory": [],
        "impact": {
            "impact_score": 40,
            "impact_level": "LOW",
            "affected_nodes": [],
            "impact_path": []
        }
    },
    {
        "name": "Scenario B - Strong Evidence",
        "confidence": 0.98,
        "evidence": [
            "Repeated suspicious connections",
            "Multiple destination ports observed"
        ],
        "memory": [
            (
                "Port Scan",
                "High",
                0.96,
                "Historical incident",
                "Repeated scanning",
                "SYN count",
                15
            )
        ],
        "impact": {
            "impact_score": 95,
            "impact_level": "HIGH",
            "affected_nodes": [],
            "impact_path": []
        }
    }
]

results = []

for index, scenario in enumerate(scenarios):

    print("\n" + "=" * 60)
    print(scenario["name"])
    print("=" * 60)

    context = builder.build(
        incident_id=2001 + index,
        attack_type="Port Scan",
        source_ip="192.0.2.20",
        destination_ip="192.0.2.12",
        source_port=45678,
        destination_port=22,
        ml_prediction="Port Scan",
        ml_confidence=scenario["confidence"],
        behavioural_evidence=scenario["evidence"],
        memory_rows=scenario["memory"],
        simulation_result=scenario["impact"]
    )

    result = engine.recommend(context)

    results.append({
        "scenario": scenario["name"],
        "result": result
    })

    print(json.dumps(result, indent=4))

print("\n" + "=" * 60)
print("COMPARATIVE SUMMARY")
print("=" * 60)

for item in results:

    result = item["result"]
    decision = result["decision"]

    print("\nScenario:", item["scenario"])
    print("Action:", decision["action"])
    print("Risk:", decision["risk_level"])
    print("Duration:", decision["duration_seconds"])
    print("Latency:", result["latency_seconds"])
    print("Decision source:", result["decision_source"])

if all(
    item["result"]["decision_source"] == "gemini"
    for item in results
):
    print("\nBoth AI recommendations generated successfully.")
else:
    print("\nIncomplete comparison: fallback was used.")
