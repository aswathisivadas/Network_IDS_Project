
from mitigation.context_builder import ContextBuilder
from mitigation.gemini_engine import GeminiMitigationEngine


test_cases = {
    "Port Scan": (
        [
            "45 unique ports contacted within behavioural window",
            "Targets contacted: 1"
        ],
        {
            "unique_destination_ports": 45,
            "targets_contacted": 1
        }
    ),

    "DoS": (
        [
            "Packet rate: 250.50 packets/s",
            "Packets in current flow: 150",
            "Active connections: 20"
        ],
        {
            "packet_rate": 250.50,
            "packets_in_current_flow": 150,
            "active_connections": 20
        }
    ),

    "DDoS": (
        [
            "Unique sources: 5",
            "Aggregate packets: 500"
        ],
        {
            "unique_sources": 5,
            "aggregate_packets": 500
        }
    ),

    "SYN Flood": (
        [
            "SYN-only flows in window: 35",
            "Destination port: 80"
        ],
        {
            "syn_only_flows": 35,
            "destination_port": 80
        }
    ),

    "Brute Force": (
        [
            "Service port: 22",
            "Connection attempts: 15",
            "SYN attempts: 12",
            "RST attempts: 8"
        ],
        {
            "service_port": 22,
            "connection_attempts": 15,
            "syn_attempts": 12,
            "rst_attempts": 8
        }
    ),

    "Web Attack": (
        [
            "Web flows: 25",
            "Destination port: 443"
        ],
        {
            "web_flows": 25,
            "destination_port": 443
        }
    ),

    "Botnet": (
        [
            "Outbound flows: 20",
            "Unique external destinations: 5"
        ],
        {
            "outbound_flows": 20,
            "unique_external_destinations": 5
        }
    ),

    "Infiltration": (
        [
            "Internal flows: 10",
            "Internal destination ports: 4",
            "SYN activity: 18",
            "RST activity: 7"
        ],
        {
            "internal_flows": 10,
            "internal_destination_ports": 4,
            "syn_activity": 18,
            "rst_activity": 7
        }
    )
}


builder = ContextBuilder()

print("\n=== BEHAVIOURAL CONTEXT TEST ===\n")

for attack, (evidence, expected) in test_cases.items():

    actual = builder.format_behavioural_evidence(evidence)

    assert actual == expected, f"{attack} failed"

    print(f"{attack}: PASS")


print("\n=== SANITIZATION TEST ===\n")

context = builder.build(
    incident_id=3001,
    attack_type="Port Scan",
    source_ip="192.0.2.20",
    destination_ip="192.0.2.12",
    source_port=45678,
    destination_port=22,
    ml_prediction="Normal",
    ml_confidence=0.99,
    behavioural_evidence=[
        "45 unique ports contacted within behavioural window",
        "Targets contacted: 1",
        "Source IP: 192.0.2.20",
        "Unapproved free text"
    ]
)

# Simulate unexpected fields entering the context.
context["detection"]["behavioural_evidence"].update({
    "raw_ip": "192.0.2.20",
    "unknown_field": 123,
    "packet_rate": float("nan"),
    "syn_attempts": -5,
    "rst_attempts": True
})

safe_context = GeminiMitigationEngine.anonymize_context(
    context
)

assert safe_context["incident"]["source_ip"] == "SOURCE"
assert safe_context["incident"]["destination_ip"] == "DESTINATION"

assert "incident_id" not in safe_context
assert "timestamp" not in safe_context

assert safe_context["detection"]["behavioural_evidence"] == {
    "unique_destination_ports": 45,
    "targets_contacted": 1
}

assert context["incident"]["source_ip"] == "192.0.2.20"

print("IP anonymization: PASS")
print("Free-text filtering: PASS")
print("Unknown field filtering: PASS")
print("Invalid numeric value filtering: PASS")
print("Original context preservation: PASS")

print("\nALL BEHAVIOURAL CONTEXT TESTS PASSED!")
