
import sys
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flow.flow_manager import FlowManager


# ---------------------------------------------------------
# TEST DOUBLES
# ---------------------------------------------------------

class FakeMemory:

    def log_packet(self, *args, **kwargs):
        pass

    def get_existing_incident(self, *args, **kwargs):
        return None

    def store_incident(self, **kwargs):
        raise RuntimeError("SQL Server unavailable")

    def touch_incident(self, *args, **kwargs):
        pass

    def store_detection_result(self, **kwargs):
        pass

    def retrieve_memory(self, *args, **kwargs):
        return []


class FakeXAI:

    def explain(self, features, prediction=None):
        return {
            "prediction": prediction,
            "contributions": []
        }


class FakeTCP:

    def __init__(self, flags):
        self.flags = flags


class FakePacket:

    def __init__(self, packet_time, flags="0x0010"):
        self.length = "60"
        self.sniff_time = packet_time
        self.tcp = FakeTCP(flags)

    def __len__(self):
        return 60


# ---------------------------------------------------------
# CREATE A FRESH FLOW MANAGER FOR EACH TEST
# ---------------------------------------------------------

def create_manager():

    manager = FlowManager()

    manager.detector.memory = FakeMemory()

    manager.detector.predict = lambda flow: "Normal"
    manager.detector.build_features = lambda flow: []

    manager.detector.xai = FakeXAI()

    manager.detector.last_confidence = 0.95
    manager.detector.last_features = []
    manager.detector.last_prediction = "Normal"
    manager.detector.last_xai = None
    manager.detector.last_incident_id = None

    manager.feature_extractor.extract = lambda flow: []

    manager.run_digital_twin = lambda *args, **kwargs: {
        "test": "Digital Twin skipped"
    }

    manager.mitigation_engine.apply = lambda *args, **kwargs: None

    return manager


# ---------------------------------------------------------
# SEND ONE PACKET
# ---------------------------------------------------------

def send_packet(
    manager,
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    packet_time,
    flags="0x0010"
):

    packet = FakePacket(packet_time, flags)

    return manager.process_packet(
        src_ip=source_ip,
        dst_ip=destination_ip,
        protocol="TCP",
        src_port=source_port,
        dst_port=destination_port,
        packet=packet
    )


# ---------------------------------------------------------
# VERIFY ATTACK AND FIREWALL
# ---------------------------------------------------------

def verify_result(
    attack_name,
    result,
    manager,
    attacker_ip,
    legitimate_ip
):

    assert result == attack_name, (
        f"Expected {attack_name}, received {result}"
    )

    incident_id = manager.detector.last_incident_id

    assert incident_id is not None, "Incident ID missing"

    assert incident_id.startswith("RUNTIME-"), (
        f"Unexpected incident ID: {incident_id}"
    )

    assert manager.firewall.is_ip_blocked(attacker_ip), (
        f"{attacker_ip} was not blocked"
    )

    verification = manager.firewall_verifier.verify_mitigation(
        attacker_ip=attacker_ip,
        legitimate_ip=legitimate_ip
    )

    assert verification["attacker_blocked"]
    assert verification["legitimate_allowed"]

    print(f"\n{attack_name}: PASSED")
    print("  Attacker IP        :", attacker_ip)
    print("  Incident ID        :", incident_id)
    print("  Firewall mode      :", manager.firewall.mode)
    print("  Attacker blocked   :", verification["attacker_blocked"])
    print("  Legitimate allowed :", verification["legitimate_allowed"])


# ---------------------------------------------------------
# 1. PORT SCAN
# ---------------------------------------------------------

def test_port_scan():

    manager = create_manager()

    attacker = "192.168.10.10"
    target = "192.168.10.12"

    result = None
    start = datetime.now()

    for index, port in enumerate(range(1000, 1010)):

        result = send_packet(
            manager,
            attacker,
            target,
            50000,
            port,
            start + timedelta(milliseconds=index),
            "0x0002"
        )

    verify_result(
        "Port Scan", result, manager,
        attacker, "192.168.10.11"
    )


# ---------------------------------------------------------
# 2. DOS
# ---------------------------------------------------------

def test_dos():

    manager = create_manager()

    attacker = "192.168.10.10"
    target = "192.168.10.12"

    result = None
    start = datetime.now()

    for index in range(100):

        result = send_packet(
            manager,
            attacker,
            target,
            50000,
            80,
            start + timedelta(milliseconds=index),
            "0x0010"
        )

    verify_result(
        "DoS", result, manager,
        attacker, "192.168.10.11"
    )


# ---------------------------------------------------------
# 3. DDOS
# ---------------------------------------------------------

def test_ddos():

    manager = create_manager()

    target = "192.168.10.12"
    attackers = [
        "192.168.10.10",
        "192.168.10.20",
        "192.168.10.30"
    ]

    result = None
    start = datetime.now()

    for source_index, attacker in enumerate(attackers):

        for packet_index in range(10):

            result = send_packet(
                manager,
                attacker,
                target,
                50000 + source_index,
                80,
                start + timedelta(
                    milliseconds=source_index * 20 + packet_index
                ),
                "0x0010"
            )

    # The final source is the one expected to receive
    # the individual simulated firewall block.
    verify_result(
        "DDoS", result, manager,
        attackers[-1], "192.168.10.11"
    )


# ---------------------------------------------------------
# 4. BRUTE FORCE
# ---------------------------------------------------------

def test_brute_force():

    manager = create_manager()

    attacker = "192.168.10.10"
    target = "192.168.10.12"

    result = None
    start = datetime.now()

    for index in range(8):

        result = send_packet(
            manager,
            attacker,
            target,
            50000 + index,
            22,
            start + timedelta(milliseconds=index),
            "0x0002"
        )

    verify_result(
        "Brute Force", result, manager,
        attacker, "192.168.10.11"
    )


# ---------------------------------------------------------
# 5. WEB ATTACK
# ---------------------------------------------------------

def test_web_attack():

    manager = create_manager()

    attacker = "192.168.10.10"
    target = "192.168.10.12"

    result = None
    start = datetime.now()

    for index in range(10):

        result = send_packet(
            manager,
            attacker,
            target,
            50000 + index,
            80,
            start + timedelta(milliseconds=index),
            "0x0010"
        )

    verify_result(
        "Web Attack", result, manager,
        attacker, "192.168.10.11"
    )


# ---------------------------------------------------------
# RUN ALL TESTS
# ---------------------------------------------------------

def main():

    tests = [
        ("Port Scan", test_port_scan),
        ("DoS", test_dos),
        ("DDoS", test_ddos),
        ("Brute Force", test_brute_force),
        ("Web Attack", test_web_attack)
    ]

    passed = 0
    failed = 0

    print("\n========================================")
    print("  IR-NwIDF ATTACK-FIREWALL TEST SUITE")
    print("========================================")

    for name, test_function in tests:

        try:
            print(f"\nTesting {name}...")
            test_function()
            passed += 1

        except Exception as error:
            failed += 1
            print(f"\n{name}: FAILED")
            print("  Reason:", error)

    print("\n========================================")
    print("          FINAL TEST SUMMARY")
    print("========================================")
    print("Total tests :", len(tests))
    print("Passed      :", passed)
    print("Failed      :", failed)
    print("========================================")

    if failed == 0:
        print("ALL ATTACK-FIREWALL TESTS PASSED")
    else:
        print("SOME TESTS NEED ATTENTION")


if __name__ == "__main__":
    main()
