"""Offline test of the behavioural rules (no SQL Server, model or capture needed)."""
import io
import sys
import types
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Stub the heavy modules so FlowManager can be imported anywhere.
fake = types.ModuleType("detection.detector")


class FakeMemory:
    def touch_incident(self, *_):
        pass


class FakeDetector:
    memory = FakeMemory()
    last_confidence = 1.0


fake.Detector = FakeDetector
sys.modules["detection.detector"] = fake
for name in ("pyodbc", "pyshark", "shap", "lightgbm"):
    sys.modules.setdefault(name, types.ModuleType(name))

from flow.flow_manager import FlowManager  # noqa: E402


class FakeFlow:
    def __init__(self, src, dst, sport, dport, syn=1, ack=0, reply=False):
        self.forward_ip, self.backward_ip = src, dst
        self.backward_port = dport
        self.flow_key = f"{src}:{sport}->{dst}:{dport}"
        self.packet_count, self.total_bytes = 1, 60
        self.syn_count, self.ack_count, self.rst_count, self.fin_count = syn, ack, 0, 0
        self.is_reply = reply
        self.forward_port = sport

    def get_flow_packets_per_second(self): return 0.0
    def get_flow_bytes_per_second(self): return 0.0


def run(flows):
    manager = FlowManager()
    result = ("Normal", [])
    with redirect_stdout(io.StringIO()):
        for flow in flows:
            result = manager.behavioural_analysis(flow, "Normal")
    return result[0]


A, B = "192.168.10.10", "192.168.10.12"

# nmap: fixed source port, many destination ports  -> Port Scan
assert run([FakeFlow(A, B, 50686, p) for p in range(1, 30)]) == "Port Scan"

# SYN flood: incrementing source port, one destination port -> DoS (not Web Attack)
assert run([FakeFlow(A, B, 1000 + i, 80) for i in range(60)]) == "DoS"

# Replies from the victim to those random ports must NOT look like a scan
assert run([FakeFlow(B, A, 80, 1000 + i, reply=True) for i in range(60)]) == "Normal"
assert run([FakeFlow(B, A, p, 50686, reply=True) for p in range(1, 30)]) == "Normal"

# Ordinary web browsing (completed handshakes) stays Normal
assert run([FakeFlow(A, B, 2000 + i, 80, syn=1, ack=3) for i in range(8)]) == "Normal"

print("behaviour tests passed")
