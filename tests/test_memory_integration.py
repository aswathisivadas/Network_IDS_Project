import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.detector import Detector


class TestFlow:

    protocol = 6

    forward_packets = 20
    backward_packets = 5

    forward_bytes = 2000
    backward_bytes = 500

    syn_count = 10
    ack_count = 15
    fin_count = 0
    rst_count = 0
    psh_count = 5
    urg_count = 0

    def get_duration(self):
        return 2.0

    def get_flow_packets_per_second(self):
        return 12.5

    def get_flow_bytes_per_second(self):
        return 1250

    def get_packet_size_average(self):
        return 100

    def get_packet_length_mean(self):
        return 100

    def get_packet_length_std(self):
        return 20

    def get_packet_length_variance(self):
        return 400

    def get_packet_length_max(self):
        return 150

    def get_packet_length_min(self):
        return 50

    def get_forward_packet_length_mean(self):
        return 100

    def get_backward_packet_length_mean(self):
        return 100

    def get_flow_iat_mean(self):
        return 0.1

    def get_flow_iat_std(self):
        return 0.05

    def get_flow_iat_max(self):
        return 0.2

    def get_flow_iat_min(self):
        return 0.01

    def get_forward_iat_mean(self):
        return 0


detector = Detector()

flow = TestFlow()

attack = detector.predict(flow)

print("\n==============================")
print("ML + COLLECTIVE MEMORY TEST")
print("==============================")

print("ML Prediction:", attack)

print("\nPast Knowledge Retrieved:")

for memory in detector.last_memory:
    print("------------------------------")
    print("Attack Type:", memory.AttackType)
    print("Severity:", memory.Severity)
    print("Confidence:", memory.Confidence)
    print("Past Pattern:", memory.PatternDescription)
    print("Key Features:", memory.KeyFeatures)
    print("Previous Occurrences:", memory.OccurrenceCount)

print("==============================")