import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from explainable_ai.xai import ExplainableAI


# Create XAI object
xai = ExplainableAI()


# Test feature values
features = [
    100000,   # Flow Duration
    20,       # Tot Fwd Pkts
    5,        # Tot Bwd Pkts
    2000,     # TotLen Fwd Pkts
    500,      # TotLen Bwd Pkts
    250,      # Flow Pkts/s
    25000,    # Flow Byts/s
    100,      # Pkt Size Avg
    95,       # Pkt Len Mean
    20,       # Pkt Len Std
    400,      # Pkt Len Var
    150,      # Pkt Len Max
    40,       # Pkt Len Min
    10,       # SYN Flag Cnt
    15,       # ACK Flag Cnt
    0,        # FIN Flag Cnt
    0,        # RST Flag Cnt
    5,        # PSH Flag Cnt
    0,        # URG Flag Cnt
    100,      # Fwd Pkt Len Mean
    100,      # Bwd Pkt Len Mean
    1000,     # Flow IAT Mean
    500,      # Flow IAT Std
    2000,     # Flow IAT Max
    100,      # Flow IAT Min
    1000       # Fwd IAT Mean
]


# Generate explanation
result = xai.explain(features)

print("\nXAI TEST COMPLETED")