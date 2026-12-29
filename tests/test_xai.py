import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from explainable_ai.xai import ExplainableAI

xai = ExplainableAI()

features = [
    100000, 20, 5, 2000, 500, 250, 25000,
    100, 95, 20, 400, 150, 40, 10, 15,
    0, 0, 5, 0, 100, 100, 1000, 500,
    2000, 100, 1000
]

print("\n====================================")
print("       TESTING ALL 8 XAI CLASSES")
print("====================================")

for class_index, class_name in enumerate(xai.class_names):

    print(f"\nTesting: {class_name}")

    result = xai.explain(features, prediction=class_name)

    assert result["prediction"] == class_name
    assert result["class_index"] == class_index
    assert len(result["contributions"]) == 26

    print(f"PASS: {class_name}")

print("\n====================================")
print(" ALL 8 XAI CLASS TESTS COMPLETED")
print("====================================")
