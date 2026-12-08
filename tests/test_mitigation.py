"""Offline test: no SQL Server needed."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mitigation.mitigation import MitigationEngine, PLAYBOOK

engine = MitigationEngine(memory=None)

for attack in list(PLAYBOOK) + ["Suspicious internal lateral movement", "SomethingNew"]:
    actions = engine.recommend(attack, "10.0.0.5", "10.0.0.9")
    assert actions and actions[0]["priority"] == 1, attack
    assert all(a["target"] in ("10.0.0.5", "10.0.0.9", "Network") for a in actions)

assert engine.recommend("DDoS", "A", "B")[0]["target"] == "A"
print("mitigation tests passed")
