import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib

import config

model = joblib.load(config.MODEL_PATH)
feature_columns = joblib.load(config.FEATURE_COLUMNS_PATH)

print("MODEL TYPE:", type(model))
print("NUMBER OF FEATURES:", len(feature_columns))
for i, feature in enumerate(feature_columns):
    print(i, feature)
