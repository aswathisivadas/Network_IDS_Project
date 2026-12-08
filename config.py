"""Central configuration for AI-NwIDS.

Every machine-specific value lives here and can be overridden with an
environment variable, so nothing is hard-coded in the rest of the code.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------
# Model files
# ---------------------------------------------------------------
MODEL_DIR = Path(os.getenv("NWIDS_MODEL_DIR", BASE_DIR / "model"))
MODEL_PATH = MODEL_DIR / "lightgbm_multiclass_model.pkl"
LABEL_ENCODER_PATH = MODEL_DIR / "lightgbm_label_encoder.pkl"
FEATURE_COLUMNS_PATH = MODEL_DIR / "lightgbm_feature_columns.pkl"

# ---------------------------------------------------------------
# Feature export (written by features/feature_extractor.py)
# ---------------------------------------------------------------
FEATURE_EXPORT_FILE = Path(
    os.getenv(
        "NWIDS_FEATURE_EXPORT",
        BASE_DIR / "data" / "extracted" / "flow_features.csv",
    )
)

# ---------------------------------------------------------------
# SQL Server
# ---------------------------------------------------------------
DB_DRIVER = os.getenv("NWIDS_DB_DRIVER", "ODBC Driver 18 for SQL Server")
DB_SERVER = os.getenv("NWIDS_DB_SERVER", "localhost")
DB_NAME = os.getenv("NWIDS_DB_NAME", "CyberSecurityMemory")
DB_USER = os.getenv("NWIDS_DB_USER", "")          # empty -> Windows auth
DB_PASSWORD = os.getenv("NWIDS_DB_PASSWORD", "")
DB_TIMEOUT = int(os.getenv("NWIDS_DB_TIMEOUT", "5"))


def connection_string() -> str:
    """Build the ODBC connection string (Windows auth unless a user is set)."""
    parts = [
        f"DRIVER={{{DB_DRIVER}}}",
        f"SERVER={DB_SERVER}",
        f"DATABASE={DB_NAME}",
        "TrustServerCertificate=yes",
    ]
    if DB_USER:
        parts += [f"UID={DB_USER}", f"PWD={DB_PASSWORD}"]
    else:
        parts.append("Trusted_Connection=yes")
    return ";".join(parts) + ";"


# ---------------------------------------------------------------
# Live capture
# ---------------------------------------------------------------
TSHARK_PATH = os.getenv(
    "NWIDS_TSHARK_PATH", r"C:\Program Files\Wireshark\tshark.exe"
)

# ---------------------------------------------------------------
# Training
# ---------------------------------------------------------------
TRAINING_DATASET_DIR = os.getenv("NWIDS_DATASET_DIR", "")
