import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score
)

from lightgbm import LGBMClassifier


# ============================================================
# AI-NwIDS - 8 CLASS MULTICLASS TRAINING
# ============================================================

print("\n" + "=" * 70)
print("        AI-NwIDS 8-CLASS MULTICLASS TRAINING")
print("=" * 70)


# ============================================================
# PATHS
# ============================================================

DATASET_DIR = config.TRAINING_DATASET_DIR  # set NWIDS_DATASET_DIR to the CICIDS CSV folder

# train_multiclass.py is inside:
# AI-NwIDS\AI-NwIDS\training
#
# Therefore go one level up to:
# AI-NwIDS\AI-NwIDS
PROJECT_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

MODEL_DIR = os.path.join(
    PROJECT_DIR,
    "model"
)

os.makedirs(MODEL_DIR, exist_ok=True)


print("\nScript running from:")
print(os.path.abspath(__file__))

print("\nDataset:")
print(DATASET_DIR)

print("\nModel output:")
print(MODEL_DIR)


# ============================================================
# EXACT 26 FEATURES USED BY LIVE DETECTOR
# ============================================================

FEATURE_COLUMNS = [
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Flow Pkts/s",
    "Flow Byts/s",
    "Pkt Size Avg",
    "Pkt Len Mean",
    "Pkt Len Std",
    "Pkt Len Var",
    "Pkt Len Max",
    "Pkt Len Min",
    "SYN Flag Cnt",
    "ACK Flag Cnt",
    "FIN Flag Cnt",
    "RST Flag Cnt",
    "PSH Flag Cnt",
    "URG Flag Cnt",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Mean"
]


# ============================================================
# DATASET COLUMN -> LIVE DETECTOR COLUMN
#
# CICIDS2017 uses names such as:
# "Total Fwd Packets"
#
# The live detector uses:
# "Tot Fwd Pkts"
#
# We convert them here.
# ============================================================

DATASET_COLUMN_MAP = {

    "Flow Duration":
        "Flow Duration",

    "Total Fwd Packets":
        "Tot Fwd Pkts",

    "Total Backward Packets":
        "Tot Bwd Pkts",

    "Total Length of Fwd Packets":
        "TotLen Fwd Pkts",

    "Total Length of Bwd Packets":
        "TotLen Bwd Pkts",

    "Flow Packets/s":
        "Flow Pkts/s",

    "Flow Bytes/s":
        "Flow Byts/s",

    "Average Packet Size":
        "Pkt Size Avg",

    "Packet Length Mean":
        "Pkt Len Mean",

    "Packet Length Std":
        "Pkt Len Std",

    "Packet Length Variance":
        "Pkt Len Var",

    "Max Packet Length":
        "Pkt Len Max",

    "Min Packet Length":
        "Pkt Len Min",

    "SYN Flag Count":
        "SYN Flag Cnt",

    "ACK Flag Count":
        "ACK Flag Cnt",

    "FIN Flag Count":
        "FIN Flag Cnt",

    "RST Flag Count":
        "RST Flag Cnt",

    "PSH Flag Count":
        "PSH Flag Cnt",

    "URG Flag Count":
        "URG Flag Cnt",

    "Fwd Packet Length Mean":
        "Fwd Pkt Len Mean",

    "Bwd Packet Length Mean":
        "Bwd Pkt Len Mean",

    "Flow IAT Mean":
        "Flow IAT Mean",

    "Flow IAT Std":
        "Flow IAT Std",

    "Flow IAT Max":
        "Flow IAT Max",

    "Flow IAT Min":
        "Flow IAT Min",

    "Fwd IAT Mean":
        "Fwd IAT Mean"
}


# ============================================================
# REQUIRED ORIGINAL DATASET COLUMNS
# ============================================================

REQUIRED_DATASET_COLUMNS = list(
    DATASET_COLUMN_MAP.keys()
) + ["Label"]


# ============================================================
# CLASS MAPPING
#
# Final 8 classes:
#
# 1. Normal
# 2. Port Scan
# 3. Brute Force
# 4. DoS
# 5. DDoS
# 6. Web Attack
# 7. Botnet
# 8. Infiltration
# ============================================================

def map_label(label):

    label = str(label).strip()

    label_lower = label.lower()

    # -------------------------
    # Normal
    # -------------------------
    if label_lower == "benign":
        return "Normal"

    # -------------------------
    # Port Scan
    # -------------------------
    if "portscan" in label_lower:
        return "Port Scan"

    # -------------------------
    # DDoS
    # -------------------------
    if "ddos" in label_lower:
        return "DDoS"

    # -------------------------
    # DoS
    # -------------------------
    if (
        "dos hulk" in label_lower
        or "dos goldeneye" in label_lower
        or "dos slowloris" in label_lower
        or "dos slowhttptest" in label_lower
    ):
        return "DoS"

    # -------------------------
    # Brute Force
    # -------------------------
    if (
        "ftp-patator" in label_lower
        or "ftp-patator" in label_lower
        or "ssh-patator" in label_lower
        or "ftp-patator" in label_lower
        or "ssh-patator" in label_lower
        or "patator" in label_lower
    ):
        return "Brute Force"

    # -------------------------
    # Web Attack
    # -------------------------
    if "web attack" in label_lower:
        return "Web Attack"

    # -------------------------
    # Botnet
    # -------------------------
    if "bot" in label_lower:
        return "Botnet"

    # -------------------------
    # Infiltration
    # -------------------------
    if "infiltration" in label_lower:
        return "Infiltration"

    # -------------------------
    # Unknown
    # -------------------------
    return None


# ============================================================
# FIND CSV FILES
# ============================================================

def find_csv_files():

    if not os.path.exists(DATASET_DIR):
        raise FileNotFoundError(
            f"Dataset directory not found:\n{DATASET_DIR}"
        )

    files = []

    for filename in os.listdir(DATASET_DIR):

        if filename.lower().endswith(".csv"):

            files.append(
                os.path.join(
                    DATASET_DIR,
                    filename
                )
            )

    files.sort()

    return files


# ============================================================
# LOAD ONE CSV
# ============================================================

def load_one_file(filepath):

    filename = os.path.basename(filepath)

    print("\n" + "-" * 70)
    print(f"Reading: {filename}")
    print("-" * 70)

    collected = []

    total_rows = 0
    usable_rows = 0
    chunk_number = 0

    try:

        reader = pd.read_csv(
            filepath,
            chunksize=100000,
            low_memory=False
        )

        for chunk in reader:

            chunk_number += 1

            total_rows += len(chunk)

            # ------------------------------------------------
            # Clean column names
            # ------------------------------------------------

            chunk.columns = [
                str(column).strip()
                for column in chunk.columns
            ]

            # ------------------------------------------------
            # Check required columns
            # ------------------------------------------------

            missing = [
                column
                for column in REQUIRED_DATASET_COLUMNS
                if column not in chunk.columns
            ]

            if missing:

                print("\nWARNING:")
                print(
                    f"Required columns not found in: {filename}"
                )

                print("Missing columns:")

                for column in missing:
                    print("  ", column)

                print("\nAvailable columns:")

                for column in chunk.columns:
                    print("  ", column)

                return None

            # ------------------------------------------------
            # Map original labels to 8 classes
            # ------------------------------------------------

            chunk["MappedLabel"] = (
                chunk["Label"]
                .apply(map_label)
            )

            # Remove unsupported labels
            chunk = chunk[
                chunk["MappedLabel"].notna()
            ].copy()

            if len(chunk) == 0:
                continue

            # ------------------------------------------------
            # Rename the 26 dataset columns
            #
            # THIS IS THE IMPORTANT FIX.
            # ------------------------------------------------

            rename_map = {
                original: target
                for original, target
                in DATASET_COLUMN_MAP.items()
            }

            chunk.rename(
                columns=rename_map,
                inplace=True
            )

            # ------------------------------------------------
            # Keep only the required columns
            # ------------------------------------------------

            keep_columns = (
                FEATURE_COLUMNS
                + ["MappedLabel"]
            )

            chunk = chunk[
                keep_columns
            ].copy()

            # ------------------------------------------------
            # Convert feature columns to numeric
            # ------------------------------------------------

            for column in FEATURE_COLUMNS:

                chunk[column] = pd.to_numeric(
                    chunk[column],
                    errors="coerce"
                )

            # ------------------------------------------------
            # Replace infinity values
            # ------------------------------------------------

            chunk.replace(
                [np.inf, -np.inf],
                np.nan,
                inplace=True
            )

            # ------------------------------------------------
            # Remove invalid rows
            # ------------------------------------------------

            before = len(chunk)

            chunk.dropna(
                subset=FEATURE_COLUMNS,
                inplace=True
            )

            after = len(chunk)

            usable = after

            usable_rows += usable

            if usable > 0:

                collected.append(
                    chunk
                )

            print(
                f"Chunk {chunk_number}: "
                f"{usable:,} usable rows"
            )

    except Exception as error:

        print("\nERROR while reading:")
        print(filename)
        print(error)

        return None

    if not collected:

        print(
            f"\nNo usable rows found in {filename}"
        )

        return None

    result = pd.concat(
        collected,
        ignore_index=True
    )

    print(
        f"Total usable rows from file: "
        f"{len(result):,}"
    )

    return result


# ============================================================
# LOAD ALL DATA
# ============================================================

def load_all_data():

    files = find_csv_files()

    print(
        f"\nCSV files found: {len(files)}"
    )

    for filepath in files:

        print(
            " -",
            os.path.basename(filepath)
        )

    if not files:

        raise RuntimeError(
            "No CSV files found."
        )

    all_data = []

    for filepath in files:

        data = load_one_file(
            filepath
        )

        if data is not None:

            all_data.append(
                data
            )

    if not all_data:

        raise RuntimeError(
            "No usable dataset rows were loaded."
        )

    combined = pd.concat(
        all_data,
        ignore_index=True
    )

    return combined


# ============================================================
# DISPLAY CLASS DISTRIBUTION
# ============================================================

def show_distribution(
    df,
    title
):

    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)

    counts = (
        df["MappedLabel"]
        .value_counts()
    )

    for label, count in counts.items():

        print(
            f"{label:<20} {count:,}"
        )


# ============================================================
# BALANCE DATASET
# ============================================================

def balance_dataset(df):

    print("\n" + "=" * 70)
    print("BALANCING DATASET")
    print("=" * 70)

    # --------------------------------------------------------
    # Maximum samples for large classes.
    #
    # Minority classes are kept completely.
    # --------------------------------------------------------

    MAX_PER_CLASS = 30000

    balanced_parts = []

    counts = (
        df["MappedLabel"]
        .value_counts()
    )

    for label in sorted(counts.index):

        class_data = df[
            df["MappedLabel"] == label
        ].copy()

        original_count = len(
            class_data
        )

        if original_count > MAX_PER_CLASS:

            class_data = class_data.sample(
                n=MAX_PER_CLASS,
                random_state=42
            )

        final_count = len(
            class_data
        )

        print(
            f"{label:<20}"
            f"{original_count:>10,}"
            f" -> "
            f"{final_count:>10,}"
        )

        balanced_parts.append(
            class_data
        )

    balanced = pd.concat(
        balanced_parts,
        ignore_index=True
    )

    # Shuffle
    balanced = balanced.sample(
        frac=1.0,
        random_state=42
    ).reset_index(
        drop=True
    )

    print("\nFinal distribution:")

    print(
        balanced["MappedLabel"]
        .value_counts()
    )

    return balanced


# ============================================================
# TRAIN MODEL
# ============================================================

def train_model(df):

    print("\n" + "=" * 70)
    print("TRAINING LIGHTGBM")
    print("=" * 70)

    # --------------------------------------------------------
    # X = EXACT 26 LIVE DETECTOR FEATURES
    # --------------------------------------------------------

    X = df[
        FEATURE_COLUMNS
    ].copy()

    # --------------------------------------------------------
    # y = attack class
    # --------------------------------------------------------

    y_text = df[
        "MappedLabel"
    ].astype(str)

    # --------------------------------------------------------
    # Label Encoder
    # --------------------------------------------------------

    label_encoder = LabelEncoder()

    y = label_encoder.fit_transform(
        y_text
    )

    print("\nClasses:")

    for index, label in enumerate(
        label_encoder.classes_
    ):

        print(
            f"{index} -> {label}"
        )

    # --------------------------------------------------------
    # Train/test split
    #
    # Stratified means every class is represented.
    # --------------------------------------------------------

    X_train, X_test, y_train, y_test = (
        train_test_split(
            X,
            y,
            test_size=0.20,
            random_state=42,
            stratify=y
        )
    )

    print("\nTraining samples:")
    print(
        f"{len(X_train):,}"
    )

    print("\nTesting samples:")
    print(
        f"{len(X_test):,}"
    )

    # --------------------------------------------------------
    # LightGBM multiclass
    # --------------------------------------------------------

    model = LGBMClassifier(

        objective="multiclass",

        num_class=len(
            label_encoder.classes_
        ),

        n_estimators=300,

        learning_rate=0.05,

        num_leaves=31,

        max_depth=-1,

        subsample=0.8,

        colsample_bytree=0.8,

        random_state=42,

        n_jobs=-1,

        class_weight="balanced",

        verbosity=-1
    )

    print("\nStarting model training...")

    model.fit(
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # Predictions
    # --------------------------------------------------------

    predictions = model.predict(
        X_test
    )

    predictions = np.asarray(
        predictions
    ).astype(int)

    # --------------------------------------------------------
    # Accuracy
    # --------------------------------------------------------

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print("\n" + "=" * 70)
    print("MODEL RESULTS")
    print("=" * 70)

    print(
        f"\nAccuracy: {accuracy * 100:.2f}%"
    )

    # --------------------------------------------------------
    # Classification report
    # --------------------------------------------------------

    print("\nClassification Report:\n")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=label_encoder.classes_,
            zero_division=0
        )
    )

    # --------------------------------------------------------
    # Confusion matrix
    # --------------------------------------------------------

    print("\nConfusion Matrix:\n")

    matrix = confusion_matrix(
        y_test,
        predictions
    )

    print(matrix)

    # --------------------------------------------------------
    # Save model
    # --------------------------------------------------------

    model_path = os.path.join(
        MODEL_DIR,
        "lightgbm_multiclass_model.pkl"
    )

    encoder_path = os.path.join(
        MODEL_DIR,
        "lightgbm_label_encoder.pkl"
    )

    features_path = os.path.join(
        MODEL_DIR,
        "lightgbm_feature_columns.pkl"
    )

    joblib.dump(
        model,
        model_path
    )

    joblib.dump(
        label_encoder,
        encoder_path
    )

    joblib.dump(
        FEATURE_COLUMNS,
        features_path
    )

    # --------------------------------------------------------
    # Final confirmation
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("MODEL SAVED SUCCESSFULLY")
    print("=" * 70)

    print("\nModel:")
    print(model_path)

    print("\nLabel Encoder:")
    print(encoder_path)

    print("\nFeature Columns:")
    print(features_path)

    print("\nNumber of features:")
    print(len(FEATURE_COLUMNS))

    print("\nFeature order:")

    for index, feature in enumerate(
        FEATURE_COLUMNS,
        start=1
    ):

        print(
            f"{index:2}. {feature}"
        )

    return model


# ============================================================
# MAIN
# ============================================================

def main():

    try:

        # ----------------------------------------------------
        # Load dataset
        # ----------------------------------------------------

        data = load_all_data()

        print("\n" + "=" * 70)
        print("COMBINED DATASET")
        print("=" * 70)

        print(
            f"Total usable rows: "
            f"{len(data):,}"
        )

        show_distribution(
            data,
            "Class distribution before sampling:"
        )

        # ----------------------------------------------------
        # Balance dataset
        # ----------------------------------------------------

        data = balance_dataset(
            data
        )

        # ----------------------------------------------------
        # Train model
        # ----------------------------------------------------

        train_model(
            data
        )

        print("\n" + "=" * 70)
        print("TRAINING COMPLETED SUCCESSFULLY")
        print("=" * 70)

        print(
            "\nYour new 8-class model is ready."
        )

        print(
            "\nIt is compatible with the "
            "26 features used by the live Detector."
        )

    except Exception as error:

        print("\n" + "=" * 70)
        print("TRAINING FAILED")
        print("=" * 70)

        print(
            "\nError:",
            error
        )

        raise


# ============================================================
# START
# ============================================================

if __name__ == "__main__":

    main()