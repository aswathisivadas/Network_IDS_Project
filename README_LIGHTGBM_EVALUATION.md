# LightGBM Evaluation Dataset

Model: LightGBM Multiclass
Dataset: CIC-IDS2017

The original CIC-IDS2017 CSV files are not included in this repository.

Ground-truth labels are provided in the original dataset's `Label` column.

The training pipeline maps the labels into eight classes:
- Normal
- Port Scan
- DDoS
- DoS
- Brute Force
- Web Attack
- Botnet
- Infiltration

The model expects 26 input features.

Refer to `training/train_multiclass.py` for the preprocessing and label mapping implementation.

Note: Obtain the original CIC-IDS2017 dataset separately before preparing evaluation data.
