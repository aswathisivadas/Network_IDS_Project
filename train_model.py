import pandas as pd
import numpy as np
import lightgbm as lgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

# 1. Load dataset
print("Loading dataset...")
df = pd.read_csv('dataset.csv')

# Clean column headers
df.columns = df.columns.str.strip()

# Drop non-numeric / metadata columns that cause errors (like Timestamp, IPs)
cols_to_drop = ['Label', 'Timestamp', 'Source IP', 'Destination IP']
# Drop only the columns that actually exist in your CSV
existing_cols_to_drop = [col for col in cols_to_drop if col in df.columns]

X = df.drop(columns=existing_cols_to_drop)

# Keep only numeric columns in X just to be 100% safe
X = X.select_dtypes(include=['number', 'bool'])

y = df['Label']

# Handle missing or infinite values
X = X.replace([np.inf, -np.inf], np.nan).fillna(0)

# 2. Train/Test Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# 3. Train LightGBM Model
print("Training LightGBM model...")
model = lgb.LGBMClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# 4. Evaluate Performance
y_pred = model.predict(X_test)

print("\n--- Model Evaluation ---")
print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n", classification_report(y_test, y_pred))

# 5. Save Model and Features
joblib.dump(model, 'ids_model.pkl')
joblib.dump(X.columns.tolist(), 'model_features.pkl')

print("\nModel saved successfully as 'ids_model.pkl'!")