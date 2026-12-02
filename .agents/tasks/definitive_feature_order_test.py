#!/usr/bin/env python3
"""
DEFINITIVE TEST: Feature Order Forensics

Tests whether model predictions improve when features are in different orders.
This definitively answers: did the model train on CSV order or canonical order?
"""

import pandas as pd
import numpy as np
import joblib
import json
import warnings
import os

warnings.filterwarnings('ignore')

# Get paths
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
for _ in range(3):
    if os.path.exists(os.path.join(PROJECT_ROOT, "models")):
        break
    PROJECT_ROOT = os.path.dirname(PROJECT_ROOT)

MODEL_PATH = os.path.join(PROJECT_ROOT, "models/cicids2017/xgboost_cicids2017.pkl")
CSV_PATH = os.path.join(PROJECT_ROOT, "Wednesday-workingHours.pcap_ISCX.csv")
FEATURE_LIST_PATH = os.path.join(PROJECT_ROOT, "models/cicids2017/feature_list.json")
LABEL_MAPPING_PATH = os.path.join(PROJECT_ROOT, "models/cicids2017/label_mapping.json")

print(f"[SETUP] Project root: {PROJECT_ROOT}")

# Load model
model = joblib.load(MODEL_PATH)
with open(FEATURE_LIST_PATH) as f:
    canonical_features = json.load(f)
with open(LABEL_MAPPING_PATH) as f:
    label_mapping = json.load(f)

idx_to_label = {int(k): v for k, v in label_mapping.items()}
dos_hulk_class_idx = int([k for k, v in idx_to_label.items() if v == "DoS Hulk"][0])

print(f"[MODEL] Loaded: {model.n_features_in_} features, {model.n_classes_} classes")
print(f"[MODEL] Model expects feature names: {model.feature_names_in_[:3]}...")

# Load CSV
df = pd.read_csv(CSV_PATH)
label_col = [col for col in df.columns if 'Label' in col][0]
csv_features = [col.strip() for col in df.columns if col != label_col][:77]

print(f"[CSV] Loaded: {len(df)} rows, {len(csv_features)} features")
print(f"[CSV] First 3 feature names: {csv_features[:3]}")

# Get DoS Hulk samples
dos_hulk_df = df[df[label_col].str.strip() == "DoS Hulk"]
print(f"[DATA] Found {len(dos_hulk_df)} DoS Hulk samples")

if len(dos_hulk_df) < 3:
    print("[ERROR] Need at least 3 DoS Hulk samples!")
    exit(1)

# Take first 3 samples
test_samples = dos_hulk_df.head(3)
X_raw = test_samples[csv_features].values

print("\n" + "="*80)
print("TEST 1: Features as-is from CSV (no reordering)")
print("="*80)
print(f"Shape: {X_raw.shape}")
print(f"First feature value: {X_raw[0, 0]:.1f} (should be Destination Port ~80)")

# Create DataFrame with CSV feature names (as they appear in CSV order)
df_csv_names = pd.DataFrame(X_raw, columns=csv_features, dtype=np.float32)
print(f"\nDataFrame first 3 column names: {list(df_csv_names.columns[:3])}")

# Predict: XGBoost will auto-reorder if column names match
try:
    pred_csv = model.predict(df_csv_names)
    proba_csv = model.predict_proba(df_csv_names)
    dos_hulk_prob_csv = proba_csv[:, dos_hulk_class_idx]
    detected_csv = (pred_csv == dos_hulk_class_idx).sum()
    
    print(f"\nPredictions (using CSV column names):")
    for i in range(3):
        print(f"  Sample {i+1}: {idx_to_label.get(int(pred_csv[i]))} (DoS Hulk prob: {dos_hulk_prob_csv[i]:.4f})")
    print(f"Summary: {detected_csv}/3 detected as DoS Hulk")
except Exception as e:
    print(f"[ERROR] Prediction failed: {e}")
    exit(1)

print("\n" + "="*80)
print("TEST 2: Features reordered to canonical order")
print("="*80)

# Create reordering map from CSV column names to canonical order
# Canonical expects: Protocol, Flow Duration, TFP, TBP, FPLT, BPLT, ...
# CSV has: Destination Port, Flow Duration, TFP, TBP, TLFW, TLBP, ...

# First, match column names
csv_to_canonical_idx = {}
for canonical_idx, canonical_name in enumerate(canonical_features):
    # Try exact match first (ignoring leading spaces)
    for csv_idx, csv_name in enumerate(csv_features):
        if canonical_name == csv_name.strip():
            csv_to_canonical_idx[csv_idx] = canonical_idx
            break

print(f"Matched {len(csv_to_canonical_idx)} features by name between CSV and canonical")

# Create reordered array (canonical order)
X_reordered = np.zeros_like(X_raw)
for csv_idx, canonical_idx in csv_to_canonical_idx.items():
    X_reordered[:, canonical_idx] = X_raw[:, csv_idx]

# Handle unmapped features (fill with 0 or mean)
for canonical_idx in range(77):
    if canonical_idx not in csv_to_canonical_idx.values():
        X_reordered[:, canonical_idx] = 0.0

print(f"Shape: {X_reordered.shape}")
print(f"First feature value: {X_reordered[0, 0]:.1f} (should be Protocol ~6-17)")

# Create DataFrame with canonical names (now in canonical order)
df_canonical = pd.DataFrame(X_reordered, columns=canonical_features, dtype=np.float32)
print(f"DataFrame first 3 column names: {list(df_canonical.columns[:3])}")

try:
    pred_canonical = model.predict(df_canonical)
    proba_canonical = model.predict_proba(df_canonical)
    dos_hulk_prob_canonical = proba_canonical[:, dos_hulk_class_idx]
    detected_canonical = (pred_canonical == dos_hulk_class_idx).sum()
    
    print(f"\nPredictions (using canonical order):")
    for i in range(3):
        print(f"  Sample {i+1}: {idx_to_label.get(int(pred_canonical[i]))} (DoS Hulk prob: {dos_hulk_prob_canonical[i]:.4f})")
    print(f"Summary: {detected_canonical}/3 detected as DoS Hulk")
except Exception as e:
    print(f"[ERROR] Prediction failed: {e}")
    exit(1)

print("\n" + "="*80)
print("ANALYSIS")
print("="*80)

csv_avg_prob = dos_hulk_prob_csv.mean()
canonical_avg_prob = dos_hulk_prob_canonical.mean()

print(f"\nResults:")
print(f"  CSV column order:     {detected_csv}/3 detected, avg prob {csv_avg_prob:.4f}")
print(f"  Canonical order:      {detected_canonical}/3 detected, avg prob {canonical_avg_prob:.4f}")

print(f"\nConclusion:")
if csv_avg_prob > canonical_avg_prob + 0.1:
    print("  ✓ Model was trained on CSV feature order (not canonical)")
    print("  ✓ Production pipeline MUST pass features in CSV order to work")
    print("  ✓ Root cause: Production uses canonical order → receives features in wrong positions")
elif canonical_avg_prob > csv_avg_prob + 0.1:
    print("  ✓ Model was trained on canonical feature order")
    print("  ✓ Production pipeline correctly uses canonical order")
    print("  ✗ Some other issue causing 0% detection")
else:
    print("  ? Results are ambiguous, both orders perform similarly")

print("\n" + "="*80)
