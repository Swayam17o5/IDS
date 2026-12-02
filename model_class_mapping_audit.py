#!/usr/bin/env python3
"""
MODEL CLASS MAPPING AUDIT

Investigate how the model's classes_ attribute works and whether
it correctly maps to DoS Hulk detection.
"""

import joblib
import numpy as np
import json
import pandas as pd
import warnings
warnings.filterwarnings('ignore')

print("=" * 150)
print("MODEL CLASS MAPPING AUDIT")
print("=" * 150)

# Load model
xgb = joblib.load('models/cicids2017/xgboost_cicids2017.pkl')

print("\n[1] XGBoost Model classes_ attribute:")
print(f"  classes_: {xgb.classes_}")
print(f"  type: {type(xgb.classes_)}")
print(f"  dtype: {xgb.classes_.dtype}")
print(f"  Length: {len(xgb.classes_)}")

# Load label mapping
with open('models/cicids2017/label_mapping.json') as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}

print(f"\n[2] Label mapping from label_mapping.json:")
for idx in sorted(label_idx_to_name.keys()):
    print(f"  {idx}: {label_idx_to_name[idx]}")

print(f"\n[3] CRITICAL ISSUE:")
print(f"  Model classes_ contains: {list(xgb.classes_)}")
print(f"  Label mapping contains: {list(range(len(label_idx_to_name)))}")
print(f"  These should be the SAME for proper mapping")

# Test prediction
print(f"\n[4] Testing prediction on genuine sample:")

with open('models/cicids2017/feature_list.json') as f:
    features = json.load(f)

df = pd.read_csv('Wednesday-workingHours.pcap_ISCX.csv', nrows=10)

# Find label column
label_col = None
for col in df.columns:
    if 'Label' in col:
        label_col = col
        break

print(f"  Label column: {label_col}")

# Get first few rows of each class
for class_name in ['Benign', 'DoS Hulk', 'PortScan']:
    class_rows = df[df[label_col].str.strip() == class_name]
    if len(class_rows) > 0:
        row = class_rows.iloc[0]
        
        # Extract features (handle space-prefixed column names)
        feat_dict = {}
        for feat in features:
            if feat in row.index:
                feat_dict[feat] = float(row[feat])
            elif f' {feat}' in row.index:
                feat_dict[feat] = float(row[f' {feat}'])
            else:
                feat_dict[feat] = 0.0
        
        feat_array = np.array([feat_dict[f] for f in features], dtype=np.float32).reshape(1, -1)
        
        pred_idx = xgb.predict(feat_array)[0]
        pred_proba = xgb.predict_proba(feat_array)[0]
        
        # pred_idx is the CLASS value, not an index into classes_
        pred_class_name = label_idx_to_name.get(pred_idx, f"CLASS_{pred_idx}")
        
        # But predict_proba is indexed by classes_ order
        # For a 15-class model with classes_ = [0..14], proba[i] corresponds to classes_[i]
        
        print(f"\n  {class_name} sample:")
        print(f"    Predicted class index: {pred_idx}")
        print(f"    Predicted class name: {pred_class_name}")
        print(f"    Confidence: {pred_proba[pred_idx]:.6f}")
        
        # Find DoS Hulk probability
        dos_hulk_idx = 4  # From label mapping
        if dos_hulk_idx < len(pred_proba):
            print(f"    DoS Hulk probability (index {dos_hulk_idx}): {pred_proba[dos_hulk_idx]:.6f}")

print("\n" + "=" * 150)
print("ANALYSIS")
print("=" * 150)

print("""
KEY FINDINGS:

1. Model.classes_ contains integers [0, 1, 2, ..., 14]
   - These are the CLASS LABELS, not indices into predict_proba output

2. predict_proba(X) returns shape (n_samples, 15)
   - Each column corresponds to a class index: 0, 1, 2, ..., 14
   - pred_proba[:, i] gives probability for class i

3. label_mapping.json defines:
   - 0: Benign
   - 4: DoS Hulk
   - 10: PortScan
   - ... etc

4. When we call predict_proba(X):
   - Column 0 → Benign
   - Column 4 → DoS Hulk
   - Column 10 → PortScan

5. ISSUE: Our validation tests were checking the WRONG index for DoS Hulk probability
   - We should be checking pred_proba[:, 4] (column 4)
   - But the model's class_ shows [0, 1, 2, ..., 14]
   - So column index IS the class index

CONCLUSION: If DoS Hulk probability (column 4) is ~0%, then the model
            genuinely does not detect DoS Hulk.
""")
