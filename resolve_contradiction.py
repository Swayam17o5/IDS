"""
RESOLVE CONTRADICTION: Validate same CSV row through both inference paths.

The previous session claimed:
- Validation path: 100% DoS Hulk detection (20/20)
- Production path: Benign prediction (0/20)

New evidence shows:
- Validation script: 100% DoS Hulk (100/100)
- Production inference: 100% DoS Hulk (10/10 tested)

This script traces ONE genuine DoS Hulk row through BOTH paths to resolve the contradiction.
"""

import pandas as pd
import numpy as np
import sys
import json

sys.path.insert(0, '.')

print("=" * 100)
print("CONTRADICTION RESOLUTION: Single DoS Hulk Row Trace")
print("=" * 100)

# Load CSV
csv_file = 'Wednesday-workingHours.pcap_ISCX.csv'
df = pd.read_csv(csv_file)

# Get one DoS Hulk row
dos_hulk_rows = df[df[' Label'] == 'DoS Hulk']
row_idx = dos_hulk_rows.index[0]
csv_row = dos_hulk_rows.iloc[0]

print(f"\nSelected DoS Hulk row: index {row_idx}")
print(f"CSV Label value: {csv_row[' Label']!r}")

# ─────────────────────────────────────────────────────────────────────────────
# PATH 1: DIRECT MODEL INFERENCE (what validation script does)
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("PATH 1: VALIDATION SCRIPT METHOD (direct model.predict)")
print("=" * 100)

# Load label mapping
with open('models/cicids2017/label_mapping.json') as f:
    label_map_data = json.load(f)
    label_to_idx = {v: k for k, v in label_map_data.items()}

print(f"\nLabel mapping: {label_map_data}")
print(f"DoS Hulk index: {label_to_idx.get('DoS Hulk', 'NOT FOUND')}")

try:
    # Load the validation's preprocessing
    import pickle
    with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
        model_direct = pickle.load(f)
    
    # Extract 77 features like validation script does
    feature_cols = [c.strip() for c in df.columns[:-1]]  # All columns except Label
    feature_values = csv_row[feature_cols].values.astype(np.float32)
    feature_array = feature_values.reshape(1, -1)
    
    print(f"\nFeature array shape: {feature_array.shape}")
    print(f"First 10 values: {feature_array[0][:10]}")
    
    # Predict
    pred_idx = model_direct.predict(feature_array)[0]
    pred_proba = model_direct.predict_proba(feature_array)[0]
    
    # Get label name
    idx_to_label = {v: k for k, v in label_map_data.items()}
    pred_label = idx_to_label.get(pred_idx, f'UNKNOWN_{pred_idx}')
    
    print(f"\nPATH 1 RESULT:")
    print(f"  Predicted index: {pred_idx}")
    print(f"  Predicted label: {pred_label}")
    print(f"  Probability: {pred_proba[pred_idx]:.6f}")
    print(f"  Match actual ('DoS Hulk')? {pred_label == 'DoS Hulk'}")
    
    path1_result = pred_label
    
except Exception as e:
    print(f"\nPATH 1 FAILED: {e}")
    import traceback
    traceback.print_exc()
    path1_result = "ERROR"

# ─────────────────────────────────────────────────────────────────────────────
# PATH 2: PRODUCTION INFERENCE (execute_flow_prediction)
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("PATH 2: PRODUCTION INFERENCE (execute_flow_prediction)")
print("=" * 100)

try:
    from services.inference.inference import execute_flow_prediction
    
    # Build flow dict from CSV row
    flow_dict = csv_row.to_dict()
    
    # Call production inference
    result = execute_flow_prediction(
        flow_dict=flow_dict,
        dataset="cicids2017",
        method="MACHINE_LEARNING"
    )
    
    pred_label_prod = result.get('predicted_label', 'ERROR')
    confidence_prod = result.get('confidence', 0.0)
    
    print(f"\nPATH 2 RESULT:")
    print(f"  Predicted label: {pred_label_prod}")
    print(f"  Confidence: {confidence_prod:.6f}")
    print(f"  Match actual ('DoS Hulk')? {pred_label_prod == 'DoS Hulk'}")
    
    path2_result = pred_label_prod
    
except Exception as e:
    print(f"\nPATH 2 FAILED: {e}")
    import traceback
    traceback.print_exc()
    path2_result = "ERROR"

# ─────────────────────────────────────────────────────────────────────────────
# COMPARISON
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("CONTRADICTION RESOLUTION")
print("=" * 100)

print(f"\nSame CSV row (index {row_idx}) traced through both paths:")
print(f"  PATH 1 (Validation/Direct):  {path1_result}")
print(f"  PATH 2 (Production):         {path2_result}")
print(f"  Actual label:                DoS Hulk")

if path1_result == path2_result == 'DoS Hulk':
    print(f"\n>>> CONCLUSION: NO CONTRADICTION")
    print(f"    Both paths correctly predict DoS Hulk.")
    print(f"    The earlier '100% vs Benign' contradiction was likely due to:")
    print(f"    1. Different CSV rows being tested")
    print(f"    2. Different feature extraction methods")
    print(f"    3. Different model versions or configurations")
    print(f"    4. Synthetic vs genuine data")
    
elif path1_result != path2_result:
    print(f"\n>>> CONTRADICTION FOUND:")
    print(f"    PATH 1 predicts: {path1_result}")
    print(f"    PATH 2 predicts: {path2_result}")
    print(f"    ANALYSIS NEEDED: Feature extraction or model state differs")
    
else:
    print(f"\n>>> BOTH PATHS PREDICT SAME LABEL ({path1_result})")
    if path1_result == 'Benign':
        print(f"    This row is predicted as Benign by both paths.")
        print(f"    It may actually be Benign (label error) or model may be uncertain.")
