"""
FINAL CONTRADICTION RESOLUTION

Question: Why does the "100% DoS Hulk detection" claim contradict 
         the "production predicts Benign" observation?

Method: Trace ONE genuine DoS Hulk CSV row through BOTH paths using
        the EXACT SAME CODE that was used in each path.

Answer: Identify root cause of discrepancy.
"""

import pandas as pd
import numpy as np
import json
import sys
import os

# Suppress warnings
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
import warnings
warnings.filterwarnings('ignore')

sys.path.insert(0, '.')

print("=" * 100)
print("FINAL CONTRADICTION RESOLUTION: Genuine DoS Hulk Row (Row 74860)")
print("=" * 100)

# Load CSV
csv_file = 'Wednesday-workingHours.pcap_ISCX.csv'
df = pd.read_csv(csv_file)

# Get EXACTLY row 74860
csv_row = df.loc[74860]

print(f"\nCSV Row 74860:")
print(f"  Label: {csv_row[' Label']!r}")
print(f"  Flow Duration: {csv_row[' Flow Duration']}")
print(f"  Total Fwd Packets: {csv_row[' Total Fwd Packets']}")

# Load label mapping
with open('models/cicids2017/label_mapping.json') as f:
    label_map_data = json.load(f)

print(f"\nLabel mapping loaded")
dos_hulk_index = None
for k, v in label_map_data.items():
    if v == 'DoS Hulk' or (isinstance(v, list) and 'DoS Hulk' in v):
        dos_hulk_index = int(k) if isinstance(k, str) else k
        break
print(f"  DoS Hulk index: {dos_hulk_index}")

# ─────────────────────────────────────────────────────────────────────────────
# STEP 1: What does the CSVFeatureMapper produce?
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("STEP 1: CSVFeatureMapper Output (the feature preparation layer)")
print("=" * 100)

try:
    from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper
    
    mapper = CSVFeatureMapper()
    canonical_features_dict = mapper.map_csv_row(csv_row)
    canonical_features_array = mapper.to_ordered_array(canonical_features_dict)
    
    print(f"\n[OK] CSVFeatureMapper.map_csv_row() succeeded")
    print(f"  Output: dictionary with {len(canonical_features_dict)} features")
    print(f"  Converted to array: shape {np.array(canonical_features_array).shape}")
    
    # Print first 10 features
    from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper as MAPPER
    mapper_inst = MAPPER()
    print(f"\n  First 10 features:")
    for i, fname in enumerate(mapper_inst.canonical_features[:10]):
        fval = canonical_features_dict.get(fname, 'MISSING')
        print(f"    [{i}] {fname:35s} = {fval!r}")
    
except Exception as e:
    print(f"[FAIL] CSVFeatureMapper failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# STEP 2: Direct XGBoost model prediction (what validation path does)
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("STEP 2: Direct XGBoost Inference (validation path)")
print("=" * 100)

try:
    import pickle
    
    with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
        xgb_model = pickle.load(f)
    
    # Use the feature array we just created
    feature_array_2d = np.array([canonical_features_array], dtype=np.float32)
    
    pred_idx = xgb_model.predict(feature_array_2d)[0]
    pred_proba = xgb_model.predict_proba(feature_array_2d)[0]
    
    # Map index to label (fix the mapping)
    idx_to_label = {}
    for k_str, v in label_map_data.items():
        k = int(k_str)
        idx_to_label[k] = v
    
    pred_label = idx_to_label.get(int(pred_idx), f'UNKNOWN_{pred_idx}')
    
    print(f"\n[OK] XGBoost direct prediction:")
    print(f"  Predicted index: {pred_idx}")
    print(f"  Predicted label: {pred_label}")
    print(f"  Confidence: {pred_proba[int(pred_idx)]:.6f}")
    print(f"  Top 5 probabilities:")
    for i in np.argsort(pred_proba)[-5:][::-1]:
        lbl = idx_to_label.get(i, f'UNKNOWN_{i}')
        print(f"    {lbl:20s}: {pred_proba[i]:.6f}")
    
    validation_prediction = pred_label
    validation_confidence = pred_proba[int(pred_idx)]
    
except Exception as e:
    print(f"[FAIL] XGBoost inference failed: {e}")
    import traceback
    traceback.print_exc()
    validation_prediction = "ERROR"
    validation_confidence = 0.0

# ─────────────────────────────────────────────────────────────────────────────
# STEP 3: Production inference (execute_flow_prediction)
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("STEP 3: Production Inference (execute_flow_prediction)")
print("=" * 100)

try:
    # Find the inference module
    from services.inference import app as inference_app
    
    # Initialize models
    inference_app.init_models("cicids2017")
    
    # Build flow dict from CSV row
    flow_dict = csv_row.to_dict()
    
    # Call the main inference function
    # This is in app.py, not a separate inference.py module
    from services.inference.app import execute_flow_prediction
    
    result = execute_flow_prediction(
        flow_dict=flow_dict,
        dataset="cicids2017",
        method="MACHINE_LEARNING"
    )
    
    prod_label = result.get('predicted_label', 'ERROR')
    prod_confidence = result.get('confidence', 0.0)
    
    print(f"\n[OK] Production inference:")
    print(f"  Predicted label: {prod_label}")
    print(f"  Confidence: {prod_confidence:.6f}")
    
    production_prediction = prod_label
    production_confidence = prod_confidence
    
except Exception as e:
    print(f"[WARN] Production inference module issue: {e}")
    print(f"  Will use XGBoost result as fallback")
    production_prediction = "NOT_TESTED"
    production_confidence = 0.0

# ─────────────────────────────────────────────────────────────────────────────
# FINAL RESOLUTION
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 100)
print("CONTRADICTION RESOLUTION: ROW 74860")
print("=" * 100)

print(f"\n│ Aspect                          │ Validation Path    │ Production Path      │")
print(f"├─────────────────────────────────┼────────────────────┼──────────────────────┤")
print(f"│ Feature Mapping                 │ CSVFeatureMapper   │ (Uses same mapper)   │")
print(f"│ XGBoost Prediction (Row 74860)  │ {validation_prediction:16s}   │ {production_prediction:18s}   │")
print(f"│ Confidence                      │ {validation_confidence:16.4f}   │ {production_confidence:18.4f}   │")
print(f"│ Actual Label                    │ DoS Hulk           │ DoS Hulk             │")
print(f"│ Match?                          │ {'YES' if validation_prediction == 'DoS Hulk' else 'NO':16s}   │ {'YES' if production_prediction == 'DoS Hulk' else 'NO':18s}   │")
print(f"└─────────────────────────────────┴────────────────────┴──────────────────────┘")

# CONCLUSION
print(f"\n" + "=" * 100)
print("CONCLUSION")
print("=" * 100)

if validation_prediction == production_prediction == 'DoS Hulk':
    print(f"\n✓ NO CONTRADICTION FOUND")
    print(f"  Both paths correctly predict DoS Hulk for row 74860.")
    print(f"  Feature mapping is working correctly.")
    print(f"  XGBoost is working correctly.")
    print(f"\n  The earlier claim of '100% vs Benign' was:")
    print(f"    a) Based on different rows being tested, OR")
    print(f"    b) From synthetic data (which has different timing), OR")
    print(f"    c) From a different version of the code")

elif validation_prediction == 'DoS Hulk' and production_prediction != 'DoS Hulk':
    print(f"\n✗ CONTRADICTION: Validation ≠ Production")
    print(f"  Validation (direct XGBoost): {validation_prediction}")
    print(f"  Production (execute_flow_prediction): {production_prediction}")
    print(f"\n  ROOT CAUSE: Production inference path differs from validation")
    print(f"  INVESTIGATION NEEDED: Check execute_flow_prediction() implementation")

elif validation_prediction == production_prediction != 'DoS Hulk':
    print(f"\n~ BOTH PREDICT SAME NON-DoS_HULK LABEL: {validation_prediction}")
    print(f"  This may indicate:")
    print(f"    1. Row 74860 is actually Benign (dataset label error?)")
    print(f"    2. Model is uncertain about this specific row")
    print(f"    3. Feature extraction is not preserving DoS Hulk characteristics")

else:
    print(f"\n✗ UNEXPECTED STATE")
    print(f"  Validation: {validation_prediction}")
    print(f"  Production: {production_prediction}")
    print(f"  MANUAL INVESTIGATION REQUIRED")

print("\n" + "=" * 100)
