#!/usr/bin/env python3
"""
MODEL ARTIFACT AUDIT

Comprehensive investigation of the production XGBoost model to determine:
1. Which model file is loaded
2. Expected input features
3. Trained classes
4. Training preprocessing
5. Feature order consistency
6. Label encoding correctness
7. DoS Hulk detection capability

NO MODIFICATIONS - AUDIT ONLY
"""

import os
import sys
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

print("=" * 160)
print("MODEL ARTIFACT AUDIT")
print("=" * 160)

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
CICIDS_CSV = os.path.join(PROJECT_ROOT, "Wednesday-workingHours.pcap_ISCX.csv")

# ============================================================================
# TASK 1: Identify production XGBoost model file and load metadata
# ============================================================================
print("\n[TASK 1] Identifying production XGBoost model...")

xgb_model_path = os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl")

if not os.path.exists(xgb_model_path):
    print(f"[ERROR] Model not found at: {xgb_model_path}")
    sys.exit(1)

model_size = os.path.getsize(xgb_model_path)
model_mtime = os.path.getmtime(xgb_model_path)

print(f"[OK] Model file found")
print(f"  Path: {xgb_model_path}")
print(f"  Size: {model_size:,} bytes")
print(f"  Modified: {pd.Timestamp.fromtimestamp(model_mtime)}")

try:
    xgb_model = joblib.load(xgb_model_path)
    print(f"[OK] Model loaded successfully")
    print(f"  Type: {type(xgb_model)}")
except Exception as e:
    print(f"[ERROR] Failed to load model: {e}")
    sys.exit(1)

# ============================================================================
# TASK 2: Extract model input features count and feature names
# ============================================================================
print("\n[TASK 2] Extracting model feature information...")

n_features = xgb_model.n_features_in_ if hasattr(xgb_model, 'n_features_in_') else "NOT AVAILABLE"
print(f"  Number of input features: {n_features}")

# Load canonical features from feature_list.json
try:
    with open(os.path.join(MODELS_DIR, "feature_list.json")) as f:
        canonical_features = json.load(f)
    print(f"  Canonical features defined: {len(canonical_features)}")
    print(f"  First 5 features: {canonical_features[:5]}")
    print(f"  Last 5 features: {canonical_features[-5:]}")
except Exception as e:
    print(f"[WARNING] Could not load feature_list.json: {e}")
    canonical_features = None

# Check feature_names_in_
if hasattr(xgb_model, 'feature_names_in_'):
    model_features = xgb_model.feature_names_in_
    print(f"  Model's feature_names_in_: {len(model_features)} features")
    print(f"    First 5: {list(model_features[:5])}")
    print(f"    Last 5: {list(model_features[-5:])}")
    
    # Compare with canonical
    if canonical_features:
        if list(model_features) == canonical_features:
            print(f"  [OK] Model features MATCH canonical_features")
        else:
            print(f"  [ERROR] Model features DO NOT MATCH canonical_features")
            mismatches = []
            for i, (m, c) in enumerate(zip(model_features, canonical_features)):
                if m != c:
                    mismatches.append((i, m, c))
            if mismatches:
                print(f"    Mismatches ({len(mismatches)} total):")
                for idx, mf, cf in mismatches[:5]:
                    print(f"      [{idx}] Model: '{mf}' vs Canonical: '{cf}'")
else:
    print(f"  Model does NOT have feature_names_in_ attribute")

# ============================================================================
# TASK 3: Verify model.classes_ and all output classes
# ============================================================================
print("\n[TASK 3] Verifying model classes...")

if hasattr(xgb_model, 'classes_'):
    model_classes = xgb_model.classes_
    print(f"  Model classes: {len(model_classes)} classes")
    print(f"  Classes: {model_classes}")
    
    # Check for DoS Hulk
    if 'DoS Hulk' in model_classes:
        dos_hulk_idx = np.where(model_classes == 'DoS Hulk')[0][0]
        print(f"  [OK] DoS Hulk IS in model classes (index {dos_hulk_idx})")
    else:
        print(f"  [ERROR] DoS Hulk NOT in model classes")
        print(f"         Available classes: {list(model_classes)}")
else:
    print(f"  [ERROR] Model does NOT have classes_ attribute")
    print(f"          Cannot determine output classes")

# Load label_mapping.json
try:
    with open(os.path.join(MODELS_DIR, "label_mapping.json")) as f:
        label_mapping = json.load(f)
        label_idx_to_name = {int(k): v for k, v in label_mapping.items()}
    print(f"\n  Label mapping: {len(label_idx_to_name)} classes")
    for idx in sorted(label_idx_to_name.keys())[:5]:
        print(f"    {idx}: {label_idx_to_name[idx]}")
    print(f"    ...")
    for idx in sorted(label_idx_to_name.keys())[-5:]:
        print(f"    {idx}: {label_idx_to_name[idx]}")
except Exception as e:
    print(f"  [ERROR] Could not load label_mapping.json: {e}")
    label_idx_to_name = None

# ============================================================================
# TASK 4: Test model on known genuine samples
# ============================================================================
print("\n[TASK 4] Testing model on genuine DoS Hulk samples...")

try:
    df_csv = pd.read_csv(CICIDS_CSV, nrows=50000)
    label_col = None
    for col in df_csv.columns:
        if 'Label' in col:
            label_col = col
            break
    
    if label_col is None:
        print(f"  [ERROR] Cannot find label column in CSV")
    else:
        # Get DoS Hulk samples
        dos_hulk_rows = df_csv[df_csv[label_col].str.strip() == 'DoS Hulk']
        print(f"  [OK] Found {len(dos_hulk_rows)} DoS Hulk samples in CSV (first 50k rows)")
        
        # Extract first 10 as test
        test_samples = dos_hulk_rows.iloc[:10]
        
        # Extract features and test
        predictions = []
        probabilities = []
        
        for idx, (row_idx, row) in enumerate(test_samples.iterrows()):
            features_dict = {}
            
            if canonical_features:
                for feat in canonical_features:
                    if feat in row.index:
                        val = row[feat]
                    elif f' {feat}' in row.index:
                        val = row[f' {feat}']
                    else:
                        val = 0.0
                    
                    try:
                        val = float(val)
                        if np.isnan(val) or np.isinf(val):
                            val = 0.0
                    except:
                        val = 0.0
                    
                    features_dict[feat] = val
                
                feat_array = np.array([features_dict.get(fname, 0.0) for fname in canonical_features], dtype=np.float32).reshape(1, -1)
                
                try:
                    pred = xgb_model.predict(feat_array)[0]
                    proba = xgb_model.predict_proba(feat_array)[0]
                    
                    predictions.append(pred)
                    probabilities.append(proba)
                    
                    pred_name = label_idx_to_name.get(pred, f"CLASS_{pred}") if label_idx_to_name else f"CLASS_{pred}"
                    print(f"    Sample {idx+1}: Predicted={pred_name}, Confidence={proba[pred]:.6f}")
                except Exception as e:
                    print(f"    Sample {idx+1}: ERROR - {e}")
        
        # Summary
        if predictions:
            print(f"\n  Class distribution on genuine DoS Hulk samples:")
            unique_preds, counts = np.unique(predictions, return_counts=True)
            for pred_idx, count in zip(unique_preds, counts):
                pred_name = label_idx_to_name.get(pred_idx, f"CLASS_{pred_idx}") if label_idx_to_name else f"CLASS_{pred_idx}"
                pct = count / len(predictions) * 100
                print(f"    {pred_name}: {count}/{len(predictions)} ({pct:.1f}%)")
            
            # Check DoS Hulk detection rate
            if label_idx_to_name and 4 in label_idx_to_name and label_idx_to_name[4] == 'DoS Hulk':
                dos_hulk_correct = sum(1 for p in predictions if p == 4)
                print(f"\n  DoS Hulk detection rate: {dos_hulk_correct}/{len(predictions)}")

except Exception as e:
    print(f"  [ERROR] Failed to test on genuine samples: {e}")

# ============================================================================
# TASK 5: Search for training script/notebook
# ============================================================================
print("\n[TASK 5] Searching for training script/notebook...")

# Look for notebooks
notebook_files = list(Path(PROJECT_ROOT).glob("*.ipynb"))
print(f"  Jupyter notebooks found: {len(notebook_files)}")
for nb in notebook_files[:3]:
    print(f"    - {nb.name}")

# Look for Python training scripts
training_scripts = list(Path(PROJECT_ROOT).glob("*train*.py")) + \
                   list(Path(PROJECT_ROOT).glob("*build*.py")) + \
                   list(Path(PROJECT_ROOT).glob("*fit*.py"))
print(f"  Training scripts found: {len(training_scripts)}")
for script in training_scripts[:5]:
    print(f"    - {script.name}")

# ============================================================================
# TASK 6: Determine training preprocessing
# ============================================================================
print("\n[TASK 6] Determining training preprocessing...")

# Check if scaler exists
scaler_paths = [
    os.path.join(MODELS_DIR, "scaler.pkl"),
    os.path.join(MODELS_DIR, "standardscaler.pkl"),
    os.path.join(PROJECT_ROOT, "scaler.pkl"),
]

scaler_found = False
for sp in scaler_paths:
    if os.path.exists(sp):
        print(f"  [OK] Scaler found at: {sp}")
        try:
            scaler = joblib.load(sp)
            print(f"       Type: {type(scaler)}")
            scaler_found = True
        except:
            pass

if not scaler_found:
    print(f"  [WARNING] No scaler artifact found")
    print(f"            Checked paths:")
    for sp in scaler_paths:
        print(f"              {sp}")

# Check notebook for preprocessing clues
if notebook_files:
    try:
        with open(notebook_files[0]) as f:
            nb = json.load(f)
        
        preprocessing_keywords = ['StandardScaler', 'MinMaxScaler', 'normalize', 'scale', 'fit_transform']
        found_preprocessing = False
        
        for cell in nb.get('cells', []):
            source = ''.join(cell.get('source', []))
            for keyword in preprocessing_keywords:
                if keyword in source:
                    print(f"  [FOUND] '{keyword}' in notebook {notebook_files[0].name}")
                    found_preprocessing = True
                    break
        
        if not found_preprocessing:
            print(f"  [INFO] No obvious preprocessing found in notebook")
    except:
        pass

# ============================================================================
# TASK 7: Verify feature order consistency
# ============================================================================
print("\n[TASK 7] Verifying feature order consistency...")

if canonical_features and len(canonical_features) > 0:
    # Load CSV and check column order
    try:
        df_sample = pd.read_csv(CICIDS_CSV, nrows=10)
        csv_cols = [c.strip() for c in df_sample.columns if 'Label' not in c]
        
        print(f"  CSV columns: {len(csv_cols)}")
        print(f"  Canonical features: {len(canonical_features)}")
        
        # Find label column and remove it
        label_col_idx = None
        for i, col in enumerate(df_sample.columns):
            if 'Label' in col:
                label_col_idx = i
                break
        
        if label_col_idx is not None:
            csv_cols_no_label = [c.strip() for i, c in enumerate(df_sample.columns) if i != label_col_idx]
        else:
            csv_cols_no_label = csv_cols
        
        # Compare first 5 and last 5
        print(f"\n  First 5 features:")
        print(f"    CSV:       {csv_cols_no_label[:5]}")
        print(f"    Canonical: {canonical_features[:5]}")
        
        print(f"\n  Last 5 features:")
        print(f"    CSV:       {csv_cols_no_label[-5:]}")
        print(f"    Canonical: {canonical_features[-5:]}")
        
        if csv_cols_no_label == canonical_features:
            print(f"\n  [OK] Feature order MATCHES between CSV and canonical_features")
        else:
            print(f"\n  [ERROR] Feature order MISMATCH between CSV and canonical_features")
    except Exception as e:
        print(f"  [ERROR] Could not compare feature order: {e}")

# ============================================================================
# TASK 8: Verify label encoding/mapping
# ============================================================================
print("\n[TASK 8] Verifying label encoding/mapping...")

if label_idx_to_name:
    print(f"  Label mapping has {len(label_idx_to_name)} entries")
    
    # Check for expected classes
    expected_classes = ['Benign', 'DoS Hulk', 'PortScan', 'Web Attack', 'Infiltration', 'DDoS', 'Bot']
    
    for exp_cls in expected_classes:
        found = False
        for idx, name in label_idx_to_name.items():
            if exp_cls.lower() in name.lower():
                print(f"  [OK] {exp_cls} found (index {idx}): {name}")
                found = True
                break
        if not found:
            print(f"  [?] {exp_cls} not found in label_mapping")

# ============================================================================
# TASK 9: Check if model is 39-class CICIDS2017
# ============================================================================
print("\n[TASK 9] Checking if model is 39-class CICIDS2017...")

print(f"  Model expects {n_features} input features")
print(f"  Canonical features defined: {len(canonical_features) if canonical_features else 'N/A'}")

if n_features == 77 and canonical_features and len(canonical_features) == 77:
    print(f"  [OK] Model appears to use 77 CICFlowMeter features")
else:
    print(f"  [WARNING] Model feature count ({n_features}) does not match canonical ({len(canonical_features) if canonical_features else 'N/A'})")

if label_idx_to_name:
    num_classes = len(label_idx_to_name)
    print(f"  Number of classes in label_mapping: {num_classes}")
    if num_classes >= 39:
        print(f"  [OK] Has at least 39 classes (CICIDS2017)")
    else:
        print(f"  [ERROR] Has only {num_classes} classes (expected 39+)")

# ============================================================================
# SUMMARY
# ============================================================================
print("\n" + "=" * 160)
print("AUDIT SUMMARY")
print("=" * 160)

audit_results = {
    "model_path": xgb_model_path,
    "model_size_bytes": model_size,
    "model_modified": str(pd.Timestamp.fromtimestamp(model_mtime)),
    "n_features_in": int(n_features) if isinstance(n_features, (int, np.integer)) else n_features,
    "canonical_features_count": len(canonical_features) if canonical_features else None,
    "label_mapping_count": len(label_idx_to_name) if label_idx_to_name else None,
    "has_classes_attribute": hasattr(xgb_model, 'classes_'),
    "has_feature_names_in": hasattr(xgb_model, 'feature_names_in_'),
    "dos_hulk_in_model_classes": 'DoS Hulk' in xgb_model.classes_ if hasattr(xgb_model, 'classes_') else None,
    "scaler_artifact_exists": scaler_found,
}

print("\nKey Findings:")
for key, value in audit_results.items():
    print(f"  {key}: {value}")

# ============================================================================
# Save audit report
# ============================================================================
audit_report_path = os.path.join(PROJECT_ROOT, ".agents", "tasks", "MODEL_ARTIFACT_AUDIT_REPORT.json")
os.makedirs(os.path.dirname(audit_report_path), exist_ok=True)

with open(audit_report_path, "w") as f:
    json.dump(audit_results, f, indent=2)

print(f"\n[OK] Audit report saved: {audit_report_path}")
print("\n" + "=" * 160)
