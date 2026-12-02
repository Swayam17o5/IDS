#!/usr/bin/env python3
"""
TRAINING FORENSICS: Trace exact feature order and preprocessing used to train
the currently loaded xgboost_cicids2017.pkl model.

This script:
1. Reads ids.ipynb line-by-line to extract training code
2. Checks model.feature_names_in_ vs. canonical_features vs. CSV headers
3. Determines exact preprocessing applied
4. Identifies where scaler was/should be stored
5. Determines if scaling was applied before fit()
"""

import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
from pathlib import Path
import re

print("=" * 180)
print("TRAINING FORENSICS: Determine exact feature order and preprocessing")
print("=" * 180)

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))

# ============================================================================
# PHASE 1: Load currently loaded model's feature metadata
# ============================================================================
print("\n[PHASE 1] CURRENT MODEL METADATA")
print("-" * 180)

xgb_model = joblib.load('models/cicids2017/xgboost_cicids2017.pkl')

model_features = list(xgb_model.feature_names_in_) if hasattr(xgb_model, 'feature_names_in_') else []
print(f"Model.feature_names_in_: {len(model_features)} features")
print(f"  First 10: {model_features[:10]}")
print(f"  Last 10:  {model_features[-10:]}")

# ============================================================================
# PHASE 2: Load canonical_features from feature_list.json
# ============================================================================
print("\n[PHASE 2] CANONICAL FEATURES FROM feature_list.json")
print("-" * 180)

with open('models/cicids2017/feature_list.json') as f:
    canonical_features = json.load(f)

print(f"Canonical features: {len(canonical_features)} features")
print(f"  First 10: {canonical_features[:10]}")
print(f"  Last 10:  {canonical_features[-10:]}")

# Compare with model
if model_features == canonical_features:
    print("\n[MATCH] Model features EXACTLY match canonical_features")
else:
    print("\n[MISMATCH] Model features DO NOT match canonical_features")
    for i, (m, c) in enumerate(zip(model_features, canonical_features)):
        if m != c:
            print(f"  Position {i}: Model='{m}' vs Canonical='{c}'")
            if i < 5:  # Show first few mismatches
                pass

# ============================================================================
# PHASE 3: Load CSV headers (actual CICFlowMeter output)
# ============================================================================
print("\n[PHASE 3] CSV HEADERS FROM Wednesday-workingHours.pcap_ISCX.csv")
print("-" * 180)

df_csv = pd.read_csv('Wednesday-workingHours.pcap_ISCX.csv', nrows=1)
csv_cols = list(df_csv.columns)
csv_cols_clean = [c.strip() for c in csv_cols if 'Label' not in c]

print(f"CSV columns: {len(csv_cols)} total")
print(f"CSV columns (excluding Label): {len(csv_cols_clean)}")
print(f"  First 10: {csv_cols_clean[:10]}")
print(f"  Last 10:  {csv_cols_clean[-10:]}")

# Check if Label column is first or last
label_col = [c for c in csv_cols if 'Label' in c]
if label_col:
    label_idx = csv_cols.index(label_col[0])
    print(f"\nLabel column: '{label_col[0]}' at position {label_idx}")

# ============================================================================
# PHASE 4: Read ids.ipynb and extract training code
# ============================================================================
print("\n[PHASE 4] EXTRACT TRAINING CODE FROM ids.ipynb")
print("-" * 180)

with open('ids.ipynb') as f:
    notebook = json.load(f)

# Find cells that contain key training operations
training_cells = []
for cell_idx, cell in enumerate(notebook['cells']):
    source = ''.join(cell.get('source', []))
    
    # Look for key training operations
    keywords = ['X =', 'X_train', 'fit_transform', 'StandardScaler', 'XGBClassifier', '.fit(', 'model.fit']
    
    if any(kw in source for kw in keywords):
        training_cells.append((cell_idx, source))

print(f"Found {len(training_cells)} training-related cells\n")

# Extract and print key cells
for cell_idx, source in training_cells[:8]:  # First 8 training cells
    print(f"\n[CELL {cell_idx}]")
    print(source[:300] if len(source) > 300 else source)
    print("...")

# ============================================================================
# PHASE 5: Determine DataFrame construction in training
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 5] DETERMINE EXACT DATAFRAME USED FOR fit()")
print("=" * 180)

# Look for explicit column selection or DataFrame construction
df_construction_code = None
for cell_idx, source in training_cells:
    if 'df' in source and ('drop' in source or 'columns' in source or 'X =' in source):
        df_construction_code = source
        print(f"\n[DataFrame construction code from cell {cell_idx}]")
        print(source[:500])

# Try to find X_train construction
for cell_idx, source in training_cells:
    if 'X_train' in source and 'split' in source.lower():
        print(f"\n[X_train construction from cell {cell_idx}]")
        print(source[:500])

# ============================================================================
# PHASE 6: Check for StandardScaler usage and storage
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 6] STANDARDSCALER USAGE AND STORAGE")
print("=" * 180)

scaler_code = None
for cell_idx, source in training_cells:
    if 'StandardScaler' in source:
        scaler_code = source
        print(f"\n[StandardScaler code from cell {cell_idx}]")
        print(source)

# Check if scaler is saved anywhere in notebook
scaler_save_code = None
for cell_idx, cell in enumerate(notebook['cells']):
    source = ''.join(cell.get('source', []))
    if 'scaler' in source.lower() and ('dump' in source or 'save' in source or 'joblib' in source):
        scaler_save_code = source
        print(f"\n[Scaler save code from cell {cell_idx}]")
        print(source)

if not scaler_save_code:
    print("\n[WARNING] No scaler serialization found in notebook")

# ============================================================================
# PHASE 7: Check for model.fit() call
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 7] MODEL.fit() CALL AND PREPROCESSING")
print("=" * 180)

fit_call_code = None
for cell_idx, source in training_cells:
    if '.fit(' in source or 'model.fit' in source:
        fit_call_code = source
        print(f"\n[model.fit() call from cell {cell_idx}]")
        # Extract just the fit call
        lines = source.split('\n')
        for i, line in enumerate(lines):
            if 'fit(' in line:
                print('\n'.join(lines[max(0, i-3):min(len(lines), i+5)]))
                break

# Determine if X_train_scaled or X_train is used
if fit_call_code:
    if 'X_train_scaled' in fit_call_code:
        print("\n[SCALING STATUS] Model was TRAINED on X_train_scaled (StandardScaler applied)")
        scaling_applied = True
    elif 'X_train' in fit_call_code:
        print("\n[SCALING STATUS] Model was TRAINED on X_train (RAW, no scaling)")
        scaling_applied = False
    else:
        print("\n[SCALING STATUS] UNCLEAR which X was used for training")
        scaling_applied = None

# ============================================================================
# PHASE 8: Trace DataFrame column selection
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 8] TRACE DATAFRAME COLUMN SELECTION")
print("=" * 180)

# Look for X = df[...] or df.drop(...) patterns
for cell_idx, source in training_cells:
    if 'X =' in source:
        lines = source.split('\n')
        for i, line in enumerate(lines):
            if 'X =' in line:
                print(f"\n[Column selection from cell {cell_idx}]")
                print('\n'.join(lines[max(0, i-2):min(len(lines), i+8)]))

# ============================================================================
# PHASE 9: Analyze label_mapping.json
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 9] LABEL MAPPING AND CLASS COUNT")
print("=" * 180)

with open('models/cicids2017/label_mapping.json') as f:
    label_mapping = json.load(f)
    
print(f"Label mapping contains: {len(label_mapping)} classes")
for idx in sorted(int(k) for k in label_mapping.keys()):
    print(f"  {idx}: {label_mapping[str(idx)]}")

# ============================================================================
# PHASE 10: Check booster feature names
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 10] MODEL BOOSTER FEATURE NAMES")
print("=" * 180)

if hasattr(xgb_model, 'get_booster'):
    try:
        booster = xgb_model.get_booster()
        if hasattr(booster, 'feature_names'):
            booster_features = booster.feature_names
            print(f"Booster feature names: {booster_features}")
    except:
        print("Could not access booster feature names")

# ============================================================================
# PHASE 11: Compare all three feature orders
# ============================================================================
print("\n" + "=" * 180)
print("[PHASE 11] COMPARISON: MODEL vs CANONICAL vs CSV")
print("=" * 180)

comparison_data = {
    "Model features": {
        "count": len(model_features),
        "first_5": model_features[:5] if model_features else [],
        "last_5": model_features[-5:] if model_features else [],
    },
    "Canonical features": {
        "count": len(canonical_features),
        "first_5": canonical_features[:5],
        "last_5": canonical_features[-5:],
    },
    "CSV columns (no Label)": {
        "count": len(csv_cols_clean),
        "first_5": csv_cols_clean[:5],
        "last_5": csv_cols_clean[-5:],
    },
}

for name, data in comparison_data.items():
    print(f"\n{name}:")
    print(f"  Count: {data['count']}")
    print(f"  First 5: {data['first_5']}")
    print(f"  Last 5: {data['last_5']}")

# Check if they're identical
print("\n[COMPARISON RESULTS]")
if model_features == canonical_features:
    print("  Model features == Canonical features: YES")
else:
    print("  Model features == Canonical features: NO")

if model_features == csv_cols_clean:
    print("  Model features == CSV columns: YES")
else:
    print("  Model features == CSV columns: NO")

if canonical_features == csv_cols_clean:
    print("  Canonical features == CSV columns: YES")
else:
    print("  Canonical features == CSV columns: NO")

# ============================================================================
# SUMMARY
# ============================================================================
print("\n" + "=" * 180)
print("FORENSICS SUMMARY")
print("=" * 180)

summary = {
    "model_feature_count": len(model_features),
    "canonical_feature_count": len(canonical_features),
    "csv_feature_count": len(csv_cols_clean),
    "model_vs_canonical_match": model_features == canonical_features,
    "model_vs_csv_match": model_features == csv_cols_clean,
    "canonical_vs_csv_match": canonical_features == csv_cols_clean,
    "scaler_found_in_notebook": scaler_save_code is not None,
    "scaling_applied_before_fit": scaling_applied if scaling_applied is not None else "UNCLEAR",
    "label_mapping_classes": len(label_mapping),
}

for key, value in summary.items():
    print(f"{key}: {value}")

# Save summary
with open('.agents/tasks/TRAINING_FORENSICS_SUMMARY.json', 'w') as f:
    json.dump({
        "model_features_first_10": model_features[:10],
        "model_features_last_10": model_features[-10:],
        "canonical_features_first_10": canonical_features[:10],
        "canonical_features_last_10": canonical_features[-10:],
        "csv_features_first_10": csv_cols_clean[:10],
        "csv_features_last_10": csv_cols_clean[-10:],
        "summary": summary,
    }, f, indent=2)

print("\nSummary saved to: .agents/tasks/TRAINING_FORENSICS_SUMMARY.json")

print("\n" + "=" * 180)
