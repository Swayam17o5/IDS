#!/usr/bin/env python3
"""
Ablation study using XGBoost model directly (avoid ensemble pickle corruption).
Test if fixing top mismatched features improves DoS Hulk detection.
"""

import json
import numpy as np
import pandas as pd
from pathlib import Path
import sys
import joblib
import xgboost as xgb
from sklearn.preprocessing import LabelEncoder

def load_3way_results():
    """Load features from 3-way test results JSON."""
    with open(".agents/tasks/iat_3way_results.json", "r") as f:
        results = json.load(f)
    
    # Extract variant A features (baseline)
    variant_a = results["A"]
    flows = variant_a["flow_features"]
    
    feature_vectors = []
    for flow in flows:
        feature_vectors.append(flow["features"])
    
    print(f"[OK] Extracted {len(feature_vectors)} flow feature vectors")
    return feature_vectors

def load_feature_names():
    """Load feature names."""
    with open("feature_list.json", "r") as f:
        features = json.load(f)
    return features

def features_dict_to_array(feature_dict, feature_names):
    """Convert feature dict to numpy array."""
    arr = np.zeros(len(feature_names))
    for i, fname in enumerate(feature_names):
        if fname in feature_dict:
            arr[i] = feature_dict[fname]
    return arr

def load_label_mapping():
    """Load label to class mapping."""
    with open("label_mapping.json", "r") as f:
        mapping = json.load(f)
    return mapping

def load_xgboost_model():
    """Load XGBoost model directly."""
    try:
        # Try to load the XGBoost model saved by build_stacking_ensemble
        model = joblib.load("xgboost_cicids2017.pkl")
        print(f"[OK] Loaded XGBoost model: {type(model)}")
        return model
    except Exception as e:
        print(f"[FAIL] Could not load XGBoost: {e}")
        return None

def predict_with_xgboost(model, X, label_mapping):
    """Predict using XGBoost and map to class labels."""
    try:
        # Get predictions
        preds = model.predict(X)
        proba = model.predict_proba(X)
        
        # Map predictions back to class names
        # label_mapping has string keys like '0', '1', '4' (DoS Hulk), etc.
        reverse_map = {int(k): v for k, v in label_mapping.items()}
        labels = np.array([reverse_map.get(int(p), f"Class_{int(p)}") for p in preds])
        
        # Extract DoS Hulk confidence - find which column is DoS Hulk (value 4)
        dos_hulk_col = -1
        for k, v in label_mapping.items():
            if v == "DoS Hulk":
                dos_hulk_col = int(k)
                break
        
        if dos_hulk_col >= 0 and dos_hulk_col < proba.shape[1]:
            dos_hulk_confidence = proba[:, dos_hulk_col]
        else:
            print(f"[WARN] DoS Hulk class column not found (searched for value 'DoS Hulk')")
            dos_hulk_confidence = np.zeros(len(X))
        
        return labels, dos_hulk_confidence
    except Exception as e:
        print(f"[FAIL] XGBoost prediction error: {e}")
        import traceback
        traceback.print_exc()
        return None, None

def predict_and_report(model, label_mapping, X, variant_name):
    """Run prediction and report results."""
    labels, dos_hulk_confidence = predict_with_xgboost(model, X, label_mapping)
    
    if labels is None:
        return None
    
    n_dos_hulk = np.sum(labels == "DoS Hulk")
    n_benign = np.sum(labels == "Benign")
    mean_conf = np.mean(dos_hulk_confidence)
    above_threshold = np.sum(dos_hulk_confidence >= 0.80)
    
    print(f"\n--- {variant_name} ---")
    print(f"  DoS Hulk: {n_dos_hulk}/15 (mean conf: {mean_conf:.4f}, above_threshold: {above_threshold})")
    print(f"  Benign:   {n_benign}/15")
    if n_dos_hulk > 0:
        dos_hulk_confs = dos_hulk_confidence[labels == "DoS Hulk"]
        print(f"  DoS Hulk confidences: min={dos_hulk_confs.min():.4f}, max={dos_hulk_confs.max():.4f}, mean={dos_hulk_confs.mean():.4f}")
    
    return {
        "variant": variant_name,
        "n_dos_hulk": int(n_dos_hulk),
        "n_benign": int(n_benign),
        "mean_confidence": float(mean_conf),
        "above_threshold": int(above_threshold),
    }

def main():
    print("=" * 80)
    print("Ablation Study: XGBoost Feature-by-Feature Fix")
    print("=" * 80)
    
    # Load label mapping
    label_mapping = load_label_mapping()
    print(f"[OK] Label mapping: {label_mapping}")
    
    # Load XGBoost model
    model = load_xgboost_model()
    if model is None:
        print("[FAIL] Cannot load XGBoost model")
        return
    
    # Load feature names
    feature_names = load_feature_names()
    feature_indices = {name: idx for idx, name in enumerate(feature_names)}
    
    # Load 3-way flows
    flows = load_3way_results()
    X_baseline = np.array([features_dict_to_array(f, feature_names) for f in flows])
    print(f"[OK] Feature array shape: {X_baseline.shape}")
    
    # Show baseline features
    print(f"\n--- Flow 0 Baseline Features ---")
    for feat in ["Flow Bytes/s", "Flow Packets/s", "Fwd PSH Flags", "SYN Flag Count", "ACK Flag Count", "Fwd Packet Length Min"]:
        idx = feature_indices.get(feat, -1)
        if idx >= 0:
            print(f"  {feat}: {X_baseline[0, idx]:.1f}")
    
    # Run baseline
    print("\n=== BASELINE PREDICTION ===")
    result_baseline = predict_and_report(model, label_mapping, X_baseline, "BASELINE (no fix)")
    results = [result_baseline]
    
    # Ablations
    print("\n=== ABLATION VARIANTS ===")
    
    ablations = {
        "Fix_Flow_Bytes_s": ("Flow Bytes/s", 160),
        "Fix_Flow_Packets_s": ("Flow Packets/s", 2.6),
        "Fix_Fwd_PSH_Flags": ("Fwd PSH Flags", 0),
        "Fix_SYN_Flag_Count": ("SYN Flag Count", 0),
        "Fix_ACK_Flag_Count": ("ACK Flag Count", 1),
        "Fix_Fwd_Pkt_Len_Min": ("Fwd Packet Length Min", 0),
    }
    
    for variant_name, (feat_name, target_val) in ablations.items():
        if feat_name not in feature_indices:
            print(f"[WARN] Feature {feat_name} not in index, skipping")
            continue
        
        X_ablated = X_baseline.copy()
        feat_idx = feature_indices[feat_name]
        X_ablated[:, feat_idx] = target_val
        
        result = predict_and_report(model, label_mapping, X_ablated, f"{variant_name}")
        if result:
            results.append(result)
    
    # Test all 6 fixes together
    print("\n=== ALL 6 FIXES TOGETHER ===")
    X_all_fixed = X_baseline.copy()
    for feat_name, target_val in ablations.values():
        if feat_name in feature_indices:
            X_all_fixed[:, feature_indices[feat_name]] = target_val
    
    result_all = predict_and_report(model, label_mapping, X_all_fixed, "Fix_ALL_6_Features")
    if result_all:
        results.append(result_all)
    
    # Summary
    print("\n=== ABLATION SUMMARY ===")
    print(f"{'Variant':<40} {'DoS Hulk':>12} {'Mean Conf':>12} {'Above0.80':>8}")
    print("-" * 75)
    for r in results:
        if r:
            variant = r["variant"][:38]
            print(f"{variant:<40} {r['n_dos_hulk']:>3}/15     {r['mean_confidence']:>12.4f}  {r['above_threshold']:>8}")
    
    # Analysis
    best = max(results, key=lambda r: r["n_dos_hulk"])
    print(f"\n=== ANALYSIS ===")
    print(f"Baseline: {result_baseline['n_dos_hulk']}/15 DoS Hulk")
    print(f"Best: {best['variant']} with {best['n_dos_hulk']}/15 DoS Hulk")
    
    if best['n_dos_hulk'] > result_baseline['n_dos_hulk']:
        print(f"✓ IMPROVEMENT: +{best['n_dos_hulk'] - result_baseline['n_dos_hulk']} DoS Hulk predictions")
        print(f"  => Feature '{best['variant']}' is key to fixing misclassification")
    elif best['n_dos_hulk'] == result_baseline['n_dos_hulk'] and best['n_dos_hulk'] > 0:
        print(f"✓ Partial fix maintained: {best['n_dos_hulk']}/15 DoS Hulk")
    else:
        print(f"✗ NO IMPROVEMENT from feature fixes")
        print(f"  => Top mismatched features are NOT the root cause")
        print(f"  => Root cause likely involves:")
        print(f"     • Traffic structure (packet composition, flow direction)")
        print(f"     • Interaction between multiple features (not individual fixes)")
        print(f"     • Model expects different attack pattern (HTTP GET flood vs TCP SYN)")
    
    # Save
    with open("ablation_xgboost_results.json", "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[OK] Saved to ablation_xgboost_results.json")

if __name__ == "__main__":
    main()
