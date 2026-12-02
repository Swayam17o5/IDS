#!/usr/bin/env python3
"""
Extract flow features from 3-way test results and run ablation study.
Purpose: Test if fixing top mismatched features improves DoS Hulk detection.
"""

import json
import numpy as np
import pandas as pd
from pathlib import Path
import sys
import joblib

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
    
    print(f"[OK] Extracted {len(feature_vectors)} flow feature vectors from variant A")
    return feature_vectors, variant_a

def load_feature_names():
    """Load feature names in correct order."""
    with open("feature_list.json", "r") as f:
        features = json.load(f)
    return features

def features_dict_to_array(feature_dict, feature_names):
    """Convert feature dictionary to numpy array in correct order."""
    arr = np.zeros(len(feature_names))
    for i, fname in enumerate(feature_names):
        if fname in feature_dict:
            arr[i] = feature_dict[fname]
        else:
            print(f"[WARN] Feature {fname} not found in flow dict")
    return arr

def load_models():
    """Load ensemble and label encoder."""
    try:
        ensemble = joblib.load("stacking_ensemble.pkl")
        label_encoder = joblib.load("label_encoder.pkl")
        print(f"[OK] Loaded ensemble: {type(ensemble)}")
        print(f"[OK] Classes: {label_encoder.classes_}")
        return ensemble, label_encoder
    except Exception as e:
        print(f"[FAIL] Could not load models: {e}")
        import traceback
        traceback.print_exc()
        return None, None

def predict_and_report(ensemble, label_encoder, X, variant_name):
    """Run prediction and report."""
    try:
        proba = ensemble.predict_proba(X)
        labels = label_encoder.inverse_transform(np.argmax(proba, axis=1))
        
        dos_hulk_idx = np.where(label_encoder.classes_ == "DoS Hulk")[0]
        if len(dos_hulk_idx) > 0:
            dos_hulk_idx = dos_hulk_idx[0]
            dos_hulk_confidence = proba[:, dos_hulk_idx]
        else:
            print(f"[WARN] DoS Hulk class not found in label encoder")
            dos_hulk_confidence = np.zeros(len(X))
        
        n_dos_hulk = np.sum(labels == "DoS Hulk")
        n_benign = np.sum(labels == "Benign")
        mean_conf = np.mean(dos_hulk_confidence)
        above_threshold = np.sum(dos_hulk_confidence >= 0.80)
        
        print(f"\n--- {variant_name} ---")
        print(f"  DoS Hulk: {n_dos_hulk}/15 (mean conf: {mean_conf:.4f}, ≥0.80: {above_threshold})")
        print(f"  Benign:   {n_benign}/15")
        if n_dos_hulk > 0:
            print(f"  DoS Hulk confidences: {np.sort(dos_hulk_confidence[dos_hulk_confidence > 0])[::-1]}")
        
        return {
            "variant": variant_name,
            "n_dos_hulk": int(n_dos_hulk),
            "n_benign": int(n_benign),
            "mean_confidence": float(mean_conf),
            "above_threshold": int(above_threshold),
            "dos_hulk_mean_conf": float(np.mean(dos_hulk_confidence[labels == "DoS Hulk"])) if n_dos_hulk > 0 else 0.0,
        }
    except Exception as e:
        print(f"[FAIL] Prediction error for {variant_name}: {e}")
        import traceback
        traceback.print_exc()
        return None

def get_genuine_reference():
    """Reference values from genuine DoS Hulk analysis."""
    return {
        "Flow Bytes/s": 160,
        "Flow Packets/s": 2.6,
        "Fwd PSH Flags": 0,
        "SYN Flag Count": 0,
        "ACK Flag Count": 1,
        "Fwd Packet Length Min": 0,
    }

def main():
    print("=" * 80)
    print("Ablation Study: Feature-by-Feature Fix on 3-Way Test Flows")
    print("=" * 80)
    
    # Load models
    ensemble, label_encoder = load_models()
    if ensemble is None:
        print("[FAIL] Cannot load models")
        return
    
    # Load feature names
    feature_names = load_feature_names()
    feature_indices = {name: idx for idx, name in enumerate(feature_names)}
    
    # Load 3-way results and extract baseline
    flows, variant_info = load_3way_results()
    
    # Convert to feature arrays
    X_baseline = np.array([features_dict_to_array(f, feature_names) for f in flows])
    print(f"[OK] Converted to feature array: shape {X_baseline.shape}")
    
    # Show baseline features for first flow
    print(f"\n--- Flow 0 Baseline Features (selected) ---")
    print(f"  Flow Bytes/s: {X_baseline[0, feature_indices['Flow Bytes/s']]:.1f}")
    print(f"  Flow Packets/s: {X_baseline[0, feature_indices['Flow Packets/s']]:.1f}")
    print(f"  Fwd PSH Flags: {X_baseline[0, feature_indices['Fwd PSH Flags']]:.0f}")
    print(f"  SYN Flag Count: {X_baseline[0, feature_indices['SYN Flag Count']]:.0f}")
    print(f"  ACK Flag Count: {X_baseline[0, feature_indices['ACK Flag Count']]:.0f}")
    print(f"  Fwd Packet Length Min: {X_baseline[0, feature_indices['Fwd Packet Length Min']]:.0f}")
    
    # Run baseline prediction
    print("\n=== BASELINE PREDICTION ===")
    result_baseline = predict_and_report(ensemble, label_encoder, X_baseline, "BASELINE (no fix)")
    results = [result_baseline]
    
    # Get genuine reference
    genuine_ref = get_genuine_reference()
    
    # Create and test ablation variants
    print("\n=== CREATING ABLATION VARIANTS ===")
    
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
            print(f"[WARN] Feature {feat_name} not found, skipping")
            continue
        
        X_ablated = X_baseline.copy()
        feat_idx = feature_indices[feat_name]
        X_ablated[:, feat_idx] = target_val
        print(f"[INFO] {variant_name}: set {feat_name} to {target_val}")
        
        result = predict_and_report(ensemble, label_encoder, X_ablated, f"{variant_name}")
        if result:
            results.append(result)
    
    # Test fixing ALL 6 features together
    print("\n=== TESTING ALL 6 FIXES TOGETHER ===")
    X_all_fixed = X_baseline.copy()
    for feat_name, target_val in ablations.values():
        if feat_name in feature_indices:
            X_all_fixed[:, feature_indices[feat_name]] = target_val
    
    result_all = predict_and_report(ensemble, label_encoder, X_all_fixed, "Fix_ALL_6_Features")
    if result_all:
        results.append(result_all)
    
    # Summary
    print("\n=== SUMMARY TABLE ===")
    print(f"{'Variant':<40} {'DoS Hulk':>12} {'Mean Conf':>12} {'≥0.80':>8}")
    print("-" * 75)
    for r in results:
        if r:
            variant = r["variant"][:38]
            print(f"{variant:<40} {r['n_dos_hulk']:>3}/15     {r['mean_confidence']:>12.4f}  {r['above_threshold']:>8}")
    
    # Determine best
    best = max(results, key=lambda r: r["n_dos_hulk"] if r else -1)
    print(f"\n=== RESULT ===")
    print(f"Best variant: {best['variant']} with {best['n_dos_hulk']}/15 DoS Hulk")
    if best['n_dos_hulk'] > result_baseline['n_dos_hulk']:
        print(f"✓ Improvement: +{best['n_dos_hulk'] - result_baseline['n_dos_hulk']} DoS Hulk predictions")
    elif best['n_dos_hulk'] == result_baseline['n_dos_hulk']:
        print(f"✗ NO IMPROVEMENT: All variants predict {best['n_dos_hulk']}/15 DoS Hulk")
        print(f"  => Individual feature fixes do NOT resolve misclassification")
        print(f"  => Root cause likely involves interaction between multiple features")
        print(f"     or fundamentally different traffic structure (HTTP vs TCP probes)")
    
    # Save results
    with open("ablation_study_3way_results.json", "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[OK] Saved results to ablation_study_3way_results.json")

if __name__ == "__main__":
    main()
