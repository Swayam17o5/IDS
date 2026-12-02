#!/usr/bin/env python3
"""
Ablation study: Test synthetic DoS Hulk flows with specific features ablated/fixed.
Strategy: Vary one mismatched feature at a time, measure prediction change.
Purpose: Identify which feature(s) cause misclassification.
"""

import joblib
import json
import pandas as pd
import numpy as np
from pathlib import Path
import sys
import os

# Add services to path
sys.path.insert(0, str(Path.cwd()))

def load_models_and_label_encoder():
    """Load the stacking ensemble and label encoder."""
    try:
        ensemble = joblib.load("stacking_ensemble.pkl")
        label_encoder = joblib.load("label_encoder.pkl")
        print(f"[OK] Loaded stacking ensemble: {type(ensemble)}")
        print(f"[OK] Loaded label encoder with classes: {label_encoder.classes_}")
        return ensemble, label_encoder
    except Exception as e:
        print(f"[FAIL] Could not load models: {e}")
        import traceback
        traceback.print_exc()
        return None, None

def load_feature_names():
    """Load feature names."""
    with open("feature_list.json", "r") as f:
        features = json.load(f)
    return features

def load_feature_vectors():
    """Load the current synthetic features from last test."""
    # Try to find recent synthetic feature output
    candidate_files = [
        ".agents/tasks/synthetic-dos-hulk-3way-test/synthetic_flows_variants.csv",
        "synthetic_dos_hulk_features.csv",
        ".agents/tasks/synthetic-dos-hulk-3way-test/variant_A_features.csv",
    ]
    
    for fpath in candidate_files:
        if Path(fpath).exists():
            try:
                df = pd.read_csv(fpath)
                print(f"[OK] Loaded synthetic features from {fpath}: shape {df.shape}")
                return df
            except Exception as e:
                print(f"[WARN] Could not load {fpath}: {e}")
    
    print("[FAIL] No synthetic feature file found")
    return None

def get_genuine_dos_hulk_reference():
    """Load reference values from genuine DoS Hulk samples in CICIDS2017."""
    # Load from the comparison we already did
    genuine_path = ".agents/tasks/synthetic-dos-hulk-3way-test/genuine_dos_hulk_sample_stats.json"
    if Path(genuine_path).exists():
        try:
            with open(genuine_path, "r") as f:
                stats = json.load(f)
            print(f"[OK] Loaded genuine DoS Hulk reference stats")
            return stats
        except Exception as e:
            print(f"[WARN] Could not load genuine reference: {e}")
    
    # Provide known reference values from our earlier analysis
    return {
        "Flow Bytes/s": {"mean": 160, "std": 500},
        "Flow Packets/s": {"mean": 2.6, "std": 8},
        "Fwd PSH Flags": {"mean": 0, "std": 0},
        "SYN Flag Count": {"mean": 0, "std": 0},
        "Fwd Packet Length Min": {"mean": 0, "std": 0},
        "ACK Flag Count": {"mean": 1, "std": 1},
        "Fwd IAT Mean": {"mean": 490461, "std": 1000000},
    }

def predict_and_report(ensemble, label_encoder, X, variant_name, feature_names):
    """Run predictions and report results."""
    try:
        proba = ensemble.predict_proba(X)
        labels = label_encoder.inverse_transform(np.argmax(proba, axis=1))
        
        dos_hulk_idx = np.where(label_encoder.classes_ == "DoS Hulk")[0][0]
        dos_hulk_confidence = proba[:, dos_hulk_idx]
        
        n_dos_hulk = np.sum(labels == "DoS Hulk")
        n_benign = np.sum(labels == "Benign")
        mean_conf = np.mean(dos_hulk_confidence)
        above_threshold = np.sum(dos_hulk_confidence >= 0.80)
        
        print(f"\n--- Variant: {variant_name} ---")
        print(f"  DoS Hulk: {n_dos_hulk}/15 (confidence: mean={mean_conf:.4f}, ≥0.80: {above_threshold})")
        print(f"  Benign:   {n_benign}/15")
        
        return {
            "variant": variant_name,
            "n_dos_hulk": int(n_dos_hulk),
            "n_benign": int(n_benign),
            "mean_confidence": float(mean_conf),
            "above_threshold": int(above_threshold),
            "dos_hulk_confidences": dos_hulk_confidence.tolist(),
        }
    except Exception as e:
        print(f"[FAIL] Prediction failed for {variant_name}: {e}")
        return None

def create_ablation_variants(X_original, feature_names, genuine_ref):
    """
    Create ablation variants by fixing top mismatched features one at a time.
    """
    feature_indices = {name: idx for idx, name in enumerate(feature_names)}
    variants = {}
    
    # Variant 1: Fix Flow Bytes/s to genuine mean
    X_fix_flow_bytes_s = X_original.copy()
    if "Flow Bytes/s" in feature_indices:
        idx = feature_indices["Flow Bytes/s"]
        genuine_mean = genuine_ref.get("Flow Bytes/s", {}).get("mean", 160)
        X_fix_flow_bytes_s[:, idx] = genuine_mean
        print(f"[INFO] Variant 'Fix Flow Bytes/s': set to {genuine_mean}")
        variants["Fix_Flow_Bytes_s"] = X_fix_flow_bytes_s
    
    # Variant 2: Fix Flow Packets/s to genuine mean
    X_fix_flow_pkt_s = X_original.copy()
    if "Flow Packets/s" in feature_indices:
        idx = feature_indices["Flow Packets/s"]
        genuine_mean = genuine_ref.get("Flow Packets/s", {}).get("mean", 2.6)
        X_fix_flow_pkt_s[:, idx] = genuine_mean
        print(f"[INFO] Variant 'Fix Flow Packets/s': set to {genuine_mean}")
        variants["Fix_Flow_Packets_s"] = X_fix_flow_pkt_s
    
    # Variant 3: Fix Fwd PSH Flags to 0
    X_fix_psh = X_original.copy()
    if "Fwd PSH Flags" in feature_indices:
        idx = feature_indices["Fwd PSH Flags"]
        X_fix_psh[:, idx] = 0
        print(f"[INFO] Variant 'Fix Fwd PSH Flags': set to 0")
        variants["Fix_Fwd_PSH_Flags"] = X_fix_psh
    
    # Variant 4: Fix SYN Flag Count to 0
    X_fix_syn = X_original.copy()
    if "SYN Flag Count" in feature_indices:
        idx = feature_indices["SYN Flag Count"]
        X_fix_syn[:, idx] = 0
        print(f"[INFO] Variant 'Fix SYN Flag Count': set to 0")
        variants["Fix_SYN_Flag_Count"] = X_fix_syn
    
    # Variant 5: Fix ACK Flag Count to 1
    X_fix_ack = X_original.copy()
    if "ACK Flag Count" in feature_indices:
        idx = feature_indices["ACK Flag Count"]
        X_fix_ack[:, idx] = 1
        print(f"[INFO] Variant 'Fix ACK Flag Count': set to 1")
        variants["Fix_ACK_Flag_Count"] = X_fix_ack
    
    # Variant 6: Fix Fwd Packet Length Min to 0
    X_fix_min_pkt_len = X_original.copy()
    if "Fwd Packet Length Min" in feature_indices:
        idx = feature_indices["Fwd Packet Length Min"]
        X_fix_min_pkt_len[:, idx] = 0
        print(f"[INFO] Variant 'Fix Fwd Packet Length Min': set to 0")
        variants["Fix_Fwd_Packet_Length_Min"] = X_fix_min_pkt_len
    
    # Variant 7: Fix ALL top 6 mismatches together
    X_fix_all = X_original.copy()
    for feat, target in [
        ("Flow Bytes/s", 160),
        ("Flow Packets/s", 2.6),
        ("Fwd PSH Flags", 0),
        ("SYN Flag Count", 0),
        ("ACK Flag Count", 1),
        ("Fwd Packet Length Min", 0),
    ]:
        if feat in feature_indices:
            idx = feature_indices[feat]
            X_fix_all[:, idx] = target
    print(f"[INFO] Variant 'Fix ALL 6 features'")
    variants["Fix_ALL_6"] = X_fix_all
    
    return variants

def main():
    print("=" * 80)
    print("Ablation Study: Synthetic DoS Hulk Feature Corrections")
    print("=" * 80)
    
    # Load model and features
    ensemble, label_encoder = load_models_and_label_encoder()
    if ensemble is None:
        print("[FAIL] Cannot proceed without models")
        return
    
    feature_names = load_feature_names()
    
    # Load synthetic features (baseline)
    df_synthetic = load_feature_vectors()
    if df_synthetic is None:
        print("[FAIL] Cannot load synthetic features; check .agents/tasks/ for output files")
        return
    
    # Get feature columns (should match feature_list.json)
    X_cols = [c for c in df_synthetic.columns if c in feature_names]
    if len(X_cols) < 70:
        print(f"[WARN] Only found {len(X_cols)} feature columns, expected ~77")
    
    X_baseline = df_synthetic[X_cols].values
    print(f"[OK] Extracted baseline feature array: shape {X_baseline.shape}")
    
    # Get genuine reference
    genuine_ref = get_genuine_dos_hulk_reference()
    
    # Run baseline prediction
    print("\n=== BASELINE PREDICTIONS (No ablation) ===")
    result_baseline = predict_and_report(ensemble, label_encoder, X_baseline, "BASELINE", feature_names)
    
    # Create ablation variants
    print("\n=== CREATING ABLATION VARIANTS ===")
    variants = create_ablation_variants(X_baseline, feature_names, genuine_ref)
    
    # Run predictions for each variant
    print("\n=== ABLATION PREDICTIONS ===")
    results = [result_baseline]
    for variant_name, X_variant in variants.items():
        result = predict_and_report(ensemble, label_encoder, X_variant, variant_name, feature_names)
        if result:
            results.append(result)
    
    # Summary table
    print("\n=== SUMMARY TABLE ===")
    print(f"{'Variant':<30} {'DoS Hulk':>12} {'Mean Conf':>12} {'≥0.80':>8}")
    print("-" * 65)
    for r in results:
        if r:
            variant = r["variant"][:28]
            print(f"{variant:<30} {r['n_dos_hulk']:>3}/15     {r['mean_confidence']:>12.4f}  {r['above_threshold']:>8}")
    
    # Save results
    output_path = "ablation_study_results.json"
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[OK] Saved ablation results to {output_path}")
    
    # Determine best-performing variant
    best_result = max(results, key=lambda r: r["n_dos_hulk"] if r else -1)
    print(f"\n[RESULT] Best variant: {best_result['variant']} with {best_result['n_dos_hulk']}/15 DoS Hulk")
    if best_result['n_dos_hulk'] > result_baseline['n_dos_hulk']:
        print(f"[RESULT] Improvement: +{best_result['n_dos_hulk'] - result_baseline['n_dos_hulk']} DoS Hulk predictions")
    else:
        print(f"[RESULT] No improvement; misclassification is NOT driven by individual feature mismatches")

if __name__ == "__main__":
    main()
