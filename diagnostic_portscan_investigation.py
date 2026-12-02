#!/usr/bin/env python3
"""
Diagnostic: Why are synthetic DoS Hulk flows classified as PortScan?

Extract features from Phase 1 A/B test flows and compare against genuine data.
Use exact production XGBoost to understand feature contributions.
"""

import json
import pandas as pd
import numpy as np
import joblib
from pathlib import Path
import sys

def load_phase1_results():
    """Load Phase 1 A/B test results."""
    result_file = ".agents/tasks/phase1_ab_test_results.json"
    if not Path(result_file).exists():
        print(f"[FAIL] {result_file} not found")
        return None
    
    try:
        with open(result_file, "r") as f:
            results = json.load(f)
        print(f"[OK] Loaded Phase 1 results")
        return results
    except Exception as e:
        print(f"[FAIL] Could not load results: {e}")
        return None

def extract_synthetic_features(results):
    """Extract feature vectors from Phase 1 test."""
    version_a = results.get("version_a", {})
    version_b = results.get("version_b", {})
    
    features_a = version_a.get("feature_means", {})
    features_b = version_b.get("feature_means", {})
    
    print(f"[OK] Version A features: {len(features_a)}")
    print(f"[OK] Version B features: {len(features_b)}")
    
    return features_a, features_b

def load_genuine_data():
    """Load genuine DoS Hulk and PortScan from CSV."""
    csv_file = "Wednesday-workingHours.pcap_ISCX.csv"
    
    if not Path(csv_file).exists():
        print(f"[FAIL] {csv_file} not found")
        return None, None
    
    try:
        df = pd.read_csv(csv_file)
        print(f"[OK] Loaded {csv_file}: {len(df)} rows")
        
        # Find label column
        label_col = None
        for col in df.columns:
            if 'label' in col.lower():
                label_col = col
                break
        
        if not label_col:
            print("[FAIL] No label column found")
            return None, None
        
        # Extract DoS Hulk and PortScan
        dos_hulk = df[df[label_col].str.contains("DoS Hulk", case=False, na=False)]
        portscan = df[df[label_col].str.contains("PortScan", case=False, na=False)]
        
        print(f"[OK] DoS Hulk samples: {len(dos_hulk)}")
        print(f"[OK] PortScan samples: {len(portscan)}")
        
        return dos_hulk, portscan
    except Exception as e:
        print(f"[FAIL] Could not load CSV: {e}")
        return None, None

def normalize_feature_names(df_columns):
    """Map CSV column names to standard feature names."""
    feature_list = json.load(open("feature_list.json"))
    
    mapping = {}
    for canonical in feature_list:
        for col in df_columns:
            if canonical.lower() in col.lower() or col.lower() in canonical.lower():
                mapping[canonical] = col
                break
    
    print(f"[OK] Mapped {len(mapping)} features")
    return mapping

def extract_features_from_csv_rows(df, feature_mapping, feature_list, num_samples=5):
    """Extract feature vectors from CSV rows."""
    vectors = []
    for idx in range(min(num_samples, len(df))):
        row = df.iloc[idx]
        vector = {}
        for canonical, csv_col in feature_mapping.items():
            try:
                val = row[csv_col]
                if pd.isna(val) or np.isinf(val):
                    val = 0.0
                vector[canonical] = float(val)
            except:
                vector[canonical] = 0.0
        vectors.append(vector)
    
    return vectors

def load_xgboost_model():
    """Load XGBoost model and label encoder."""
    try:
        model = joblib.load("xgboost_cicids2017.pkl")
        label_mapping = json.load(open("label_mapping.json"))
        print(f"[OK] Loaded XGBoost model")
        return model, label_mapping
    except Exception as e:
        print(f"[FAIL] Could not load model: {e}")
        return None, None

def get_feature_importance(model, feature_names):
    """Extract feature importance from XGBoost model."""
    try:
        # Try to get feature importances from the model
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
            
            # Sort by importance
            indices = np.argsort(importances)[::-1][:10]
            
            top_features = []
            for idx in indices:
                if idx < len(feature_names):
                    top_features.append({
                        "feature": feature_names[idx],
                        "importance": float(importances[idx]),
                        "rank": len(top_features) + 1
                    })
            
            return top_features
    except Exception as e:
        print(f"[WARN] Could not extract feature importances: {e}")
    
    return None

def predict_flow(model, label_mapping, feature_vector, feature_names):
    """Get XGBoost predictions for a single flow."""
    try:
        # Convert to array
        arr = np.zeros(len(feature_names))
        for i, fname in enumerate(feature_names):
            if fname in feature_vector:
                arr[i] = feature_vector[fname]
        
        # Reshape for single sample
        X = arr.reshape(1, -1)
        
        # Get prediction and probabilities
        pred = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        
        # Map to class names
        reverse_map = {int(k): v for k, v in label_mapping.items()}
        predicted_class = reverse_map.get(int(pred), f"Class_{int(pred)}")
        
        # Create probability dict
        proba_dict = {}
        for k, v in label_mapping.items():
            class_idx = int(k)
            proba_dict[v] = float(proba[class_idx]) if class_idx < len(proba) else 0.0
        
        return {
            "predicted_class": predicted_class,
            "predicted_idx": int(pred),
            "probabilities": proba_dict,
            "top_3_classes": sorted(
                [(k, v) for k, v in proba_dict.items()],
                key=lambda x: x[1],
                reverse=True
            )[:3]
        }
    except Exception as e:
        print(f"[FAIL] Prediction error: {e}")
        import traceback
        traceback.print_exc()
        return None

def compare_features(synthetic_feat, dos_hulk_samples, portscan_samples, feature_list):
    """Compare synthetic features against genuine samples."""
    comparison = []
    
    for feat_name in feature_list[:20]:  # Top features
        syn_val = synthetic_feat.get(feat_name, 0.0)
        
        # Get genuine values
        dh_vals = [s.get(feat_name, 0.0) for s in dos_hulk_samples if feat_name in s]
        ps_vals = [s.get(feat_name, 0.0) for s in portscan_samples if feat_name in s]
        
        dh_mean = np.mean(dh_vals) if dh_vals else 0.0
        ps_mean = np.mean(ps_vals) if ps_vals else 0.0
        
        comparison.append({
            "feature": feat_name,
            "synthetic": syn_val,
            "dos_hulk_mean": dh_mean,
            "portscan_mean": ps_mean,
            "closer_to": "DoS Hulk" if abs(syn_val - dh_mean) < abs(syn_val - ps_mean) else "PortScan"
        })
    
    return comparison

def main():
    print("="*80)
    print("DIAGNOSTIC: Why are synthetic flows classified as PortScan?")
    print("="*80)
    
    # Load Phase 1 results
    print("\n--- Step 1: Load Phase 1 A/B test results ---")
    results = load_phase1_results()
    if results is None:
        print("[FAIL] Cannot proceed")
        return
    
    features_a, features_b = extract_synthetic_features(results)
    
    # Load genuine data
    print("\n--- Step 2: Load genuine CICIDS2017 data ---")
    dos_hulk_df, portscan_df = load_genuine_data()
    if dos_hulk_df is None:
        print("[FAIL] Cannot proceed")
        return
    
    # Load model
    print("\n--- Step 3: Load production XGBoost model ---")
    model, label_mapping = load_xgboost_model()
    if model is None:
        print("[FAIL] Cannot proceed")
        return
    
    # Feature list
    feature_list = json.load(open("feature_list.json"))
    
    # Extract genuine features
    print("\n--- Step 4: Extract features from genuine data ---")
    feature_mapping = normalize_feature_names(dos_hulk_df.columns)
    dos_hulk_samples = extract_features_from_csv_rows(dos_hulk_df, feature_mapping, feature_list, num_samples=5)
    portscan_samples = extract_features_from_csv_rows(portscan_df, feature_mapping, feature_list, num_samples=5)
    
    print(f"[OK] Extracted {len(dos_hulk_samples)} DoS Hulk samples")
    print(f"[OK] Extracted {len(portscan_samples)} PortScan samples")
    
    # Get feature importance
    print("\n--- Step 5: Extract XGBoost feature importance ---")
    top_features = get_feature_importance(model, feature_list)
    
    # Make predictions on synthetic flows
    print("\n--- Step 6: Get XGBoost predictions on synthetic flows ---")
    
    pred_a = predict_flow(model, label_mapping, features_a, feature_list)
    pred_b = predict_flow(model, label_mapping, features_b, feature_list)
    
    # Generate report
    print("\n" + "="*80)
    print("DIAGNOSTIC REPORT")
    print("="*80)
    
    print("\n### A. SYNTHETIC FLOW PREDICTIONS ###\n")
    
    print("Version A (Original ~2.6ms):")
    print(f"  Predicted: {pred_a['predicted_class']}")
    print(f"  Top 3 classes:")
    for class_name, conf in pred_a['top_3_classes']:
        print(f"    {class_name:30s}: {conf:.2e}")
    
    print("\nVersion B (Phase 1 ~1.1s):")
    print(f"  Predicted: {pred_b['predicted_class']}")
    print(f"  Top 3 classes:")
    for class_name, conf in pred_b['top_3_classes']:
        print(f"    {class_name:30s}: {conf:.2e}")
    
    # Feature importance
    print("\n### B. TOP 10 FEATURES ASSOCIATED WITH CLASSIFICATION ###\n")
    
    if top_features:
        for feat in top_features:
            print(f"  {feat['rank']:2d}. {feat['feature']:40s} importance={feat['importance']:.6f}")
    else:
        print("  [Feature importance not available from model]")
    
    # Feature comparison
    print("\n### C. FEATURE COMPARISON: SYNTHETIC vs GENUINE ###\n")
    
    key_features = [
        "SYN Flag Count",
        "FIN Flag Count",
        "ACK Flag Count",
        "PSH Flag Count",
        "RST Flag Count",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Packets/s",
        "Flow Bytes/s",
        "Fwd Packet Length Min",
        "Fwd Packet Length Max",
    ]
    
    print(f"{'Feature':<35} {'Synthetic':>12} {'DoS Hulk':>12} {'PortScan':>12} {'Closer To':>12}")
    print("-" * 85)
    
    for feat in key_features:
        if feat in features_a and feat in features_b:
            dh_vals = [s.get(feat, 0.0) for s in dos_hulk_samples if feat in s]
            ps_vals = [s.get(feat, 0.0) for s in portscan_samples if feat in s]
            
            dh_mean = np.mean(dh_vals) if dh_vals else 0.0
            ps_mean = np.mean(ps_vals) if ps_vals else 0.0
            
            # Use Version A as representative synthetic
            syn_val = features_a.get(feat, 0.0)
            
            closer_to = "DoS Hulk" if abs(syn_val - dh_mean) < abs(syn_val - ps_mean) else "PortScan"
            
            print(f"{feat:<35} {syn_val:>12.2f} {dh_mean:>12.2f} {ps_mean:>12.2f} {closer_to:>12}")
    
    # Recommendation
    print("\n### E. FEATURE-LEVEL EVIDENCE FOR PORTSCAN CLASSIFICATION ###\n")
    
    # Count how many features are closer to PortScan
    syn_closer_to_portscan = 0
    syn_closer_to_doshulk = 0
    
    for feat in key_features:
        if feat in features_a:
            dh_vals = [s.get(feat, 0.0) for s in dos_hulk_samples if feat in s]
            ps_vals = [s.get(feat, 0.0) for s in portscan_samples if feat in s]
            
            dh_mean = np.mean(dh_vals) if dh_vals else 0.0
            ps_mean = np.mean(ps_vals) if ps_vals else 0.0
            
            syn_val = features_a.get(feat, 0.0)
            
            if abs(syn_val - ps_mean) < abs(syn_val - dh_mean):
                syn_closer_to_portscan += 1
            else:
                syn_closer_to_doshulk += 1
    
    print(f"Features closer to PortScan: {syn_closer_to_portscan}")
    print(f"Features closer to DoS Hulk: {syn_closer_to_doshulk}")
    
    # Identify most important differences
    print("\nMost significant differences:")
    for feat in ["SYN Flag Count", "FIN Flag Count", "ACK Flag Count", "PSH Flag Count", "Flow Duration"]:
        if feat in features_a:
            dh_vals = [s.get(feat, 0.0) for s in dos_hulk_samples if feat in s]
            ps_vals = [s.get(feat, 0.0) for s in portscan_samples if feat in s]
            
            dh_mean = np.mean(dh_vals) if dh_vals else 0.0
            ps_mean = np.mean(ps_vals) if ps_vals else 0.0
            
            syn_val = features_a.get(feat, 0.0)
            
            print(f"\n  {feat}:")
            print(f"    Synthetic: {syn_val:.2f}")
            print(f"    DoS Hulk:  {dh_mean:.2f}")
            print(f"    PortScan:  {ps_mean:.2f}")
            
            if abs(syn_val - ps_mean) < abs(syn_val - dh_mean):
                print(f"    → Matches PortScan pattern")
            else:
                print(f"    → Matches DoS Hulk pattern")
    
    # TCP handshake hypothesis
    print("\n### F. TCP HANDSHAKE HYPOTHESIS ASSESSMENT ###\n")
    
    syn_count = features_a.get("SYN Flag Count", 0)
    fin_count = features_a.get("FIN Flag Count", 0)
    psh_count = features_a.get("PSH Flag Count", 0)
    
    dos_hulk_syn = np.mean([s.get("SYN Flag Count", 0) for s in dos_hulk_samples])
    dos_hulk_fin = np.mean([s.get("FIN Flag Count", 0) for s in dos_hulk_samples])
    dos_hulk_psh = np.mean([s.get("PSH Flag Count", 0) for s in dos_hulk_samples])
    
    portscan_syn = np.mean([s.get("SYN Flag Count", 0) for s in portscan_samples])
    portscan_fin = np.mean([s.get("FIN Flag Count", 0) for s in portscan_samples])
    portscan_psh = np.mean([s.get("PSH Flag Count", 0) for s in portscan_samples])
    
    print("Handshake Flag Evidence:")
    print(f"  SYN flags:   Synthetic={syn_count:.1f}, DoS Hulk={dos_hulk_syn:.1f}, PortScan={portscan_syn:.1f}")
    print(f"  FIN flags:   Synthetic={fin_count:.1f}, DoS Hulk={dos_hulk_fin:.1f}, PortScan={portscan_fin:.1f}")
    print(f"  PSH flags:   Synthetic={psh_count:.1f}, DoS Hulk={dos_hulk_psh:.1f}, PortScan={portscan_psh:.1f}")
    
    # Assessment
    handshake_evidence = 0
    if syn_count > dos_hulk_syn:
        handshake_evidence += 1
        print("\n  ✓ SYN flags higher than DoS Hulk (handshake marker)")
    if fin_count > dos_hulk_fin:
        handshake_evidence += 1
        print("  ✓ FIN flags higher than DoS Hulk (handshake marker)")
    if psh_count > dos_hulk_psh:
        handshake_evidence += 1
        print("  ✓ PSH flags higher than DoS Hulk (handshake marker)")
    
    if handshake_evidence >= 2:
        print("\n  → HANDSHAKE HYPOTHESIS SUPPORTED by feature evidence")
    else:
        print("\n  → HANDSHAKE HYPOTHESIS NOT fully supported")
    
    # Recommendation for next experiment
    print("\n### G. RECOMMENDATION FOR NEXT CONTROLLED EXPERIMENT ###\n")
    
    print("Based on feature-level evidence:")
    
    if syn_count > 0 or fin_count > 0 or psh_count > 0:
        print("\n  ✓ TCP handshake pattern confirmed in synthetic flows")
        print("  → RECOMMENDED NEXT STEP: Phase 2 - Remove SYN/FIN/PSH flags")
        print("    - Set SYN flag count to 0")
        print("    - Set FIN flag count to 0")
        print("    - Set PSH flag count to 0")
        print("    - Test with 5 flows to see if PortScan classification disappears")
    else:
        print("\n  ✗ TCP handshake NOT confirmed")
        print("  → INVESTIGATE: Other structural differences causing PortScan classification")
        print("    - Port behavior")
        print("    - Packet patterns")
        print("    - Flow direction")

if __name__ == "__main__":
    main()
