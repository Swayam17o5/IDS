"""
Step 1: Baseline Feature Vector Comparison
Extract flow 189 from the production database (all 77 features)
Load genuine CICIDS2017 DoS Hulk samples
For each of the 77 features, calculate:
  a) Synthetic value (flow 189)
  b) Genuine median, mean, min, max, std
  c) Normalized difference
  d) Whether changing IAT_S would change this feature
  e) XGBoost feature importance if available
"""

import os
import sys
import json
import sqlite3
import numpy as np
import pandas as pd
from pathlib import Path

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Import dependencies
try:
    import xgboost as xgb
    import pickle
except ImportError:
    print("WARNING: XGBoost or pickle not available")

from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper

# Paths
DB_PATH = os.path.join(PROJECT_ROOT, "nids.db")
CSV_PATH = os.path.join(PROJECT_ROOT, "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
FEATURE_LIST_PATH = os.path.join(PROJECT_ROOT, "models", "cicids2017", "feature_list.json")
XGB_MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "cicids2017", "xgboost_cicids2017.pkl")
OUTPUT_DIR = os.path.dirname(__file__)

def load_feature_list():
    """Load the 77 feature names in canonical order."""
    with open(FEATURE_LIST_PATH, "r") as f:
        return json.load(f)

def load_xgboost_model():
    """Load XGBoost model and return feature importances."""
    try:
        with open(XGB_MODEL_PATH, "rb") as f:
            model = pickle.load(f)
        # Get feature importances (gain-based)
        importances = model.get_booster().get_score(importance_type="gain")
        return model, importances
    except Exception as e:
        print(f"WARNING: Could not load XGBoost model: {e}")
        return None, {}

def extract_flow_189_from_db():
    """Extract flow ID 189 from the production database with all 77 features."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Join flows and predictions tables
        cursor.execute(
            """SELECT f.flow_id, f.features_json, p.predicted_label, p.confidence 
               FROM flows f 
               LEFT JOIN predictions p ON f.id = p.flow_id 
               WHERE f.flow_id = '189' LIMIT 1"""
        )
        row = cursor.fetchone()
        conn.close()
        
        if row is None:
            print("ERROR: Flow 189 not found in database")
            return None
        
        # Parse features JSON
        features_dict = json.loads(row["features_json"]) if row["features_json"] else {}
        pred = row["predicted_label"] or "Unknown"
        conf = row["confidence"] or 0.0
        print(f"Flow 189 extracted: prediction={pred}, confidence={conf:.4f}")
        return features_dict, pred, conf
    except Exception as e:
        print(f"ERROR extracting flow 189 from DB: {e}")
        import traceback
        traceback.print_exc()
        return None

def load_genuine_dos_hulk_samples(n_samples=50):
    """Load genuine CICIDS2017 DoS Hulk samples from CSV."""
    try:
        print(f"Loading DoS Hulk samples from {CSV_PATH}...")
        df = pd.read_csv(CSV_PATH, low_memory=False)
        
        # Filter for DoS Hulk (check various label column names)
        dos_hulk_rows = df[df.iloc[:, -1] == "DoS Hulk"]
        
        if len(dos_hulk_rows) == 0:
            # Try alternate label column name
            dos_hulk_rows = df[df.iloc[:, -1].str.contains("DoS.*Hulk", regex=True, na=False)]
        
        print(f"Found {len(dos_hulk_rows)} DoS Hulk flows in CSV")
        
        # Sample first n
        sample_rows = dos_hulk_rows.head(n_samples)
        
        # Convert each row to 77-feature vector
        mapper = CSVFeatureMapper()
        feature_vectors = []
        for idx, (_, row) in enumerate(sample_rows.iterrows()):
            try:
                fv = mapper.map_row_to_canonical_features(row)
                feature_vectors.append(fv)
            except Exception as e:
                print(f"  Warning: Could not map row {idx}: {e}")
        
        print(f"Successfully converted {len(feature_vectors)} DoS Hulk samples to feature vectors")
        return feature_vectors
    except Exception as e:
        print(f"ERROR loading DoS Hulk samples: {e}")
        return []

def analyze_features(synthetic_vector, genuine_vectors, feature_list, xgb_importances):
    """Analyze each feature across synthetic and genuine samples."""
    
    results = []
    genuine_df = pd.DataFrame(genuine_vectors)
    
    for feature_idx, feature_name in enumerate(feature_list):
        synthetic_val = synthetic_vector.get(feature_name, 0.0)
        
        # Get genuine stats
        if feature_name in genuine_df.columns:
            genuine_vals = genuine_df[feature_name].dropna()
        else:
            genuine_vals = pd.Series(dtype=float)
        
        genuine_median = genuine_vals.median() if len(genuine_vals) > 0 else 0.0
        genuine_mean = genuine_vals.mean() if len(genuine_vals) > 0 else 0.0
        genuine_std = genuine_vals.std() if len(genuine_vals) > 0 else 1e-6
        genuine_min = genuine_vals.min() if len(genuine_vals) > 0 else 0.0
        genuine_max = genuine_vals.max() if len(genuine_vals) > 0 else 0.0
        
        # Normalized difference
        norm_diff = (synthetic_val - genuine_median) / (genuine_std + 1e-6)
        
        # Determine if IAT_S-dependent
        iat_dependent = "IAT" in feature_name or "Duration" in feature_name or "Packets/s" in feature_name or "Bytes/s" in feature_name
        
        # Get XGBoost importance
        xgb_imp = xgb_importances.get(f"f{feature_idx}", 0.0)
        
        results.append({
            "rank": feature_idx + 1,
            "feature_name": feature_name,
            "synthetic_value": float(synthetic_val),
            "genuine_median": float(genuine_median),
            "genuine_mean": float(genuine_mean),
            "genuine_std": float(genuine_std),
            "genuine_min": float(genuine_min),
            "genuine_max": float(genuine_max),
            "normalized_difference": float(norm_diff),
            "iat_s_dependent": iat_dependent,
            "xgboost_importance": float(xgb_imp),
            "abs_norm_diff": float(abs(norm_diff))
        })
    
    # Sort by absolute normalized difference (largest mismatches first)
    results.sort(key=lambda x: x["abs_norm_diff"], reverse=True)
    
    return results

def main():
    print("=" * 80)
    print("STEP 1: BASELINE FEATURE VECTOR COMPARISON")
    print("=" * 80)
    
    # Load feature list and model
    feature_list = load_feature_list()
    xgb_model, xgb_importances = load_xgboost_model()
    print(f"Loaded {len(feature_list)} feature names")
    print(f"Loaded XGBoost with {len(xgb_importances)} importance scores")
    
    # Extract flow 189 and genuine samples
    flow_189_result = extract_flow_189_from_db()
    if flow_189_result is None:
        print("ERROR: Could not extract flow 189")
        return
    
    flow_189_features, flow_189_pred, flow_189_conf = flow_189_result
    genuine_vectors = load_genuine_dos_hulk_samples(n_samples=50)
    
    if len(genuine_vectors) == 0:
        print("ERROR: Could not load genuine DoS Hulk samples")
        return
    
    # Analyze all 77 features
    analysis = analyze_features(flow_189_features, genuine_vectors, feature_list, xgb_importances)
    
    # Print summary
    print("\n" + "=" * 80)
    print("TOP 20 MISMATCHED FEATURES (by normalized difference)")
    print("=" * 80)
    for i, feat in enumerate(analysis[:20]):
        print(
            f"{i+1:2d}. {feat['feature_name']:40s} "
            f"Synthetic={feat['synthetic_value']:12.2f}  "
            f"Genuine Med={feat['genuine_median']:12.2f}  "
            f"Norm Diff={feat['normalized_difference']:8.2f}  "
            f"IAT-Dep={feat['iat_s_dependent']}"
        )
    
    # Print critical features
    print("\n" + "=" * 80)
    print("CRITICAL TEMPORAL FEATURES")
    print("=" * 80)
    critical_features = ["Flow Duration", "Fwd IAT Mean", "Bwd IAT Mean", "Flow IAT Mean", 
                        "Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"]
    for feat_name in critical_features:
        feat = next((f for f in analysis if f["feature_name"] == feat_name), None)
        if feat:
            print(
                f"{feat['feature_name']:40s}: "
                f"Synthetic={feat['synthetic_value']:15.2f}, "
                f"Genuine Median={feat['genuine_median']:15.2f}, "
                f"Ratio={feat['synthetic_value']/(feat['genuine_median']+1e-6):10.2f}x, "
                f"Norm Diff={feat['normalized_difference']:8.2f}"
            )
    
    # Save full results to JSON
    output_file = os.path.join(OUTPUT_DIR, "iat_step1_results.json")
    with open(output_file, "w") as f:
        json.dump({
            "flow_189_prediction": flow_189_pred,
            "flow_189_confidence": flow_189_conf,
            "genuine_sample_count": len(genuine_vectors),
            "feature_count": len(analysis),
            "analysis": analysis
        }, f, indent=2)
    
    print(f"\n✓ Full results saved to: {output_file}")

if __name__ == "__main__":
    main()
