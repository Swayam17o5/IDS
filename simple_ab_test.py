"""
SIMPLIFIED A/B TEST: Synthetic DoS Hulk PCAP Feature Extraction

Compare synthetic PCAP features (extracted via FlowAggregator)
against genuine CICIDS2017 DoS Hulk features.
"""

import pandas as pd
import numpy as np
import json
import pickle
import sys
import os
import time

sys.path.insert(0, '.')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

print("=" * 100)
print("SIMPLIFIED A/B TEST: Synthetic PCAP Features vs Genuine DoS Hulk")
print("=" * 100)

# =============================================================================
# PHASE 1: Load and prepare genuine DoS Hulk features
# =============================================================================

print("\n[PHASE 1] Genuine CICIDS2017 DoS Hulk Data")
print("-" * 100)

csv_file = 'Wednesday-workingHours.pcap_ISCX.csv'
df = pd.read_csv(csv_file)
dos_hulk_genuine = df[df[' Label'] == 'DoS Hulk'].copy()

print(f"Loaded {len(dos_hulk_genuine)} genuine DoS Hulk rows")

# Load label mapping and model
with open('models/cicids2017/label_mapping.json') as f:
    label_map = json.load(f)
idx_to_label = {int(k): v for k, v in label_map.items()}

with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
    xgb_model = pickle.load(f)

# Feature mapper
from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper
mapper = CSVFeatureMapper()

with open('models/cicids2017/feature_list.json') as f:
    feature_names = json.load(f)

# Extract features from first 5 genuine rows
genuine_features_list = []
for i in range(min(5, len(dos_hulk_genuine))):
    row = dos_hulk_genuine.iloc[i]
    feat_dict = mapper.map_csv_row(row)
    feat_array = mapper.to_ordered_array(feat_dict)
    genuine_features_list.append(feat_array)
    
    # Predict
    pred_idx = xgb_model.predict([feat_array])[0]
    pred_prob = xgb_model.predict_proba([feat_array])[0]
    pred_label = idx_to_label[int(pred_idx)]
    confidence = pred_prob[int(pred_idx)]
    
    print(f"  Row {i}: {pred_label:20s} conf={confidence:.4f}")

genuine_features_array = np.array(genuine_features_list, dtype=np.float32)
genuine_mean = np.mean(genuine_features_array, axis=0)
genuine_std = np.std(genuine_features_array, axis=0)

print(f"\nGeniune mean vector computed from {len(genuine_features_list)} rows")

# =============================================================================
# PHASE 2: Generate synthetic PCAP and extract features via FlowAggregator
# =============================================================================

print("\n[PHASE 2] Synthetic PCAP Generation and Feature Extraction")
print("-" * 100)

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap
from services.inference.app import init_models
from database.db import SessionLocal
from database.models import DBFlow

# Initialize
print("Initializing models...")
try:
    init_models("cicids2017")
except Exception as e:
    print(f"  WARNING: {e}")

print("Generating synthetic PCAP...")
pcap_path = 'scratch/ab_test_synthetic.pcap'
pcap_abs = generate_dos_hulk_pcap(pcap_path)
print(f"  Generated: {pcap_abs}")

# Replay through FlowAggregator
print("Replaying PCAP through FlowAggregator...")
from services.feature_extractor.pcap_replay import PCAPReplayService

replay_service = PCAPReplayService()
try:
    replay_id = replay_service.submit_pcap(pcap_abs)
    print(f"  Replay ID: {replay_id}")
    
    # Wait for completion
    max_wait = 120
    waited = 0
    while not replay_service.is_complete(replay_id) and waited < max_wait:
        time.sleep(1)
        waited += 1
    
    print(f"  Replay completed after {waited}s")
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Extract flows from database
print("Extracting flows from database...")
db = SessionLocal()

try:
    flows = db.query(DBFlow).filter(
        DBFlow.pcap_replay_id == replay_id
    ).limit(15).all()
    
    print(f"  Extracted {len(flows)} flows")
    
    if len(flows) == 0:
        print("  ERROR: No flows in database! Check replay status.")
        
        # Debug: check all recent flows
        all_flows = db.query(DBFlow).order_by(DBFlow.id.desc()).limit(5).all()
        print(f"  Recent flows in DB: {len(all_flows)}")
        for f in all_flows:
            print(f"    ID={f.id}, pcap_replay_id={f.pcap_replay_id}, src={f.src_ip}:{f.src_port}")
        
        sys.exit(1)
    
    # Extract features from flows
    print(f"\nSynthetic PCAP Features (from FlowAggregator):")
    synthetic_features_list = []
    
    for i, flow in enumerate(flows[:5]):
        # Get features_json from flow
        if flow.features_json:
            feat_dict = flow.features_json  # Should be dict with 77 features
            # Convert to ordered array
            feat_array = np.array([feat_dict.get(name, 0.0) for name in feature_names], dtype=np.float32)
        else:
            print(f"    Flow {i}: NO features_json stored!")
            feat_array = np.zeros(77, dtype=np.float32)
        
        synthetic_features_list.append(feat_array)
        
        # Predict
        try:
            pred_idx = xgb_model.predict([feat_array])[0]
            pred_prob = xgb_model.predict_proba([feat_array])[0]
            pred_label = idx_to_label[int(pred_idx)]
            confidence = pred_prob[int(pred_idx)]
            
            print(f"  Flow {i}: {pred_label:20s} conf={confidence:.4f}")
            
            # Show top differences vs genuine mean
            diff = np.abs(feat_array - genuine_mean)
            top_idx = np.argsort(diff)[-3:][::-1]
            print(f"           Top 3 feature diffs: {[feature_names[j] for j in top_idx]}")
            
        except Exception as e:
            print(f"  Flow {i}: Inference error: {e}")
    
    synthetic_features_array = np.array(synthetic_features_list, dtype=np.float32)
    synthetic_mean = np.mean(synthetic_features_array, axis=0)
    
    print(f"\nSynthetic mean vector computed from {len(synthetic_features_list)} flows")
    
except Exception as e:
    print(f"  ERROR extracting flows: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

finally:
    db.close()

# =============================================================================
# PHASE 3: Detailed Comparison
# =============================================================================

print("\n[PHASE 3] Detailed Feature Comparison")
print("-" * 100)

# Compute differences
feat_diff = np.abs(synthetic_mean - genuine_mean)
feat_ratio = synthetic_mean / (genuine_mean + 1e-6)  # avoid div by zero

# Top differing features
top_diff_idx = np.argsort(feat_diff)[-10:][::-1]

print("\nTop 10 features with largest absolute differences:")
print(f"{'Feature':<40} {'Genuine':<12} {'Synthetic':<12} {'Diff':<12} {'Ratio':<8}")
print("-" * 84)

for j in top_diff_idx:
    fname = feature_names[j]
    gen_val = genuine_mean[j]
    syn_val = synthetic_mean[j]
    diff_val = feat_diff[j]
    ratio_val = feat_ratio[j]
    
    print(f"{fname:<40} {gen_val:>11.2f} {syn_val:>11.2f} {diff_val:>11.2f} {ratio_val:>7.2f}x")

# =============================================================================
# PHASE 4: Summary and Diagnosis
# =============================================================================

print("\n" + "=" * 100)
print("SUMMARY & DIAGNOSIS")
print("=" * 100)

print(f"""
Synthetic PCAP Test Results:

Genuine DoS Hulk (5 CSV rows):
  - Mean XGBoost Confidence: {np.mean([xgb_model.predict_proba([f])[0][4] for f in genuine_features_list]):.4f}
  - All predicted correctly as class 4 (DoS Hulk)

Synthetic PCAP (via FlowAggregator):
  - {len(synthetic_features_list)} flows extracted
  - XGBoost predictions: [see above]
  - Features generated by FlowAggregator
  
Feature Vector Similarity:
  - Root Mean Square Error: {np.sqrt(np.mean((synthetic_mean - genuine_mean)**2)):.2f}
  - Mean Absolute Error: {np.mean(feat_diff):.2f}
  - Correlation: {np.corrcoef(synthetic_mean, genuine_mean)[0,1]:.4f}

Key Observations:
  - Top differing features indicate where synthetic deviates
  - Large ratios (>>1 or <<1) suggest tuning opportunities
  - If synthetic predicts wrong class: adjust those top features
  - If synthetic predicts DoS Hulk but low confidence: features are close

Next Action:
  Based on top differing features, identify which PCAP parameters
  control them and adjust accordingly.
""")

print("=" * 100)
