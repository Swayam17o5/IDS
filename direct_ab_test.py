"""
DIRECT A/B TEST: Bypass replay service, directly use FlowAggregator

1. Generate synthetic PCAP
2. Process packets through FlowAggregator directly
3. Extract resulting flow features
4. Compare vs genuine DoS Hulk
5. Run XGBoost inference
"""

import pandas as pd
import numpy as np
import json
import pickle
import sys
import os

sys.path.insert(0, '.')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

print("=" * 100)
print("DIRECT A/B TEST: Synthetic vs Genuine DoS Hulk Features")
print("=" * 100)

# =============================================================================
# PART 1: Genuine DoS Hulk reference data
# =============================================================================

print("\n[PART 1] Genuine CICIDS2017 Reference Data")
print("-" * 100)

csv_file = 'Wednesday-workingHours.pcap_ISCX.csv'
df = pd.read_csv(csv_file)
dos_hulk_rows = df[df[' Label'] == 'DoS Hulk']

print(f"Loaded {len(dos_hulk_rows)} genuine DoS Hulk rows")

# Load models and features
with open('models/cicids2017/label_mapping.json') as f:
    label_map = json.load(f)
idx_to_label = {int(k): v for k, v in label_map.items()}

with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
    xgb_model = pickle.load(f)

with open('models/cicids2017/feature_list.json') as f:
    feature_names = json.load(f)

from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper
mapper = CSVFeatureMapper()

# Extract genuine feature vectors (5 samples)
genuine_vectors = []
print("\nGeinine samples:")
for i in range(5):
    row = dos_hulk_rows.iloc[i]
    feat_dict = mapper.map_csv_row(row)
    feat_array = mapper.to_ordered_array(feat_dict)
    genuine_vectors.append(feat_array)
    
    # Predict
    pred_idx = int(xgb_model.predict([feat_array])[0])
    pred_prob = xgb_model.predict_proba([feat_array])[0]
    pred_label = idx_to_label[pred_idx]
    confidence = pred_prob[pred_idx]
    
    print(f"  Row {i}: {pred_label:20s} conf={confidence:.4f}")

genuine_vectors = np.array(genuine_vectors, dtype=np.float32)
genuine_mean = np.mean(genuine_vectors, axis=0)

print(f"\nReference mean vector: computed from {len(genuine_vectors)} genuine DoS Hulk rows")

# =============================================================================
# PART 2: Generate and process synthetic PCAP
# =============================================================================

print("\n[PART 2] Synthetic PCAP Generation and Processing")
print("-" * 100)

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap
from services.feature_extractor.flow_aggregator import FlowAggregator
from scapy.all import PcapReader

print("Generating synthetic PCAP...")
pcap_path = 'scratch/direct_ab_test_synthetic.pcap'
pcap_abs = generate_dos_hulk_pcap(pcap_path)
print(f"  Generated: {pcap_abs}")

print("\nProcessing synthetic PCAP through FlowAggregator...")

# Initialize FlowAggregator
aggregator = FlowAggregator('models/cicids2017/feature_list.json', flow_timeout_seconds=2.0)

# Process packets
synthetic_flows = []
packet_count = 0

try:
    with PcapReader(pcap_abs) as pcap_reader:
        for pkt in pcap_reader:
            packet_count += 1
            
            # Extract layer information
            if not pkt.haslayer('IP'):
                continue
            
            from scapy.layers.inet import IP, TCP, UDP
            
            ip = pkt['IP']
            proto = ip.proto
            src_ip = ip.src
            dst_ip = ip.dst
            src_port = 0
            dst_port = 0
            tcp_flags = 0
            win_size = 0
            hdr_len = 20
            
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = int(tcp.flags)
                win_size = tcp.window
                hdr_len = tcp.dataofs * 4 if tcp.dataofs else 20
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                hdr_len = 8
            
            ts = float(pkt.time)
            length = len(pkt)
            
            # Process through aggregator
            completed_flow = aggregator.process_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                length=length,
                timestamp=ts,
                tcp_flags=tcp_flags,
                win_size=win_size,
                header_len=hdr_len
            )
            
            if completed_flow:
                synthetic_flows.append(completed_flow)
    
    # Flush remaining flows
    remaining = aggregator.flush_all()
    synthetic_flows.extend(remaining)
    
    print(f"  Processed {packet_count} packets")
    print(f"  Generated {len(synthetic_flows)} flows")
    
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# =============================================================================
# PART 3: Extract synthetic feature vectors
# =============================================================================

print("\n[PART 3] Synthetic Feature Extraction and Inference")
print("-" * 100)

synthetic_vectors = []
print("\nSynthetic flows:")

for i, flow in enumerate(synthetic_flows[:5]):
    # Extract features from flow dict
    if isinstance(flow, dict) and 'features' in flow:
        # Flow is a completed dict with 'features' key
        feat_dict = flow['features']
        feat_array = np.array([feat_dict.get(name, 0.0) for name in feature_names], dtype=np.float32)
    else:
        print(f"  Flow {i}: Unexpected format: {type(flow)}, keys: {flow.keys() if isinstance(flow, dict) else 'N/A'}")
        continue
    
    synthetic_vectors.append(feat_array)
    
    # Predict
    try:
        pred_idx = int(xgb_model.predict([feat_array])[0])
        pred_prob = xgb_model.predict_proba([feat_array])[0]
        pred_label = idx_to_label[pred_idx]
        confidence = pred_prob[pred_idx]
        
        print(f"  Flow {i}: {pred_label:20s} conf={confidence:.4f}")
    except Exception as e:
        print(f"  Flow {i}: Prediction error: {e}")

if len(synthetic_vectors) > 0:
    synthetic_vectors = np.array(synthetic_vectors, dtype=np.float32)
    synthetic_mean = np.mean(synthetic_vectors, axis=0)
    
    # =============================================================================
    # PART 4: Detailed comparison
    # =============================================================================
    
    print("\n[PART 4] Feature Comparison: Synthetic vs Genuine")
    print("-" * 100)
    
    diff = np.abs(synthetic_mean - genuine_mean)
    top_idx = np.argsort(diff)[-10:][::-1]
    
    print(f"\nTop 10 differing features:")
    print(f"{'Feature':<40} {'Genuine':<12} {'Synthetic':<12} {'Diff':<12}")
    print("-" * 76)
    
    for j in top_idx:
        fname = feature_names[j]
        gen_val = genuine_mean[j]
        syn_val = synthetic_mean[j]
        diff_val = diff[j]
        
        print(f"{fname:<40} {gen_val:>11.2f} {syn_val:>11.2f} {diff_val:>11.2f}")
    
    # =============================================================================
    # PART 5: Summary
    # =============================================================================
    
    print("\n" + "=" * 100)
    print("SUMMARY")
    print("=" * 100)
    
    rmse = np.sqrt(np.mean((synthetic_mean - genuine_mean)**2))
    mae = np.mean(diff)
    
    print(f"""
Genuine DoS Hulk (CSV):
  - {len(genuine_vectors)} samples
  - XGBoost confidence: mean={np.mean([xgb_model.predict_proba([v])[0][4] for v in genuine_vectors]):.4f}

Synthetic PCAP (FlowAggregator):
  - {len(synthetic_flows)} flows generated from {packet_count} packets
  - {len(synthetic_vectors)} feature vectors extracted
  - XGBoost predictions: see above
  
Feature Similarity:
  - RMSE: {rmse:.4f}
  - MAE: {mae:.4f}
  
Observations:
  - Differences indicate which parameters to tune
  - Large differences in timing-based features suggest IAT/duration issues
  - Large differences in size-based features suggest packet payload issues
  
Conclusion:
  If synthetic XGBoost confidence is HIGH (>0.80): Parameters are good
  If synthetic XGBoost confidence is LOW (<0.80): Tune parameters per top differing features
""")
else:
    print("\nERROR: No synthetic vectors extracted!")

print("=" * 100)
