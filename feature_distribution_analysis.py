"""
FEATURE DISTRIBUTION ANALYSIS

Compare 77 features across genuine vs synthetic DoS Hulk flows:
- Calculate medians, percentiles, normalized differences
- Rank by largest distribution mismatch
- Cross-reference with XGBoost feature importance
- Identify which feature categories have highest impact

Goal: Determine root cause of synthetic detection failure without blind parameter tuning.
"""

import pandas as pd
import numpy as np
import json
import pickle
import sys
import os

sys.path.insert(0, '.')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

print("=" * 120)
print("FEATURE DISTRIBUTION ANALYSIS: Genuine vs Synthetic DoS Hulk")
print("=" * 120)

# =============================================================================
# PART 1: Extract genuine DoS Hulk features
# =============================================================================

print("\n[PART 1] Extracting Genuine DoS Hulk Features")
print("-" * 120)

csv_file = 'Wednesday-workingHours.pcap_ISCX.csv'
df = pd.read_csv(csv_file)
dos_hulk_rows = df[df[' Label'] == 'DoS Hulk'].copy()

print(f"Loaded {len(dos_hulk_rows)} genuine DoS Hulk rows")

# Load feature names
with open('models/cicids2017/feature_list.json') as f:
    feature_names = json.load(f)

# Load label mapping and models
with open('models/cicids2017/label_mapping.json') as f:
    label_map = json.load(f)
idx_to_label = {int(k): v for k, v in label_map.items()}

with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
    xgb_model = pickle.load(f)

from services.feature_extractor.csv_feature_mapper import CSVFeatureMapper
from services.feature_extractor.flow_aggregator import FlowAggregator
from scapy.all import PcapReader

mapper = CSVFeatureMapper()

# Extract 100 genuine feature vectors
genuine_features = []
sample_size = min(100, len(dos_hulk_rows))

print(f"\nExtracting {sample_size} genuine flows...")
for i in range(sample_size):
    row = dos_hulk_rows.iloc[i]
    feat_dict = mapper.map_csv_row(row)
    feat_array = mapper.to_ordered_array(feat_dict)
    genuine_features.append(feat_array)

genuine_features = np.array(genuine_features, dtype=np.float32)
print(f"  Extracted {len(genuine_features)} feature vectors, shape: {genuine_features.shape}")

# =============================================================================
# PART 2: Extract synthetic DoS Hulk features
# =============================================================================

print("\n[PART 2] Extracting Synthetic DoS Hulk Features")
print("-" * 120)

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap

print("Generating synthetic PCAP...")
pcap_path = 'scratch/feature_analysis_synthetic.pcap'
pcap_abs = generate_dos_hulk_pcap(pcap_path)

print("Processing through FlowAggregator...")
aggregator = FlowAggregator('models/cicids2017/feature_list.json', flow_timeout_seconds=2.0)
synthetic_flows = []
packet_count = 0

try:
    with PcapReader(pcap_abs) as pcap_reader:
        for pkt in pcap_reader:
            packet_count += 1
            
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
    
    remaining = aggregator.flush_all()
    synthetic_flows.extend(remaining)
    
    print(f"  Processed {packet_count} packets")
    print(f"  Generated {len(synthetic_flows)} flows")
    
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Extract synthetic feature vectors
synthetic_features = []
print(f"\nExtracting feature vectors from synthetic flows...")

for i, flow in enumerate(synthetic_flows):
    if isinstance(flow, dict) and 'features' in flow:
        feat_dict = flow['features']
        feat_array = np.array([feat_dict.get(name, 0.0) for name in feature_names], dtype=np.float32)
        synthetic_features.append(feat_array)

synthetic_features = np.array(synthetic_features, dtype=np.float32)
print(f"  Extracted {len(synthetic_features)} feature vectors, shape: {synthetic_features.shape}")

if len(synthetic_features) == 0:
    print("ERROR: No synthetic features extracted!")
    sys.exit(1)

# =============================================================================
# PART 3: Statistical comparison
# =============================================================================

print("\n[PART 3] Feature Distribution Comparison")
print("-" * 120)

# Calculate statistics for each feature
results = []

for feat_idx in range(len(feature_names)):
    feat_name = feature_names[feat_idx]
    
    genuine_vals = genuine_features[:, feat_idx]
    synthetic_vals = synthetic_features[:, feat_idx]
    
    # Statistics
    gen_median = np.median(genuine_vals)
    gen_p10 = np.percentile(genuine_vals, 10)
    gen_p90 = np.percentile(genuine_vals, 90)
    
    syn_median = np.median(synthetic_vals)
    syn_p10 = np.percentile(synthetic_vals, 10)
    syn_p90 = np.percentile(synthetic_vals, 90)
    
    # Normalized difference (handle division by zero)
    if gen_median != 0:
        norm_diff = abs(syn_median - gen_median) / (abs(gen_median) + 1e-6)
    else:
        norm_diff = abs(syn_median - gen_median)
    
    results.append({
        'feature': feat_name,
        'index': feat_idx,
        'gen_median': gen_median,
        'gen_p10': gen_p10,
        'gen_p90': gen_p90,
        'syn_median': syn_median,
        'syn_p10': syn_p10,
        'syn_p90': syn_p90,
        'norm_diff': norm_diff,
        'abs_diff': abs(syn_median - gen_median),
    })

# Sort by normalized difference
results_sorted = sorted(results, key=lambda x: x['norm_diff'], reverse=True)

# =============================================================================
# PART 4: Get XGBoost feature importance
# =============================================================================

print("\n[PART 4] XGBoost Feature Importance")
print("-" * 120)

try:
    # Get feature importance from XGBoost
    importance_scores = xgb_model.get_booster().get_score(importance_type='weight')
    
    # Map feature names to importance
    feature_importance_map = {}
    for feat_name, importance in importance_scores.items():
        # XGBoost uses f0, f1, f2... numbering
        if feat_name.startswith('f'):
            feat_idx = int(feat_name[1:])
            if feat_idx < len(feature_names):
                feature_importance_map[feature_names[feat_idx]] = importance
    
    print(f"Loaded XGBoost feature importance for {len(feature_importance_map)} features")
    
except Exception as e:
    print(f"  WARNING: Could not load feature importance: {e}")
    feature_importance_map = {}

# =============================================================================
# PART 5: Output detailed report
# =============================================================================

print("\n" + "=" * 120)
print("TOP 30 FEATURES BY DISTRIBUTION DIFFERENCE")
print("=" * 120)

print(f"\n{'Rank':<5} {'Feature':<40} {'Gen Median':<15} {'Syn Median':<15} {'Norm Diff':<12} {'XGB Imp':<10}")
print("-" * 120)

for rank, result in enumerate(results_sorted[:30], 1):
    feat_name = result['feature']
    gen_med = result['gen_median']
    syn_med = result['syn_median']
    norm_diff = result['norm_diff']
    xgb_imp = feature_importance_map.get(feat_name, 0)
    
    print(f"{rank:<5} {feat_name:<40} {gen_med:>14.2f} {syn_med:>14.2f} {norm_diff:>11.4f} {xgb_imp:>9.0f}")

# =============================================================================
# PART 6: Categorize features by type
# =============================================================================

print("\n" + "=" * 120)
print("FEATURE CATEGORIES ANALYSIS")
print("=" * 120)

# Categorize features
categories = {
    'Packet Lengths': ['Fwd Packet Length', 'Bwd Packet Length', 'Packet Length'],
    'Packet Counts': ['Total Fwd Packets', 'Total Backward Packets', 'Packets/s'],
    'Byte Counts': ['Bytes', 'Length Total', 'Flow Bytes/s'],
    'IAT (Inter-Arrival Time)': ['IAT', 'Flow IAT'],
    'TCP Flags': ['Flag Count', 'Flags', 'FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'CWE', 'ECE'],
    'Window Size': ['Win', 'window'],
    'Flow Duration': ['Flow Duration', 'Idle', 'Active'],
    'Other': [],
}

# Assign each feature to a category
feature_categories = {}
for result in results_sorted:
    feat_name = result['feature']
    assigned = False
    for category, keywords in categories.items():
        if category != 'Other' and any(kw.lower() in feat_name.lower() for kw in keywords):
            feature_categories[feat_name] = category
            assigned = True
            break
    if not assigned:
        feature_categories[feat_name] = 'Other'

# Calculate average difference per category
category_stats = {}
for category in categories.keys():
    cat_features = [r for r in results_sorted if feature_categories.get(r['feature'], 'Other') == category]
    if len(cat_features) > 0:
        avg_diff = np.mean([r['norm_diff'] for r in cat_features])
        max_diff = max([r['norm_diff'] for r in cat_features])
        category_stats[category] = {
            'count': len(cat_features),
            'avg_diff': avg_diff,
            'max_diff': max_diff,
            'features': [r['feature'] for r in cat_features[:3]]
        }

print(f"\n{'Category':<30} {'Count':<8} {'Avg Diff':<12} {'Max Diff':<12} {'Top 3 Features':<50}")
print("-" * 120)

for category, stats in sorted(category_stats.items(), key=lambda x: x[1]['avg_diff'], reverse=True):
    print(f"{category:<30} {stats['count']:<8} {stats['avg_diff']:>11.4f} {stats['max_diff']:>11.4f} {', '.join(stats['features'][:3]):<50}")

# =============================================================================
# PART 7: Summary and diagnosis
# =============================================================================

print("\n" + "=" * 120)
print("DIAGNOSIS")
print("=" * 120)

# Find which category has the highest average difference
worst_category = max(category_stats.items(), key=lambda x: x[1]['avg_diff'])

print(f"""
Genuine DoS Hulk samples analyzed:  {len(genuine_features)}
Synthetic flows analyzed:            {len(synthetic_features)}
Total features:                      {len(feature_names)}

Largest distribution mismatches:
  1. Category: {worst_category[0]}
     - Average normalized difference: {worst_category[1]['avg_diff']:.4f}
     - Max difference: {worst_category[1]['max_diff']:.4f}
     - Affected features: {worst_category[1]['count']}
     
Top 5 individual features by difference:
""")

for rank, result in enumerate(results_sorted[:5], 1):
    print(f"  {rank}. {result['feature']:<40} norm_diff={result['norm_diff']:.4f}")

print(f"""
INTERPRETATION:
  The "{worst_category[0]}" category shows the largest divergence between
  genuine and synthetic flows. This is the primary cause of XGBoost detection failure.
  
  Recommended focus for generator modification:
  - Review the implementation of {worst_category[0]}-related features
  - Compare synthetic generation against genuine traffic patterns
  - Adjust generator parameters to match the genuine distribution
""")

# =============================================================================
# PART 8: Export detailed results
# =============================================================================

print("\n[PART 8] Exporting Detailed Results")
print("-" * 120)

results_df = pd.DataFrame(results_sorted)
results_df.to_csv('scratch/feature_distribution_analysis.csv', index=False)
print(f"  Saved detailed results to: scratch/feature_distribution_analysis.csv")

# Create summary
summary = {
    'genuine_samples': len(genuine_features),
    'synthetic_flows': len(synthetic_features),
    'worst_category': worst_category[0],
    'worst_category_avg_diff': float(worst_category[1]['avg_diff']),
    'top_5_features': [
        {
            'feature': results_sorted[i]['feature'],
            'norm_diff': float(results_sorted[i]['norm_diff']),
            'gen_median': float(results_sorted[i]['gen_median']),
            'syn_median': float(results_sorted[i]['syn_median']),
        }
        for i in range(min(5, len(results_sorted)))
    ]
}

with open('scratch/feature_analysis_summary.json', 'w') as f:
    json.dump(summary, f, indent=2)

print(f"  Saved summary to: scratch/feature_analysis_summary.json")

print("\n" + "=" * 120)
print("ANALYSIS COMPLETE")
print("=" * 120)
