#!/usr/bin/env python3
"""
Manual feature diagnostic: Compare flow 189 vs genuine DoS Hulk
"""
import os, sys, json, sqlite3
import numpy as np
from collections import defaultdict

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

print("="*80)
print("FEATURE DIAGNOSTIC: Flow 189 (Synthetic) vs Genuine DoS Hulk")
print("="*80)

# 1. Extract flow 189 from production DB
print("\n[Step 1] Extracting flow 189 from production database...")
from database.db import SessionLocal
from database.models import DBFlow

db = SessionLocal()
flow_189 = db.query(DBFlow).filter(DBFlow.id == 189).first()

if not flow_189:
    print("ERROR: Flow 189 not found in database")
    db.close()
    sys.exit(1)

print(f"  Found: {flow_189.src_ip} → {flow_189.dst_ip}")

flow_189_features = flow_189.features_json
print(f"  Features: {len(flow_189_features)} keys")

db.close()

# 2. Load genuine DoS Hulk baseline from CICIDS2017
print("\n[Step 2] Loading genuine DoS Hulk samples from CICIDS2017...")
cicids_db_path = os.path.join(PROJECT_ROOT, "scratch", "cicids2017_sample.db")

if not os.path.exists(cicids_db_path):
    print(f"ERROR: CICIDS2017 database not found at {cicids_db_path}")
    sys.exit(1)

conn = sqlite3.connect(cicids_db_path)
c = conn.cursor()

# Get sample of genuine DoS Hulk flows
c.execute("""
    SELECT * FROM cicids2017_flows 
    WHERE label = 'DoS Hulk' 
    LIMIT 10
""")
rows = c.fetchall()

if not rows:
    print("ERROR: No DoS Hulk flows found in CICIDS2017 database")
    conn.close()
    sys.exit(1)

# Get column names
c.execute("PRAGMA table_info(cicids2017_flows)")
columns = [col[1] for col in c.fetchall()]

print(f"  Found {len(rows)} genuine DoS Hulk flows")
print(f"  Features available: {len(columns)} columns")

# Convert rows to dicts
genuine_flows = []
for row in rows:
    flow_dict = dict(zip(columns, row))
    genuine_flows.append(flow_dict)

conn.close()

# 3. Identify shared feature names
print("\n[Step 3] Aligning feature names...")
synthetic_features = set(flow_189_features.keys())
genuine_features = set(genuine_flows[0].keys())

# Common features
common_features = sorted(synthetic_features & genuine_features)
print(f"  Common features: {len(common_features)}")

# Calculate statistics for genuine DoS Hulk
print("\n[Step 4] Computing genuine DoS Hulk baseline statistics...")
genuine_stats = {}
for feat in common_features:
    values = [f.get(feat, 0) for f in genuine_flows if f.get(feat) is not None]
    values = [v for v in values if isinstance(v, (int, float)) and v >= -1e10]
    
    if values:
        genuine_stats[feat] = {
            'min': min(values),
            'max': max(values),
            'mean': np.mean(values),
            'std': np.std(values) if len(values) > 1 else 0,
            'median': np.median(values)
        }

print(f"  Computed stats for {len(genuine_stats)} features")

# 5. Calculate mismatches
print("\n[Step 5] Computing normalized differences...")
mismatches = []

for feat in common_features:
    if feat not in genuine_stats:
        continue
    
    syn_val = flow_189_features.get(feat, 0)
    gen_stat = genuine_stats[feat]
    
    if not isinstance(syn_val, (int, float)):
        continue
    
    gen_median = gen_stat['median']
    gen_std = gen_stat['std'] + 1e-6
    
    diff = syn_val - gen_median
    norm_diff = abs(diff) / gen_std
    
    # Percentile rank
    genuine_vals = [f.get(feat, 0) for f in genuine_flows if f.get(feat) is not None]
    if genuine_vals:
        percentile = sum(1 for v in genuine_vals if v <= syn_val) / len(genuine_vals) * 100
    else:
        percentile = 50
    
    mismatches.append({
        'feature': feat,
        'synthetic': syn_val,
        'genuine_median': gen_median,
        'genuine_mean': gen_stat['mean'],
        'genuine_std': gen_stat['std'],
        'diff': diff,
        'norm_diff': norm_diff,
        'percentile': percentile
    })

# Sort by normalized difference
mismatches.sort(key=lambda x: x['norm_diff'], reverse=True)

# 6. Print results
print("\n" + "="*80)
print("TOP 15 MISMATCHED FEATURES")
print("="*80)
print(f"{'Feature':<40} {'Synthetic':<12} {'Genuine Median':<15} {'Norm Diff':<10} {'%ile':<6}")
print("-"*100)

for i, m in enumerate(mismatches[:15]):
    print(f"{m['feature']:<40} {m['synthetic']:<12.2f} {m['genuine_median']:<15.2f} {m['norm_diff']:<10.2f} {m['percentile']:<6.1f}%")

# 7. Map to generator parameters
print("\n" + "="*80)
print("FEATURE → GENERATOR PARAMETER MAPPING")
print("="*80)

parameter_map = {
    'Flow Duration': 'Total flow time (IAT_S * packet_count, flow timeout)',
    'Total Fwd Packets': 'Number of forward packets (12 in current generator)',
    'Total Backward Packets': 'Number of backward packets (depends on responses)',
    'Fwd Packets Length Total': 'GET payload size, number of requests',
    'Bwd Packets Length Total': 'Response payload size (_RESP_BODY, _RESP_503)',
    'Fwd Packet Length Min': 'GET minimum size (get_template formatting)',
    'Fwd Packet Length Max': 'GET maximum size (get_template formatting)',
    'Fwd Packet Length Mean': 'GET average size (get_template formatting)',
    'Fwd Packet Length Std': 'GET payload variance (all identical templates)',
    'Bwd Packet Length Min': 'Response minimum size (_RESP_BODY, _RESP_503)',
    'Bwd Packet Length Max': 'Response maximum size (_RESP_BODY, _RESP_503)',
    'Bwd Packet Length Mean': 'Average response size (mix of 200 OK and 503)',
    'Fwd IAT Mean': 'Mean interval between forward packets (IAT_S ± jitter)',
    'Fwd IAT Std': 'Forward IAT variance (IAT_JITTER_SD)',
    'Fwd IAT Min': 'Minimum forward interval (MIN_IAT)',
    'Bwd IAT Mean': 'Mean interval between responses (IAT_S ± jitter)',
    'Bwd IAT Std': 'Backward IAT variance (IAT_JITTER_SD)',
    'Bwd IAT Min': 'Minimum backward interval (MIN_IAT)',
    'Flow IAT Mean': 'Overall flow spacing (IAT_S)',
    'Flow IAT Min': 'Overall minimum spacing (MIN_IAT)',
    'ACK Flag Count': 'Number of ACK packets (3-way hs + in-loop ACKs)',
    'PSH Flag Count': 'Number of PSH packets (GET and response packets)',
    'SYN Flag Count': 'Number of SYN packets (should be 2: SYN, SYN-ACK)',
    'FIN Flag Count': 'Number of FIN packets (should be 1: FIN-ACK)',
    'Packet Length Min': '_pkt_no_payload() usage (ACKs: 0 bytes, others: 54+)',
    'Packet Length Max': 'Largest payload (response packets)',
    'Init Fwd Win Bytes': 'atk_win variable (29200)',
    'Init Bwd Win Bytes': 'victim_win variable (235 - flow_idx * 10)',
}

print("\nTop features and their generator controls:\n")
for i, m in enumerate(mismatches[:5]):
    feat = m['feature']
    param = parameter_map.get(feat, 'UNKNOWN')
    print(f"{i+1}. {feat}")
    print(f"   Synthetic: {m['synthetic']:.2f} | Genuine median: {m['genuine_median']:.2f} | Norm diff: {m['norm_diff']:.2f}")
    print(f"   Controlled by: {param}\n")

# Save detailed results
output_file = os.path.join(PROJECT_ROOT, "scratch", "manual_diagnostic_results.json")
with open(output_file, 'w') as f:
    json.dump({
        'flow_189_features': flow_189_features,
        'top_mismatches': [
            {k: v for k, v in m.items() if k != 'synthetic' or isinstance(v, (int, float))}
            for m in mismatches[:15]
        ],
        'parameter_map': parameter_map
    }, f, indent=2, default=str)

print(f"\nDetailed results saved to: {output_file}")
