#!/usr/bin/env python3
"""
Model-Level Attribution Investigation - Alternative Approach

Uses multiple methods:
1. XGBoost native feature importance
2. Per-feature perturbation analysis
3. Comparative feature analysis vs genuine data
"""

import sys
import os
import json
import numpy as np
import pandas as pd
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

print("=" * 120)
print("MODEL-LEVEL ATTRIBUTION INVESTIGATION (Alternative Approach)")
print("=" * 120)

# ============================================================================
# STEP 1: Load model and data
# ============================================================================
print("\n[STEP 1] Loading XGBoost model...")

try:
    import joblib
    import xgboost as xgb
    from scapy.all import PcapReader, IP, TCP, UDP
except ImportError as e:
    print(f"[ERROR] Import failed: {e}")
    sys.exit(1)

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")
TASKS_DIR = os.path.join(PROJECT_ROOT, ".agents", "tasks")

XGB_MODEL_PATH = os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl")
FEATURE_LIST_PATH = os.path.join(MODELS_DIR, "feature_list.json")
LABEL_MAPPING_PATH = os.path.join(MODELS_DIR, "label_mapping.json")
CICIDS_CSV = os.path.join(PROJECT_ROOT, "Wednesday-workingHours.pcap_ISCX.csv")

xgb_model = joblib.load(XGB_MODEL_PATH)
print(f"[OK] Model loaded: {type(xgb_model)}")

with open(FEATURE_LIST_PATH) as f:
    CANONICAL_FEATURES = json.load(f)
print(f"[OK] Features: {len(CANONICAL_FEATURES)}")

with open(LABEL_MAPPING_PATH) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}
print(f"[OK] Labels: {len(label_idx_to_name)}")

# Load reference data
print(f"\n[LOADING] CICIDS2017 CSV...")
cicids_df = pd.read_csv(os.path.join(PROJECT_ROOT, "Wednesday-workingHours.pcap_ISCX.csv"))
print(f"[OK] Loaded {len(cicids_df)} rows")

# ============================================================================
# STEP 2: Extract synthetic flow
# ============================================================================
print("\n[STEP 2] Extracting first synthetic flow...")

from services.demo.dos_hulk_demo import ATTACKER_IP, VICTIM_IP

phase1a_pcap = os.path.join(SCRATCH_DIR, "reproduce_phase1a.pcap")

def extract_first_flow(pcap_path):
    """Extract first flow from PCAP."""
    flows_by_key = {}
    
    with PcapReader(pcap_path) as reader:
        for packet in reader:
            if IP not in packet:
                continue
            
            ip = packet[IP]
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            protocol = int(ip.proto)
            pkt_len = int(len(packet))
            pkt_time = float(packet.time)
            
            src_port = 0
            dst_port = 0
            tcp_flags = 0
            win_size = 0
            
            if TCP in packet:
                tcp = packet[TCP]
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
                tcp_flags = int(tcp.flags)
                win_size = int(tcp.window)
            
            fwd_key = (src_ip, dst_ip, src_port, dst_port, protocol)
            bwd_key = (dst_ip, src_ip, dst_port, src_port, protocol)
            is_forward = (src_ip == ATTACKER_IP and dst_ip == VICTIM_IP)
            
            if fwd_key in flows_by_key:
                flow_key = fwd_key
            elif bwd_key in flows_by_key:
                flow_key = bwd_key
                is_forward = False
            else:
                flow_key = fwd_key
                flows_by_key[flow_key] = {
                    "start_time": pkt_time,
                    "end_time": pkt_time,
                    "fwd_packets": 0,
                    "bwd_packets": 0,
                    "fwd_lengths": [],
                    "bwd_lengths": [],
                    "fwd_iats": [],
                    "bwd_iats": [],
                    "last_fwd_time": None,
                    "last_bwd_time": None,
                    "syn_count": 0,
                    "ack_count": 0,
                    "fin_count": 0,
                    "psh_count": 0,
                    "rst_count": 0,
                    "init_fwd_win": 0,
                    "init_bwd_win": 0,
                }
            
            flow = flows_by_key[flow_key]
            flow["end_time"] = pkt_time
            
            if is_forward:
                flow["fwd_packets"] += 1
                flow["fwd_lengths"].append(pkt_len)
                if flow["last_fwd_time"]:
                    flow["fwd_iats"].append((pkt_time - flow["last_fwd_time"]) * 1e6)
                else:
                    flow["init_fwd_win"] = win_size
                flow["last_fwd_time"] = pkt_time
            else:
                flow["bwd_packets"] += 1
                flow["bwd_lengths"].append(pkt_len)
                if flow["last_bwd_time"]:
                    flow["bwd_iats"].append((pkt_time - flow["last_bwd_time"]) * 1e6)
                else:
                    flow["init_bwd_win"] = win_size
                flow["last_bwd_time"] = pkt_time
            
            if tcp_flags & 0x02:
                flow["syn_count"] += 1
            if tcp_flags & 0x10:
                flow["ack_count"] += 1
            if tcp_flags & 0x01:
                flow["fin_count"] += 1
            if tcp_flags & 0x08:
                flow["psh_count"] += 1
            if tcp_flags & 0x04:
                flow["rst_count"] += 1
    
    # Build features for first flow
    for flow_dict in sorted(flows_by_key.values(), key=lambda f: f["start_time"]):
        duration_sec = max(1e-6, flow_dict["end_time"] - flow_dict["start_time"])
        duration_usec = duration_sec * 1e6
        
        tot_fwd = sum(flow_dict["fwd_lengths"])
        tot_bwd = sum(flow_dict["bwd_lengths"])
        tot_len = tot_fwd + tot_bwd
        tot_pkts = flow_dict["fwd_packets"] + flow_dict["bwd_packets"]
        
        fwd_mean = np.mean(flow_dict["fwd_lengths"]) if flow_dict["fwd_lengths"] else 0.0
        bwd_mean = np.mean(flow_dict["bwd_lengths"]) if flow_dict["bwd_lengths"] else 0.0
        
        all_lengths = flow_dict["fwd_lengths"] + flow_dict["bwd_lengths"]
        pkt_std = np.std(all_lengths) if len(all_lengths) > 1 else 0.0
        
        all_iats = flow_dict["fwd_iats"] + flow_dict["bwd_iats"]
        iat_mean = np.mean(all_iats) if all_iats else 0.0
        iat_max = max(all_iats) if all_iats else 0.0
        iat_min = min(all_iats) if all_iats else 0.0
        
        fwd_iat_mean = np.mean(flow_dict["fwd_iats"]) if flow_dict["fwd_iats"] else 0.0
        bwd_iat_mean = np.mean(flow_dict["bwd_iats"]) if flow_dict["bwd_iats"] else 0.0
        
        features = {
            "Protocol": float(6),
            "Flow Duration": float(duration_usec),
            "Total Fwd Packets": float(flow_dict["fwd_packets"]),
            "Total Backward Packets": float(flow_dict["bwd_packets"]),
            "Fwd Packets Length Total": float(tot_fwd),
            "Bwd Packets Length Total": float(tot_bwd),
            "Fwd Packet Length Max": float(max(flow_dict["fwd_lengths"]) if flow_dict["fwd_lengths"] else 0.0),
            "Fwd Packet Length Min": float(min(flow_dict["fwd_lengths"]) if flow_dict["fwd_lengths"] else 0.0),
            "Fwd Packet Length Mean": float(fwd_mean),
            "Fwd Packet Length Std": float(np.std(flow_dict["fwd_lengths"]) if len(flow_dict["fwd_lengths"]) > 1 else 0.0),
            "Bwd Packet Length Max": float(max(flow_dict["bwd_lengths"]) if flow_dict["bwd_lengths"] else 0.0),
            "Bwd Packet Length Min": float(min(flow_dict["bwd_lengths"]) if flow_dict["bwd_lengths"] else 0.0),
            "Bwd Packet Length Mean": float(bwd_mean),
            "Bwd Packet Length Std": float(np.std(flow_dict["bwd_lengths"]) if len(flow_dict["bwd_lengths"]) > 1 else 0.0),
            "Flow Bytes/s": float(tot_len / duration_sec),
            "Flow Packets/s": float(tot_pkts / duration_sec),
            "Flow IAT Mean": float(iat_mean),
            "Flow IAT Max": float(iat_max),
            "Flow IAT Min": float(iat_min),
            "Fwd IAT Mean": float(fwd_iat_mean),
            "Bwd IAT Mean": float(bwd_iat_mean),
            "Fwd Packets/s": float(flow_dict["fwd_packets"] / duration_sec),
            "Bwd Packets/s": float(flow_dict["bwd_packets"] / duration_sec),
            "SYN Flag Count": float(flow_dict["syn_count"]),
            "ACK Flag Count": float(flow_dict["ack_count"]),
            "FIN Flag Count": float(flow_dict["fin_count"]),
            "PSH Flag Count": float(flow_dict["psh_count"]),
            "RST Flag Count": float(flow_dict["rst_count"]),
            "Init Fwd Win Bytes": float(flow_dict["init_fwd_win"]),
            "Init Bwd Win Bytes": float(flow_dict["init_bwd_win"]),
            "Avg Packet Size": float(tot_len / max(1, tot_pkts)),
            "Packet Length Variance": float(pkt_std ** 2),
        }
        
        for feat in CANONICAL_FEATURES:
            if feat not in features:
                features[feat] = 0.0
        
        return features
    
    return None

synthetic_features = extract_first_flow(phase1a_pcap)
if not synthetic_features:
    print("[ERROR] Could not extract synthetic flow")
    sys.exit(1)

synthetic_array = np.array([synthetic_features.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)

print(f"[OK] Extracted synthetic flow")
print(f"    Feature vector shape: {synthetic_array.shape}")

# ============================================================================
# STEP 3: Get predictions
# ============================================================================
print("\n[STEP 3] Getting XGBoost predictions...")

pred_idx = xgb_model.predict(synthetic_array)[0]
pred_proba = xgb_model.predict_proba(synthetic_array)[0]
predicted_class = label_idx_to_name.get(pred_idx)

portscan_idx = None
dos_hulk_idx = None
for idx, name in label_idx_to_name.items():
    if name == "PortScan":
        portscan_idx = idx
    elif name == "DoS Hulk":
        dos_hulk_idx = idx

print(f"[OK] Predicted: {predicted_class}")
print(f"    Confidence: {float(pred_proba[pred_idx]):.10f}")
print(f"    PortScan: {float(pred_proba[portscan_idx]):.10f}")
print(f"    DoS Hulk: {float(pred_proba[dos_hulk_idx]):.10f}")

# ============================================================================
# STEP 4: Per-feature perturbation analysis
# ============================================================================
print("\n[STEP 4] Performing per-feature perturbation analysis...")

def compute_feature_importance_via_perturbation(X, model, original_pred_idx, original_pred_proba):
    """
    For each feature, perturb it with 0 and measure change in PortScan probability.
    """
    importances = []
    
    for feat_idx, feat_name in enumerate(CANONICAL_FEATURES):
        # Baseline PortScan prob
        baseline_ps_prob = original_pred_proba[portscan_idx]
        
        # Perturb with 0
        X_perturbed = X.copy()
        X_perturbed[0, feat_idx] = 0.0
        
        perturbed_proba = model.predict_proba(X_perturbed)[0]
        perturbed_ps_prob = perturbed_proba[portscan_idx]
        
        # Change in probability
        importance = baseline_ps_prob - perturbed_ps_prob
        
        importances.append({
            "feature_name": feat_name,
            "feature_idx": feat_idx,
            "synthetic_value": float(synthetic_features.get(feat_name, 0.0)),
            "baseline_portscan_prob": float(baseline_ps_prob),
            "perturbed_portscan_prob": float(perturbed_ps_prob),
            "importance_delta": float(importance),
        })
    
    return importances

importances = compute_feature_importance_via_perturbation(synthetic_array, xgb_model, pred_idx, pred_proba)

# Sort by absolute importance
importances.sort(key=lambda x: abs(x["importance_delta"]), reverse=True)

for rank, imp in enumerate(importances):
    imp["rank"] = rank + 1

print(f"[OK] Computed perturbation importance for all {len(importances)} features")

# ============================================================================
# STEP 5: Extract reference statistics
# ============================================================================
print("\n[STEP 5] Extracting reference statistics from CICIDS2017...")

ref_stats = {
    "DoS Hulk": {},
    "PortScan": {}
}

dos_hulk_rows = cicids_df[cicids_df[' Label'] == 'DoS Hulk']
portscan_rows = cicids_df[cicids_df[' Label'] == 'PortScan']

print(f"    DoS Hulk: {len(dos_hulk_rows)} samples")
print(f"    PortScan: {len(portscan_rows)} samples")

for feat in CANONICAL_FEATURES:
    cicids_col = f' {feat}'
    if cicids_col in cicids_df.columns:
        dos_vals = dos_hulk_rows[cicids_col].dropna()
        ps_vals = portscan_rows[cicids_col].dropna()
        
        if len(dos_vals) > 0:
            ref_stats["DoS Hulk"][feat] = {
                "mean": float(dos_vals.mean()),
                "std": float(dos_vals.std()) if len(dos_vals) > 1 else 0.0,
                "min": float(dos_vals.min()),
                "max": float(dos_vals.max()),
            }
        
        if len(ps_vals) > 0:
            ref_stats["PortScan"][feat] = {
                "mean": float(ps_vals.mean()),
                "std": float(ps_vals.std()) if len(ps_vals) > 1 else 0.0,
                "min": float(ps_vals.min()),
                "max": float(ps_vals.max()),
            }

print(f"[OK] Extracted reference stats")

# ============================================================================
# STEP 6: Build comprehensive report
# ============================================================================
print("\n[STEP 6] Building comprehensive attribution report...")

# Enrich importances with reference data
for imp in importances:
    feat = imp["feature_name"]
    dos_ref = ref_stats.get("DoS Hulk", {}).get(feat)
    ps_ref = ref_stats.get("PortScan", {}).get(feat)
    
    imp["dos_hulk_ref"] = dos_ref
    imp["portscan_ref"] = ps_ref

# ============================================================================
# STEP 7: Print report
# ============================================================================
print("\n" + "=" * 140)
print("TOP 20 FEATURES DRIVING PORTSCAN CLASSIFICATION (via Perturbation Analysis)")
print("=" * 140)

print(f"\nSynthetic Flow Prediction: {predicted_class}")
print(f"Confidence: {float(pred_proba[pred_idx]):.10f}")
print(f"PortScan probability: {float(pred_proba[portscan_idx]):.10f}")
print(f"DoS Hulk probability: {float(pred_proba[dos_hulk_idx]):.10f}")

# Summary
pos_deltas = sum(imp["importance_delta"] for imp in importances if imp["importance_delta"] > 0)
neg_deltas = sum(imp["importance_delta"] for imp in importances if imp["importance_delta"] < 0)

print(f"\nPerturbation Analysis Summary:")
print(f"  Sum of positive importance deltas: +{pos_deltas:.8f}")
print(f"  Sum of negative importance deltas: {neg_deltas:.8f}")
print(f"  Total delta: {pos_deltas + neg_deltas:.8f}")

print(f"\n{'Rank':<5} {'Feature':<40} {'Synthetic':<15} {'Importance (Delta)':<18} {'DoS Hulk (Ref)':<18} {'PortScan (Ref)':<18}")
print("-" * 140)

for imp in importances[:20]:
    feat = imp["feature_name"]
    syn = imp["synthetic_value"]
    delta = imp["importance_delta"]
    
    dos_str = f"{imp['dos_hulk_ref']['mean']:.1f}±{imp['dos_hulk_ref']['std']:.1f}" if imp["dos_hulk_ref"] else "N/A"
    ps_str = f"{imp['portscan_ref']['mean']:.1f}±{imp['portscan_ref']['std']:.1f}" if imp["portscan_ref"] else "N/A"
    
    print(f"{imp['rank']:<5} {feat:<40} {syn:<15.4f} {delta:<18.8f} {dos_str:<18} {ps_str:<18}")

# ============================================================================
# STEP 8: Detailed analysis of top 10
# ============================================================================
print(f"\n" + "=" * 140)
print("DETAILED ANALYSIS: Top 10 Features")
print("=" * 140)

for imp in importances[:10]:
    feat = imp["feature_name"]
    syn = imp["synthetic_value"]
    delta = imp["importance_delta"]
    
    print(f"\n[{imp['rank']}] {feat}")
    print(f"    Synthetic value: {syn:.4f}")
    print(f"    Importance (perturbation delta): {delta:.8f}")
    
    if imp["dos_hulk_ref"]:
        dos_mean = imp["dos_hulk_ref"]["mean"]
        dos_std = imp["dos_hulk_ref"]["std"]
        dos_min = imp["dos_hulk_ref"]["min"]
        dos_max = imp["dos_hulk_ref"]["max"]
        print(f"    DoS Hulk ref: mean={dos_mean:.4f}, std={dos_std:.4f}, range=[{dos_min:.4f}, {dos_max:.4f}]")
        if dos_mean != 0:
            pct_diff = (syn - dos_mean) / abs(dos_mean) * 100
            print(f"      → {pct_diff:+.1f}% from DoS Hulk mean")
    
    if imp["portscan_ref"]:
        ps_mean = imp["portscan_ref"]["mean"]
        ps_std = imp["portscan_ref"]["std"]
        ps_min = imp["portscan_ref"]["min"]
        ps_max = imp["portscan_ref"]["max"]
        print(f"    PortScan ref: mean={ps_mean:.4f}, std={ps_std:.4f}, range=[{ps_min:.4f}, {ps_max:.4f}]")
        if ps_mean != 0:
            pct_diff = (syn - ps_mean) / abs(ps_mean) * 100
            print(f"      → {pct_diff:+.1f}% from PortScan mean")

# ============================================================================
# STEP 9: Save JSON report
# ============================================================================
print(f"\n[STEP 9] Saving attribution report...")

report = {
    "timestamp": pd.Timestamp.now().isoformat(),
    "methodology": "Per-feature perturbation analysis (set each feature to 0 and measure PortScan probability change)",
    "synthetic_flow": {
        "source_pcap": phase1a_pcap,
        "predicted_class": predicted_class,
        "confidence": float(pred_proba[pred_idx]),
        "portscan_prob": float(pred_proba[portscan_idx]),
        "dos_hulk_prob": float(pred_proba[dos_hulk_idx]),
    },
    "perturbation_analysis": {
        "sum_positive_deltas": float(pos_deltas),
        "sum_negative_deltas": float(neg_deltas),
        "total_delta": float(pos_deltas + neg_deltas),
    },
    "top_20_features": [
        {
            "rank": imp["rank"],
            "feature_name": imp["feature_name"],
            "feature_idx": imp["feature_idx"],
            "synthetic_value": imp["synthetic_value"],
            "importance_delta": imp["importance_delta"],
            "dos_hulk_reference": imp["dos_hulk_ref"],
            "portscan_reference": imp["portscan_ref"],
        }
        for imp in importances[:20]
    ],
    "all_77_features": [
        {
            "rank": imp["rank"],
            "feature_name": imp["feature_name"],
            "synthetic_value": imp["synthetic_value"],
            "importance_delta": imp["importance_delta"],
        }
        for imp in importances
    ],
    "complete_77_feature_vector": synthetic_features,
}

report_path = os.path.join(TASKS_DIR, "attribution_report_v2.json")
with open(report_path, "w") as f:
    json.dump(report, f, indent=2)

print(f"[OK] Report saved: {report_path}")

# ============================================================================
# STEP 10: Summary
# ============================================================================
print(f"\n" + "=" * 140)
print("SUMMARY: Top 5 Strongest PortScan-Driving Features")
print("=" * 140)

for imp in importances[:5]:
    print(f"\n{imp['rank']}. {imp['feature_name']}")
    print(f"   Synthetic: {imp['synthetic_value']:.4f}")
    print(f"   Perturbation delta: {imp['importance_delta']:.8f}")
    
    if imp["dos_hulk_ref"] and imp["portscan_ref"]:
        dos_mean = imp["dos_hulk_ref"]["mean"]
        ps_mean = imp["portscan_ref"]["mean"]
        
        print(f"   DoS Hulk mean: {dos_mean:.2f}")
        print(f"   PortScan mean: {ps_mean:.2f}")
        
        if abs(syn - dos_mean) < abs(imp['synthetic_value'] - ps_mean):
            print(f"   → Synthetic is CLOSER to DoS Hulk ({abs(imp['synthetic_value'] - dos_mean):.2f} vs {abs(imp['synthetic_value'] - ps_mean):.2f})")
        else:
            print(f"   → Synthetic is CLOSER to PortScan ({abs(imp['synthetic_value'] - ps_mean):.2f} vs {abs(imp['synthetic_value'] - dos_mean):.2f})")

print("\n" + "=" * 140)
print("ATTRIBUTION INVESTIGATION COMPLETE")
print("=" * 140)
print(f"\nDetailed report: {report_path}")
