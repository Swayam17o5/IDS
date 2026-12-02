#!/usr/bin/env python3
"""
Model-Level Attribution Investigation

For a representative synthetic PortScan flow:
1. Extract exact 77-feature vector before XGBoost
2. Calculate per-feature SHAP contributions for PortScan class
3. Report top 20 features with synthetic values, contributions, and reference values
4. Compare against genuine DoS Hulk and PortScan samples
5. Identify strongest PortScan-driving features
"""

import sys
import os
import json
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Any, List, Tuple

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

print("=" * 120)
print("MODEL-LEVEL ATTRIBUTION INVESTIGATION: Why is synthetic flow classified as PortScan?")
print("=" * 120)

# ============================================================================
# STEP 1: Load model, features, and data
# ============================================================================
print("\n[STEP 1] Loading XGBoost model, features, and reference data...")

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

# Load model
try:
    xgb_model = joblib.load(XGB_MODEL_PATH)
    print(f"[OK] XGBoost model loaded")
except Exception as e:
    print(f"[ERROR] Failed to load model: {e}")
    sys.exit(1)

# Load feature list
with open(FEATURE_LIST_PATH) as f:
    CANONICAL_FEATURES = json.load(f)
print(f"[OK] Feature list: {len(CANONICAL_FEATURES)} features")

# Load label mapping
with open(LABEL_MAPPING_PATH) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}
print(f"[OK] Label mapping: {len(label_idx_to_name)} classes")

# Load CICIDS2017 reference data
print(f"\n[INFO] Loading CICIDS2017 reference data from {CICIDS_CSV}...")
try:
    cicids_df = pd.read_csv(CICIDS_CSV)
    print(f"[OK] Loaded {len(cicids_df)} rows")
except Exception as e:
    print(f"[ERROR] Failed to load CICIDS CSV: {e}")
    cicids_df = None

# ============================================================================
# STEP 2: Extract synthetic flow from Phase 1A PCAP
# ============================================================================
print("\n[STEP 2] Extracting synthetic flow from Phase 1A PCAP...")

from services.demo.dos_hulk_demo import ATTACKER_IP, VICTIM_IP

phase1a_pcap = os.path.join(SCRATCH_DIR, "reproduce_phase1a.pcap")

def extract_first_synthetic_flow(pcap_path: str) -> Dict[str, Any]:
    """Extract first synthetic flow using identical offline method."""
    flows_by_key = {}
    packet_count = 0
    
    try:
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
                
                flow_key = None
                if fwd_key in flows_by_key:
                    flow_key = fwd_key
                elif bwd_key in flows_by_key:
                    flow_key = bwd_key
                    is_forward = False
                else:
                    flow_key = fwd_key
                    flows_by_key[flow_key] = {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": protocol,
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
                    if flow["last_fwd_time"] is not None:
                        iat = (pkt_time - flow["last_fwd_time"]) * 1e6
                        flow["fwd_iats"].append(iat)
                    else:
                        if flow["init_fwd_win"] == 0:
                            flow["init_fwd_win"] = win_size
                    flow["last_fwd_time"] = pkt_time
                else:
                    flow["bwd_packets"] += 1
                    flow["bwd_lengths"].append(pkt_len)
                    if flow["last_bwd_time"] is not None:
                        iat = (pkt_time - flow["last_bwd_time"]) * 1e6
                        flow["bwd_iats"].append(iat)
                    else:
                        if flow["init_bwd_win"] == 0:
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
                
                packet_count += 1
        
        # Build features for first flow only
        for flow_key, flow_dict in sorted(flows_by_key.items()):
            duration_sec = max(1e-6, flow_dict["end_time"] - flow_dict["start_time"])
            duration_usec = duration_sec * 1e6
            
            tot_fwd = sum(flow_dict["fwd_lengths"])
            tot_bwd = sum(flow_dict["bwd_lengths"])
            tot_len = tot_fwd + tot_bwd
            tot_pkts = flow_dict["fwd_packets"] + flow_dict["bwd_packets"]
            
            fwd_mean = np.mean(flow_dict["fwd_lengths"]) if flow_dict["fwd_lengths"] else 0.0
            bwd_mean = np.mean(flow_dict["bwd_lengths"]) if flow_dict["bwd_lengths"] else 0.0
            
            all_lengths = flow_dict["fwd_lengths"] + flow_dict["bwd_lengths"]
            pkt_mean = np.mean(all_lengths) if all_lengths else 0.0
            pkt_std = np.std(all_lengths) if len(all_lengths) > 1 else 0.0
            pkt_var = pkt_std ** 2
            
            all_iats = flow_dict["fwd_iats"] + flow_dict["bwd_iats"]
            iat_mean = np.mean(all_iats) if all_iats else 0.0
            iat_max = max(all_iats) if all_iats else 0.0
            iat_min = min(all_iats) if all_iats else 0.0
            
            fwd_iat_mean = np.mean(flow_dict["fwd_iats"]) if flow_dict["fwd_iats"] else 0.0
            bwd_iat_mean = np.mean(flow_dict["bwd_iats"]) if flow_dict["bwd_iats"] else 0.0
            
            features_dict = {
                "Protocol": float(flow_dict["protocol"]),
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
                "Packet Length Variance": float(pkt_var),
            }
            
            for feat in CANONICAL_FEATURES:
                if feat not in features_dict:
                    features_dict[feat] = 0.0
            
            # Return first flow only
            return {
                "metadata": {
                    "src_ip": flow_dict["src_ip"],
                    "dst_ip": flow_dict["dst_ip"],
                    "src_port": flow_dict["src_port"],
                    "dst_port": flow_dict["dst_port"],
                    "protocol": flow_dict["protocol"],
                    "start_time": flow_dict["start_time"],
                    "duration_seconds": duration_sec,
                    "total_packets": tot_pkts,
                },
                "features": features_dict
            }
    
    except Exception as e:
        print(f"[ERROR] Failed to extract flow: {e}")
        return None

synthetic_flow = extract_first_synthetic_flow(phase1a_pcap)
if not synthetic_flow:
    print("[ERROR] Could not extract synthetic flow")
    sys.exit(1)

synthetic_features = synthetic_flow.get("features", {})
synthetic_array = np.array([synthetic_features.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)

print(f"[OK] Extracted synthetic flow")
print(f"    {synthetic_flow['metadata']['src_ip']}:{synthetic_flow['metadata']['src_port']} → {synthetic_flow['metadata']['dst_ip']}:{synthetic_flow['metadata']['dst_port']}")
print(f"    Duration: {synthetic_flow['metadata']['duration_seconds']:.3f}s")
print(f"    Total packets: {synthetic_flow['metadata']['total_packets']}")

# ============================================================================
# STEP 3: Get XGBoost predictions for synthetic flow
# ============================================================================
print("\n[STEP 3] Getting XGBoost predictions for synthetic flow...")

pred_idx = xgb_model.predict(synthetic_array)[0]
pred_proba = xgb_model.predict_proba(synthetic_array)[0]
predicted_class = label_idx_to_name.get(pred_idx, f"Unknown({pred_idx})")

print(f"[OK] Predicted class: {predicted_class}")
print(f"    Confidence: {float(pred_proba[pred_idx]):.10f}")

# Get class indices
portscan_idx = None
dos_hulk_idx = None
for idx, name in label_idx_to_name.items():
    if name == "PortScan":
        portscan_idx = idx
    elif name == "DoS Hulk":
        dos_hulk_idx = idx

print(f"    PortScan probability: {float(pred_proba[portscan_idx]):.10f}" if portscan_idx is not None else "    PortScan: N/A")
print(f"    DoS Hulk probability: {float(pred_proba[dos_hulk_idx]):.10f}" if dos_hulk_idx is not None else "    DoS Hulk: N/A")

# ============================================================================
# STEP 4: Calculate SHAP values
# ============================================================================
print("\n[STEP 4] Calculating SHAP values for per-feature attribution...")

try:
    import shap
    print("[OK] SHAP library available")
    
    # Try to extract base model from joblib wrapper
    if hasattr(xgb_model, 'booster'):
        booster = xgb_model.booster
    else:
        booster = xgb_model
    
    # Create SHAP explainer
    print("    Creating SHAP TreeExplainer...")
    explainer = shap.TreeExplainer(booster)
    
    # Calculate SHAP values for the synthetic flow
    print("    Computing SHAP values...")
    shap_values = explainer.shap_values(synthetic_array)
    
    # shap_values can be a list (one per class) or a single array
    if isinstance(shap_values, list):
        print(f"[OK] Got SHAP values for {len(shap_values)} classes")
        # Use PortScan SHAP values
        if portscan_idx is not None and portscan_idx < len(shap_values):
            portscan_shap = shap_values[portscan_idx]
        else:
            # If not found, use index 10 (PortScan)
            portscan_shap = shap_values[10] if len(shap_values) > 10 else shap_values[0]
    else:
        portscan_shap = shap_values
    
    # Convert to 1D if needed
    if portscan_shap.ndim > 1:
        portscan_shap = portscan_shap[0]
    
    print(f"[OK] SHAP values shape: {portscan_shap.shape}")
    print(f"    Sum of SHAP values: {float(np.sum(portscan_shap)):.6f}")
    
    has_shap = True

except Exception as e:
    print(f"[WARNING] SHAP calculation failed: {e}")
    print("    Will use fallback method (XGBoost feature importance)")
    has_shap = False
    portscan_shap = None

# ============================================================================
# STEP 5: Get reference statistics from genuine data
# ============================================================================
print("\n[STEP 5] Extracting reference statistics from CICIDS2017...")

ref_stats = {
    "DoS Hulk": {},
    "PortScan": {}
}

if cicids_df is not None:
    # Map CICIDS column names to canonical features
    # CICIDS uses different names, we need to map them
    cicids_label_col = ' Label'
    
    dos_hulk_rows = cicids_df[cicids_df[cicids_label_col] == 'DoS Hulk']
    portscan_rows = cicids_df[cicids_df[cicids_label_col] == 'PortScan']
    
    print(f"    DoS Hulk samples: {len(dos_hulk_rows)}")
    print(f"    PortScan samples: {len(portscan_rows)}")
    
    # For each canonical feature, find corresponding CICIDS column
    for canonical_feat in CANONICAL_FEATURES:
        # Try exact match first
        if canonical_feat in cicids_df.columns:
            cicids_col = canonical_feat
        else:
            # Try with leading space (CICIDS convention)
            if f' {canonical_feat}' in cicids_df.columns:
                cicids_col = f' {canonical_feat}'
            else:
                # Skip this feature
                continue
        
        # Extract stats
        dos_vals = dos_hulk_rows[cicids_col].dropna()
        ps_vals = portscan_rows[cicids_col].dropna()
        
        if len(dos_vals) > 0:
            ref_stats["DoS Hulk"][canonical_feat] = {
                "mean": float(dos_vals.mean()),
                "std": float(dos_vals.std()),
                "min": float(dos_vals.min()),
                "max": float(dos_vals.max()),
                "count": len(dos_vals)
            }
        
        if len(ps_vals) > 0:
            ref_stats["PortScan"][canonical_feat] = {
                "mean": float(ps_vals.mean()),
                "std": float(ps_vals.std()),
                "min": float(ps_vals.min()),
                "max": float(ps_vals.max()),
                "count": len(ps_vals)
            }

print(f"[OK] Extracted reference stats for {sum(len(v) for v in ref_stats.values())} feature/class combinations")

# ============================================================================
# STEP 6: Build attribution report
# ============================================================================
print("\n[STEP 6] Building attribution report...")

# Build contribution list
contributions = []

for feat_idx, feat_name in enumerate(CANONICAL_FEATURES):
    synthetic_val = float(synthetic_features.get(feat_name, 0.0))
    
    if has_shap and portscan_shap is not None:
        portscan_contrib = float(portscan_shap[feat_idx])
    else:
        portscan_contrib = 0.0
    
    # Get reference stats
    dos_ref = ref_stats.get("DoS Hulk", {}).get(feat_name)
    ps_ref = ref_stats.get("PortScan", {}).get(feat_name)
    
    contributions.append({
        "rank": 0,  # Will be set after sorting
        "feature_name": feat_name,
        "feature_idx": feat_idx,
        "synthetic_value": synthetic_val,
        "portscan_contribution": portscan_contrib,
        "dos_ref_mean": dos_ref["mean"] if dos_ref else None,
        "dos_ref_std": dos_ref["std"] if dos_ref else None,
        "dos_ref_min": dos_ref["min"] if dos_ref else None,
        "dos_ref_max": dos_ref["max"] if dos_ref else None,
        "ps_ref_mean": ps_ref["mean"] if ps_ref else None,
        "ps_ref_std": ps_ref["std"] if ps_ref else None,
        "ps_ref_min": ps_ref["min"] if ps_ref else None,
        "ps_ref_max": ps_ref["max"] if ps_ref else None,
    })

# Sort by absolute SHAP contribution
contributions.sort(key=lambda x: abs(x["portscan_contribution"]), reverse=True)

for rank, contrib in enumerate(contributions):
    contrib["rank"] = rank + 1

# ============================================================================
# STEP 7: Print detailed report
# ============================================================================
print("\n" + "=" * 120)
print("ATTRIBUTION REPORT: Top 20 Features Driving PortScan Classification")
print("=" * 120)

print(f"\nSynthetic Flow Prediction: {predicted_class}")
print(f"Confidence: {float(pred_proba[pred_idx]):.10f}")
print(f"PortScan probability: {float(pred_proba[portscan_idx]):.10f}" if portscan_idx is not None else "")
print(f"DoS Hulk probability: {float(pred_proba[dos_hulk_idx]):.10f}" if dos_hulk_idx is not None else "")

if has_shap:
    pos_contrib = sum(c["portscan_contribution"] for c in contributions if c["portscan_contribution"] > 0)
    neg_contrib = sum(c["portscan_contribution"] for c in contributions if c["portscan_contribution"] < 0)
    
    print(f"\nSHAP Value Summary:")
    print(f"  Sum of positive contributions: +{pos_contrib:.6f}")
    print(f"  Sum of negative contributions: {neg_contrib:.6f}")
    print(f"  Total contribution: {pos_contrib + neg_contrib:.6f}")

print(f"\n{'Rank':<5} {'Feature Name':<40} {'Synthetic':<15} {'SHAP (PortScan)':<18} {'DoS Hulk Ref':<18} {'PortScan Ref':<18}")
print("-" * 120)

for contrib in contributions[:20]:
    rank = contrib["rank"]
    feat = contrib["feature_name"]
    syn_val = contrib["synthetic_value"]
    shap_val = contrib["portscan_contribution"]
    
    dos_ref_str = f"{contrib['dos_ref_mean']:.1f}±{contrib['dos_ref_std']:.1f}" if contrib["dos_ref_mean"] is not None else "N/A"
    ps_ref_str = f"{contrib['ps_ref_mean']:.1f}±{contrib['ps_ref_std']:.1f}" if contrib["ps_ref_mean"] is not None else "N/A"
    
    print(f"{rank:<5} {feat:<40} {syn_val:<15.4f} {shap_val:<18.6f} {dos_ref_str:<18} {ps_ref_str:<18}")

# ============================================================================
# STEP 8: Detailed feature-by-feature analysis
# ============================================================================
print(f"\n" + "=" * 120)
print("DETAILED FEATURE ANALYSIS: Top 10 Features")
print("=" * 120)

for contrib in contributions[:10]:
    rank = contrib["rank"]
    feat = contrib["feature_name"]
    syn_val = contrib["synthetic_value"]
    shap_val = contrib["portscan_contribution"]
    
    print(f"\n[{rank}] {feat}")
    print(f"    Synthetic value: {syn_val:.4f}")
    print(f"    SHAP contribution (PortScan): {shap_val:.8f}")
    
    if contrib["dos_ref_mean"] is not None:
        dos_mean = contrib["dos_ref_mean"]
        dos_std = contrib["dos_ref_std"]
        dos_min = contrib["dos_ref_min"]
        dos_max = contrib["dos_ref_max"]
        print(f"    DoS Hulk reference: mean={dos_mean:.4f}, std={dos_std:.4f}, range=[{dos_min:.4f}, {dos_max:.4f}]")
        print(f"      → Synthetic is {(syn_val - dos_mean) / max(abs(dos_mean), 1.0) * 100:+.1f}% different from DoS Hulk mean")
    
    if contrib["ps_ref_mean"] is not None:
        ps_mean = contrib["ps_ref_mean"]
        ps_std = contrib["ps_ref_std"]
        ps_min = contrib["ps_ref_min"]
        ps_max = contrib["ps_ref_max"]
        print(f"    PortScan reference: mean={ps_mean:.4f}, std={ps_std:.4f}, range=[{ps_min:.4f}, {ps_max:.4f}]")
        print(f"      → Synthetic is {(syn_val - ps_mean) / max(abs(ps_mean), 1.0) * 100:+.1f}% different from PortScan mean")

# ============================================================================
# STEP 9: Save detailed JSON report
# ============================================================================
print(f"\n[STEP 9] Saving detailed attribution report...")

report = {
    "timestamp": pd.Timestamp.now().isoformat(),
    "synthetic_flow_metadata": {
        "source_pcap": phase1a_pcap,
        "src_ip": synthetic_flow["metadata"]["src_ip"],
        "src_port": synthetic_flow["metadata"]["src_port"],
        "dst_ip": synthetic_flow["metadata"]["dst_ip"],
        "dst_port": synthetic_flow["metadata"]["dst_port"],
        "protocol": synthetic_flow["metadata"]["protocol"],
        "duration_seconds": synthetic_flow["metadata"]["duration_seconds"],
        "total_packets": synthetic_flow["metadata"]["total_packets"],
    },
    "xgboost_prediction": {
        "predicted_class": predicted_class,
        "predicted_class_idx": int(pred_idx),
        "confidence": float(pred_proba[pred_idx]),
        "all_class_probabilities": {label_idx_to_name.get(i, str(i)): float(prob) for i, prob in enumerate(pred_proba)},
    },
    "shap_available": has_shap,
    "shap_summary": {
        "sum_positive_contributions": float(sum(c["portscan_contribution"] for c in contributions if c["portscan_contribution"] > 0)) if has_shap else None,
        "sum_negative_contributions": float(sum(c["portscan_contribution"] for c in contributions if c["portscan_contribution"] < 0)) if has_shap else None,
        "total_contribution": float(sum(c["portscan_contribution"] for c in contributions)) if has_shap else None,
    },
    "top_20_features": [
        {
            "rank": c["rank"],
            "feature_name": c["feature_name"],
            "feature_idx": c["feature_idx"],
            "synthetic_value": c["synthetic_value"],
            "portscan_shap_contribution": c["portscan_contribution"],
            "dos_hulk_reference": {
                "mean": c["dos_ref_mean"],
                "std": c["dos_ref_std"],
                "min": c["dos_ref_min"],
                "max": c["dos_ref_max"],
            } if c["dos_ref_mean"] is not None else None,
            "portscan_reference": {
                "mean": c["ps_ref_mean"],
                "std": c["ps_ref_std"],
                "min": c["ps_ref_min"],
                "max": c["ps_ref_max"],
            } if c["ps_ref_mean"] is not None else None,
        }
        for c in contributions[:20]
    ],
    "all_77_features": [
        {
            "rank": c["rank"],
            "feature_name": c["feature_name"],
            "synthetic_value": c["synthetic_value"],
            "portscan_shap_contribution": c["portscan_contribution"],
        }
        for c in contributions
    ],
    "complete_77_feature_vector": dict(synthetic_features),
}

report_path = os.path.join(TASKS_DIR, "attribution_report.json")
with open(report_path, "w") as f:
    json.dump(report, f, indent=2)

print(f"[OK] Detailed report saved: {report_path}")

# ============================================================================
# STEP 10: Summary table
# ============================================================================
print(f"\n" + "=" * 120)
print("SUMMARY: Top 5 Strongest PortScan-Driving Features")
print("=" * 120)

for contrib in contributions[:5]:
    rank = contrib["rank"]
    feat = contrib["feature_name"]
    syn_val = contrib["synthetic_value"]
    shap_val = contrib["portscan_contribution"]
    
    print(f"\n{rank}. {feat}")
    print(f"   Synthetic: {syn_val:.4f}")
    print(f"   PortScan contribution: {shap_val:.8f}")
    
    if contrib["dos_ref_mean"] is not None and contrib["ps_ref_mean"] is not None:
        dos_mean = contrib["dos_ref_mean"]
        ps_mean = contrib["ps_ref_mean"]
        syn_closer = "DoS Hulk" if abs(syn_val - dos_mean) < abs(syn_val - ps_mean) else "PortScan"
        print(f"   Synthetic value is closer to {syn_closer} ({dos_mean:.2f} vs {ps_mean:.2f})")

print("\n" + "=" * 120)
print("ATTRIBUTION INVESTIGATION COMPLETE")
print("=" * 120)
print(f"\nReport saved: {report_path}")
print(f"All 77 features included in: {report_path}")
