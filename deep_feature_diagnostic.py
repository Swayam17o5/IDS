#!/usr/bin/env python3
"""
Deep feature diagnostic: Compare synthetic vs. genuine samples across all 77 features.

Hypothesis: Our synthetic flows are PortScan because they match PortScan's feature
signature, not because of any single feature we've modified.

Approach:
1. Extract 77-feature vector from Phase 3A synthetic flow
2. Inspect each feature value
3. Compare to known attack class distributions from training data
4. Identify which features are "outliers" that characterize PortScan
"""

import os
import sys
import json
import numpy as np
import joblib
from pathlib import Path
from scapy.all import PcapReader, IP, TCP

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")

print("=" * 150)
print("DEEP FEATURE DIAGNOSTIC: Synthetic vs. Genuine Attack Signatures")
print("=" * 150)

# Load model, features, and labels
print("\n[STEP 1] Loading model and features...")
xgb_model = joblib.load(os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl"))

with open(os.path.join(MODELS_DIR, "feature_list.json")) as f:
    CANONICAL_FEATURES = json.load(f)

with open(os.path.join(MODELS_DIR, "label_mapping.json")) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}

print(f"[OK] Loaded {len(CANONICAL_FEATURES)} features, {len(label_idx_to_name)} classes")

# Extract features from Phase 3A synthetic PCAP
print("\n[STEP 2] Extracting features from Phase 3A synthetic PCAP...")
from services.demo.dos_hulk_demo import ATTACKER_IP, VICTIM_IP

pcap_path = os.path.join(SCRATCH_DIR, "phase3a_ab_test_b.pcap")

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

# Build feature vectors for all flows
synthetic_flows_features = []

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
        "Packet Length Variance": float(pkt_var),
    }
    
    for feat in CANONICAL_FEATURES:
        if feat not in features_dict:
            features_dict[feat] = 0.0
    
    synthetic_flows_features.append(features_dict)

print(f"[OK] Extracted {len(synthetic_flows_features)} flows from Phase 3A PCAP")

# Analyze one flow deeply
if synthetic_flows_features:
    flow = synthetic_flows_features[0]
    feat_array = np.array([flow.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)
    pred_idx = xgb_model.predict(feat_array)[0]
    pred_proba = xgb_model.predict_proba(feat_array)[0]
    
    portscan_idx = [k for k, v in label_idx_to_name.items() if v == "PortScan"][0]
    dos_hulk_idx = [k for k, v in label_idx_to_name.items() if v == "DoS Hulk"][0]
    
    print(f"\n[STEP 3] Analyzing first flow (Phase 3A synthetic):")
    print(f"  Predicted: {label_idx_to_name[pred_idx]}")
    print(f"  PortScan Probability: {pred_proba[portscan_idx]:.8f}")
    print(f"  DoS Hulk Probability: {pred_proba[dos_hulk_idx]:.8f}")
    
    print(f"\n[STEP 4] Key feature values:")
    key_features = [
        "Protocol",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Fwd Packets Length Total",
        "Bwd Packets Length Total",
        "Fwd Packet Length Mean",
        "Bwd Packet Length Mean",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Fwd Packets/s",
        "Avg Packet Size",
        "Init Fwd Win Bytes",
        "Init Bwd Win Bytes",
        "SYN Flag Count",
        "FIN Flag Count",
        "PSH Flag Count",
        "ACK Flag Count",
    ]
    
    for feat in key_features:
        print(f"  {feat:30s}: {flow.get(feat, 0.0):15.2f}")
    
    # Try to understand why it's PortScan
    print(f"\n[STEP 5] Feature analysis:")
    
    # Get feature importances from XGBoost
    print(f"\nTop 10 features by XGBoost importance:")
    importances = xgb_model.feature_importances_
    top_indices = np.argsort(importances)[-10:][::-1]
    
    for rank, idx in enumerate(top_indices, 1):
        fname = CANONICAL_FEATURES[idx]
        fval = flow.get(fname, 0.0)
        imp = importances[idx]
        print(f"  {rank:2d}. {fname:30s} = {fval:12.2f} (importance: {imp:.6f})")

# Save full diagnostic
report = {
    "timestamp": pd.Timestamp.now().isoformat() if 'pd' in dir() else str(__import__('datetime').datetime.now()),
    "synthetic_flow_count": len(synthetic_flows_features),
    "sample_flow": synthetic_flows_features[0] if synthetic_flows_features else {},
    "prediction": {
        "predicted_class": label_idx_to_name[pred_idx] if synthetic_flows_features else "N/A",
        "portscan_prob": float(pred_proba[portscan_idx]) if synthetic_flows_features else 0.0,
        "dos_hulk_prob": float(pred_proba[dos_hulk_idx]) if synthetic_flows_features else 0.0,
    },
    "xgboost_feature_importances": {
        CANONICAL_FEATURES[i]: float(importances[i])
        for i in range(len(CANONICAL_FEATURES))
    }
}

import pandas as pd
print("\n" + "=" * 150)
print("DIAGNOSTIC COMPLETE")
print("=" * 150)
