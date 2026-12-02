#!/usr/bin/env python3
"""
Phase 3A A/B Test: Packet-Size Distribution Modification

Hypothesis: Changing packet-size distribution toward DoS Hulk patterns
will reduce PortScan classification.

Tests:
- Phase A (Baseline): Phase 1/2A generator (Avg Packet Size ~399 bytes)
- Phase B (Phase 3A): Modified payload sizes (Avg Packet Size ~800+ bytes)

Uses EXACT SAME inference path that reproduced 100% PortScan baseline.
"""

import sys
import os
import json
import time
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Any, List

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

print("=" * 140)
print("PHASE 3A A/B TEST: Packet-Size Distribution Modification")
print("=" * 140)

# ============================================================================
# STEP 1: Load model and features
# ============================================================================
print("\n[STEP 1] Loading XGBoost model...")

try:
    import joblib
    from scapy.all import PcapReader, IP, TCP, UDP
except ImportError as e:
    print(f"[ERROR] Import failed: {e}")
    sys.exit(1)

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")
TASKS_DIR = os.path.join(PROJECT_ROOT, ".agents", "tasks")

xgb_model = joblib.load(os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl"))

with open(os.path.join(MODELS_DIR, "feature_list.json")) as f:
    CANONICAL_FEATURES = json.load(f)

with open(os.path.join(MODELS_DIR, "label_mapping.json")) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}

print(f"[OK] Model loaded, {len(CANONICAL_FEATURES)} features, {len(label_idx_to_name)} classes")

# Get class indices
portscan_idx = None
dos_hulk_idx = None
for idx, name in label_idx_to_name.items():
    if name == "PortScan":
        portscan_idx = idx
    elif name == "DoS Hulk":
        dos_hulk_idx = idx

# ============================================================================
# STEP 2: Generate Phase A and Phase B PCAPs
# ============================================================================
print("\n[STEP 2] Generating Phase A (baseline) and Phase B (Phase 3A) PCAPs...")

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap_phase1, generate_dos_hulk_pcap_phase3a

phase_a_pcap = os.path.join(SCRATCH_DIR, "phase3a_ab_test_a.pcap")
phase_b_pcap = os.path.join(SCRATCH_DIR, "phase3a_ab_test_b.pcap")

# Remove existing files
for f in [phase_a_pcap, phase_b_pcap]:
    if os.path.exists(f):
        os.remove(f)

print(f"  Generating Phase A (baseline with original packet sizes)...")
result_a = generate_dos_hulk_pcap_phase1(output_path=phase_a_pcap, num_flows=5)
print(f"  [OK] {result_a}")

print(f"  Generating Phase B (Phase 3A with modified packet sizes)...")
result_b = generate_dos_hulk_pcap_phase3a(output_path=phase_b_pcap, num_flows=5)
print(f"  [OK] {result_b}")

# ============================================================================
# STEP 3: Extract packet-size features from both PCAPs
# ============================================================================
print("\n[STEP 3] Analyzing packet-size characteristics...")

from services.demo.dos_hulk_demo import ATTACKER_IP, VICTIM_IP

def analyze_pcap_packet_sizes(pcap_path, phase_label):
    """Extract and analyze packet sizes from PCAP."""
    fwd_lengths = []
    bwd_lengths = []
    
    with PcapReader(pcap_path) as reader:
        for packet in reader:
            if IP not in packet:
                continue
            
            ip = packet[IP]
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            pkt_len = int(len(packet))
            
            is_forward = (src_ip == ATTACKER_IP and dst_ip == VICTIM_IP)
            
            if is_forward:
                fwd_lengths.append(pkt_len)
            else:
                bwd_lengths.append(pkt_len)
    
    all_lens = fwd_lengths + bwd_lengths
    
    return {
        "label": phase_label,
        "fwd_lengths": fwd_lengths,
        "bwd_lengths": bwd_lengths,
        "fwd_mean": float(np.mean(fwd_lengths)) if fwd_lengths else 0.0,
        "fwd_std": float(np.std(fwd_lengths)) if len(fwd_lengths) > 1 else 0.0,
        "bwd_mean": float(np.mean(bwd_lengths)) if bwd_lengths else 0.0,
        "bwd_std": float(np.std(bwd_lengths)) if len(bwd_lengths) > 1 else 0.0,
        "avg_packet_size": float(np.mean(all_lens)) if all_lens else 0.0,
        "packet_length_std": float(np.std(all_lens)) if len(all_lens) > 1 else 0.0,
        "packet_length_variance": float(np.var(all_lens)) if all_lens else 0.0,
    }

phase_a_sizes = analyze_pcap_packet_sizes(phase_a_pcap, "Phase A (Baseline)")
phase_b_sizes = analyze_pcap_packet_sizes(phase_b_pcap, "Phase B (Phase 3A)")

print(f"\n{phase_a_sizes['label']}:")
print(f"  Avg Packet Size: {phase_a_sizes['avg_packet_size']:.2f} bytes")
print(f"  Packet Length Std: {phase_a_sizes['packet_length_std']:.2f}")
print(f"  Fwd Mean: {phase_a_sizes['fwd_mean']:.2f}, Bwd Mean: {phase_a_sizes['bwd_mean']:.2f}")

print(f"\n{phase_b_sizes['label']}:")
print(f"  Avg Packet Size: {phase_b_sizes['avg_packet_size']:.2f} bytes (target: +100-150%)")
print(f"  Packet Length Std: {phase_b_sizes['packet_length_std']:.2f}")
print(f"  Fwd Mean: {phase_b_sizes['fwd_mean']:.2f}, Bwd Mean: {phase_b_sizes['bwd_mean']:.2f}")

# ============================================================================
# STEP 4: Extract features and run XGBoost inference (identical to Phase 1/2A diagnostic)
# ============================================================================
print("\n[STEP 4] Extracting 77-feature vectors and running XGBoost inference...")

def infer_flows(pcap_path, phase_label):
    """Extract flows and run XGBoost inference using exact Phase 1 method."""
    print(f"\n  Processing {phase_label}...")
    
    flows_by_key = {}
    packet_count = 0
    
    # Manual offline feature extraction (identical to Phase 1/2A diagnostic)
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
            
            packet_count += 1
    
    # Build feature vectors and run inference
    results = []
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
        
        # Run XGBoost inference
        feat_array = np.array([features_dict.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)
        pred_idx = xgb_model.predict(feat_array)[0]
        pred_proba = xgb_model.predict_proba(feat_array)[0]
        predicted_class = label_idx_to_name.get(pred_idx)
        
        results.append({
            "predicted_class": predicted_class,
            "confidence": float(pred_proba[pred_idx]),
            "portscan_prob": float(pred_proba[portscan_idx]) if portscan_idx is not None else 0.0,
            "dos_hulk_prob": float(pred_proba[dos_hulk_idx]) if dos_hulk_idx is not None else 0.0,
            "avg_packet_size": features_dict["Avg Packet Size"],
            "packet_length_mean": features_dict.get("Packet Length Mean", 0.0),
            "packet_length_std": features_dict.get("Packet Length Std", 0.0),
            "packet_length_variance": features_dict.get("Packet Length Variance", 0.0),
            "fwd_packet_length_mean": features_dict["Fwd Packet Length Mean"],
            "bwd_packet_length_mean": features_dict["Bwd Packet Length Mean"],
            "flow_bytes_per_sec": features_dict["Flow Bytes/s"],
            "fwd_packets_per_sec": features_dict["Fwd Packets/s"],
        })
        
        print(f"    Flow {len(results)}/5: {predicted_class:20s} PortScan={pred_proba[portscan_idx]:.6f} DoS Hulk={pred_proba[dos_hulk_idx]:.6f}")
    
    return results

phase_a_results = infer_flows(phase_a_pcap, "Phase A (Baseline)")
phase_b_results = infer_flows(phase_b_pcap, "Phase B (Phase 3A)")

# ============================================================================
# STEP 5: A/B Analysis
# ============================================================================
print("\n" + "=" * 140)
print("PHASE 3A A/B TEST RESULTS")
print("=" * 140)

print(f"\n{'Metric':<40} {'Phase A (Baseline)':<35} {'Phase B (Phase 3A)':<35} {'Change':<20}")
print("-" * 140)

a_portscan_count = sum(1 for r in phase_a_results if r["predicted_class"] == "PortScan")
b_portscan_count = sum(1 for r in phase_b_results if r["predicted_class"] == "PortScan")
a_dos_count = sum(1 for r in phase_a_results if r["predicted_class"] == "DoS Hulk")
b_dos_count = sum(1 for r in phase_b_results if r["predicted_class"] == "DoS Hulk")

a_avg_ps_prob = np.mean([r["portscan_prob"] for r in phase_a_results])
b_avg_ps_prob = np.mean([r["portscan_prob"] for r in phase_b_results])
a_avg_dh_prob = np.mean([r["dos_hulk_prob"] for r in phase_a_results])
b_avg_dh_prob = np.mean([r["dos_hulk_prob"] for r in phase_b_results])

a_avg_pkt_size = np.mean([r["avg_packet_size"] for r in phase_a_results])
b_avg_pkt_size = np.mean([r["avg_packet_size"] for r in phase_b_results])

print(f"{'PortScan Count':<40} {a_portscan_count}/5{'':<26} {b_portscan_count}/5{'':<26} {b_portscan_count - a_portscan_count:+d}")
print(f"{'DoS Hulk Count':<40} {a_dos_count}/5{'':<26} {b_dos_count}/5{'':<26} {b_dos_count - a_dos_count:+d}")
print(f"{'Avg PortScan Probability':<40} {a_avg_ps_prob:<35.8f} {b_avg_ps_prob:<35.8f} {b_avg_ps_prob - a_avg_ps_prob:+.8f}")
print(f"{'Avg DoS Hulk Probability':<40} {a_avg_dh_prob:<35.8f} {b_avg_dh_prob:<35.8f} {b_avg_dh_prob - a_avg_dh_prob:+.8f}")
print(f"{'Avg Packet Size (bytes)':<40} {a_avg_pkt_size:<35.2f} {b_avg_pkt_size:<35.2f} {b_avg_pkt_size - a_avg_pkt_size:+.2f}")

# ============================================================================
# STEP 6: Hypothesis Assessment
# ============================================================================
print("\n" + "=" * 140)
print("HYPOTHESIS ASSESSMENT")
print("=" * 140)

print(f"""
Hypothesis: Increasing average packet size from ~399 to ~800+ bytes will reduce
PortScan classification and increase DoS Hulk classification.

Results:
  Phase A (Baseline):
    - PortScan: {a_portscan_count}/5 ({a_portscan_count/5*100:.0f}%)
    - DoS Hulk: {a_dos_count}/5 ({a_dos_count/5*100:.0f}%)
    - Avg Packet Size: {a_avg_pkt_size:.2f} bytes
  
  Phase B (Phase 3A):
    - PortScan: {b_portscan_count}/5 ({b_portscan_count/5*100:.0f}%)
    - DoS Hulk: {b_dos_count}/5 ({b_dos_count/5*100:.0f}%)
    - Avg Packet Size: {b_avg_pkt_size:.2f} bytes

Change:
  - PortScan: {b_portscan_count - a_portscan_count:+d} flows
  - DoS Hulk: {b_dos_count - a_dos_count:+d} flows
  - PortScan probability: {b_avg_ps_prob - a_avg_ps_prob:+.8f}
  - DoS Hulk probability: {b_avg_dh_prob - a_avg_dh_prob:+.8f}
  - Avg Packet Size: {b_avg_pkt_size - a_avg_pkt_size:+.2f} bytes (+{(b_avg_pkt_size - a_avg_pkt_size) / a_avg_pkt_size * 100:.1f}%)

Evaluation:
""")

if b_portscan_count < a_portscan_count:
    print(f"  ✓ PortScan count DECREASED ({b_portscan_count} vs {a_portscan_count})")
else:
    print(f"  ✗ PortScan count did NOT decrease ({b_portscan_count} vs {a_portscan_count})")

if b_dos_count > a_dos_count:
    print(f"  ✓ DoS Hulk count INCREASED ({b_dos_count} vs {a_dos_count})")
else:
    print(f"  ✗ DoS Hulk count did NOT increase ({b_dos_count} vs {a_dos_count})")

if b_avg_ps_prob < a_avg_ps_prob:
    print(f"  ✓ PortScan probability DECREASED")
else:
    print(f"  ✗ PortScan probability did NOT decrease")

if b_avg_dh_prob > a_avg_dh_prob:
    print(f"  ✓ DoS Hulk probability INCREASED")
else:
    print(f"  ✗ DoS Hulk probability did NOT increase")

if b_avg_pkt_size > a_avg_pkt_size:
    print(f"  ✓ Average packet size increased as intended")
else:
    print(f"  ✗ Average packet size did NOT increase")

# Summary verdict
improvement = (b_portscan_count < a_portscan_count or b_dos_count > a_dos_count or b_avg_ps_prob < a_avg_ps_prob)

print(f"\nVERDICT: {'IMPROVEMENT DETECTED' if improvement else 'NO MEANINGFUL IMPROVEMENT'}")

# ============================================================================
# STEP 7: Save results
# ============================================================================
print(f"\n[STEP 7] Saving results...")

results_file = os.path.join(TASKS_DIR, "phase3a_ab_test_results.json")

report = {
    "timestamp": pd.Timestamp.now().isoformat(),
    "experiment": "Phase 3A: Packet-Size Distribution Modification",
    "hypothesis": "Increasing avg packet size from ~399 to ~800+ will reduce PortScan classification",
    "phase_a_baseline": {
        "description": "Original Phase 1 generator with predictable packet sizes (~54 or ~1944 bytes)",
        "pcap": phase_a_pcap,
        "flows_processed": len(phase_a_results),
        "portscan_count": a_portscan_count,
        "dos_hulk_count": a_dos_count,
        "avg_portscan_prob": float(a_avg_ps_prob),
        "avg_dos_hulk_prob": float(a_avg_dh_prob),
        "avg_packet_size": float(a_avg_pkt_size),
        "predictions": phase_a_results,
        "packet_size_stats": phase_a_sizes,
    },
    "phase_b_modified": {
        "description": "Phase 3A generator with larger forward packets and smaller responses",
        "pcap": phase_b_pcap,
        "flows_processed": len(phase_b_results),
        "portscan_count": b_portscan_count,
        "dos_hulk_count": b_dos_count,
        "avg_portscan_prob": float(b_avg_ps_prob),
        "avg_dos_hulk_prob": float(b_avg_dh_prob),
        "avg_packet_size": float(b_avg_pkt_size),
        "predictions": phase_b_results,
        "packet_size_stats": phase_b_sizes,
    },
    "comparison": {
        "portscan_count_change": b_portscan_count - a_portscan_count,
        "dos_hulk_count_change": b_dos_count - a_dos_count,
        "portscan_prob_change": float(b_avg_ps_prob - a_avg_ps_prob),
        "dos_hulk_prob_change": float(b_avg_dh_prob - a_avg_dh_prob),
        "packet_size_change": float(b_avg_pkt_size - a_avg_pkt_size),
        "packet_size_pct_change": float((b_avg_pkt_size - a_avg_pkt_size) / a_avg_pkt_size * 100) if a_avg_pkt_size > 0 else 0,
    },
    "verdict": "IMPROVEMENT" if improvement else "NO IMPROVEMENT",
}

with open(results_file, "w") as f:
    json.dump(report, f, indent=2)

print(f"[OK] Results saved: {results_file}")

print("\n" + "=" * 140)
print("PHASE 3A A/B TEST COMPLETE")
print("=" * 140)
