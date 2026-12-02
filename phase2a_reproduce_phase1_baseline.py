#!/usr/bin/env python3
"""
Reproduce Phase 1 Baseline EXACTLY

Uses the identical pipeline from run_phase1_ab_test.py:
- Manual offline feature extraction (not FlowAggregator.process_packet())
- PcapReader to read raw packets
- Manual flow aggregation and feature computation
- Direct XGBoost inference with CANONICAL_FEATURES ordering

This reproduces the PortScan result BEFORE testing Phase 2A.
"""

import sys
import os
import json
import pickle
import time
from pathlib import Path
from typing import Dict, Any, List
import numpy as np
from scapy.all import PcapReader, IP, TCP, UDP

# Project setup
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
sys.path.insert(0, PROJECT_ROOT)

print(f"[INFO] Project root: {PROJECT_ROOT}")

# Imports
try:
    import joblib
    from services.demo.dos_hulk_demo import (
        generate_dos_hulk_pcap_phase1,
        ATTACKER_IP,
        VICTIM_IP,
    )
except ImportError as e:
    print(f"[ERROR] Import failed: {e}")
    sys.exit(1)

# Paths
SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
TASKS_DIR = os.path.join(PROJECT_ROOT, ".agents", "tasks")

XGB_MODEL_PATH = os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl")
FEATURE_LIST_PATH = os.path.join(MODELS_DIR, "feature_list.json")
LABEL_MAPPING_PATH = os.path.join(MODELS_DIR, "label_mapping.json")

os.makedirs(SCRATCH_DIR, exist_ok=True)
os.makedirs(TASKS_DIR, exist_ok=True)

print("=" * 100)
print("PHASE 1 BASELINE REPRODUCTION (offline manual feature extraction)")
print("=" * 100)

# ========================================================================
# STEP 1: Load model and metadata
# ========================================================================
print("\n[STEP 1] Loading XGBoost model and metadata...")

try:
    xgb_model = joblib.load(XGB_MODEL_PATH)
    print(f"  [OK] XGBoost model loaded")
    print(f"    n_features_in_: {xgb_model.n_features_in_}")
    print(f"    n_classes_: {xgb_model.n_classes_}")
except Exception as e:
    print(f"[ERROR] Failed to load model: {e}")
    sys.exit(1)

with open(FEATURE_LIST_PATH) as f:
    CANONICAL_FEATURES = json.load(f)
print(f"  [OK] Feature list: {len(CANONICAL_FEATURES)} features")

with open(LABEL_MAPPING_PATH) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}
print(f"  [OK] Label mapping: {len(label_idx_to_name)} classes")

# ========================================================================
# STEP 2: Generate Phase 1A PCAP (baseline - with SYN/FIN)
# ========================================================================
print("\n[STEP 2] Generating Phase 1A PCAP (baseline with SYN/FIN)...")

phase1a_pcap = os.path.join(SCRATCH_DIR, "reproduce_phase1a.pcap")
if os.path.exists(phase1a_pcap):
    os.remove(phase1a_pcap)

try:
    result = generate_dos_hulk_pcap_phase1(output_path=phase1a_pcap, num_flows=5)
    print(f"  [OK] Generated: {result}")
except Exception as e:
    print(f"[ERROR] Failed to generate Phase 1A PCAP: {e}")
    sys.exit(1)

# ========================================================================
# STEP 3: Generate Phase 2A PCAP (test - SYN/FIN removed)
# ========================================================================
print("\n[STEP 3] Generating Phase 2A PCAP (SYN/FIN removed)...")

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap_phase2a

phase2a_pcap = os.path.join(SCRATCH_DIR, "reproduce_phase2a.pcap")
if os.path.exists(phase2a_pcap):
    os.remove(phase2a_pcap)

try:
    result = generate_dos_hulk_pcap_phase2a(output_path=phase2a_pcap, num_flows=5)
    print(f"  [OK] Generated: {result}")
except Exception as e:
    print(f"[ERROR] Failed to generate Phase 2A PCAP: {e}")
    sys.exit(1)

# ========================================================================
# STEP 4: Manual offline feature extraction function
# ========================================================================
def extract_flows_offline(pcap_path: str, version_label: str) -> List[Dict[str, Any]]:
    """
    Manual offline feature extraction from PCAP (identical to Phase 1 script).
    
    This is the EXACT method that produced PortScan in the original diagnostic.
    """
    print(f"\n  Processing {version_label}...")
    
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
                
                # Determine flow key
                fwd_key = (src_ip, dst_ip, src_port, dst_port, protocol)
                bwd_key = (dst_ip, src_ip, dst_port, src_port, protocol)
                is_forward = (src_ip == ATTACKER_IP and dst_ip == VICTIM_IP)
                
                # Find or create flow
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
                
                # Add packet to flow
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
                
                # Count flags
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
        
        # Build feature dicts
        completed_flows = []
        for flow_key, flow_dict in flows_by_key.items():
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
            
            # Build canonical features dict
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
            
            # Fill remaining features with 0
            for feat in CANONICAL_FEATURES:
                if feat not in features_dict:
                    features_dict[feat] = 0.0
            
            completed_flows.append({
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
            })
        
        print(f"    Packets processed: {packet_count}")
        print(f"    Flows completed: {len(completed_flows)}")
        
        return completed_flows
    
    except Exception as e:
        print(f"[ERROR] Processing failed: {e}")
        import traceback
        traceback.print_exc()
        return []

# ========================================================================
# STEP 5: Extract features from both PCAPs
# ========================================================================
print("\n[STEP 5] Extracting features from both PCAPs (manual offline method)...")

phase1a_flows = extract_flows_offline(phase1a_pcap, "Phase 1A (SYN/FIN present)")
phase2a_flows = extract_flows_offline(phase2a_pcap, "Phase 2A (SYN/FIN removed)")

if not phase1a_flows or not phase2a_flows:
    print("[ERROR] Failed to extract flows")
    sys.exit(1)

# ========================================================================
# STEP 6: Run XGBoost inference
# ========================================================================
def run_inference(flows: List[Dict[str, Any]], version_label: str) -> Dict[str, Any]:
    """Run XGBoost inference on flows (identical to Phase 1 script)."""
    print(f"\n  Running XGBoost inference on {version_label}...")
    
    dos_hulk_idx = 4
    per_flow_results = []
    
    for flow_idx, flow_dict in enumerate(flows):
        try:
            features = flow_dict.get("features", {})
            feature_array = np.array([features.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)
            
            pred_idx = xgb_model.predict(feature_array)[0]
            pred_proba = xgb_model.predict_proba(feature_array)[0]
            
            predicted_class = label_idx_to_name.get(pred_idx, f"Unknown({pred_idx})")
            dos_hulk_confidence = float(pred_proba[dos_hulk_idx])
            
            # Record key features
            key_features = {
                "SYN Flag Count": features.get("SYN Flag Count", 0),
                "FIN Flag Count": features.get("FIN Flag Count", 0),
                "PSH Flag Count": features.get("PSH Flag Count", 0),
                "ACK Flag Count": features.get("ACK Flag Count", 0),
                "Flow Duration": features.get("Flow Duration", 0),
                "Flow Bytes/s": features.get("Flow Bytes/s", 0),
                "Packet Length Variance": features.get("Packet Length Variance", 0),
            }
            
            per_flow_results.append({
                "flow_id": flow_idx + 1,
                "predicted_class": predicted_class,
                "confidence": float(pred_proba[pred_idx]),
                "dos_hulk_confidence": dos_hulk_confidence,
                "top_3_probabilities": {
                    label_idx_to_name.get(i, str(i)): float(pred_proba[i])
                    for i in np.argsort(pred_proba)[-3:][::-1]
                },
                "key_features": key_features,
                "all_77_features": features,
            })
            
            print(f"    Flow {flow_idx + 1}/5: {predicted_class:25s} conf={float(pred_proba[pred_idx]):.6f}")
        
        except Exception as e:
            print(f"    Flow {flow_idx + 1}: ERROR - {e}")
    
    return per_flow_results

print("\n[STEP 6] Running XGBoost inference on both versions...")

phase1a_results = run_inference(phase1a_flows, "Phase 1A (SYN/FIN present)")
phase2a_results = run_inference(phase2a_flows, "Phase 2A (SYN/FIN removed)")

# ========================================================================
# STEP 7: Analyze and compare
# ========================================================================
print("\n" + "=" * 100)
print("PHASE 1 BASELINE REPRODUCTION RESULTS")
print("=" * 100)

def analyze_results(results, version_label):
    """Analyze results for a version."""
    print(f"\n### {version_label} ###")
    portscan_count = sum(1 for r in results if r["predicted_class"] == "PortScan")
    dos_hulk_count = sum(1 for r in results if r["predicted_class"] == "DoS Hulk")
    
    print(f"Flows processed: {len(results)}")
    print(f"PortScan predictions: {portscan_count}/5 ({portscan_count/5*100:.1f}%)")
    print(f"DoS Hulk predictions: {dos_hulk_count}/5 ({dos_hulk_count/5*100:.1f}%)")
    print(f"Avg confidence: {np.mean([r['confidence'] for r in results]):.6f}")
    
    print(f"\nPer-flow predictions:")
    for r in results:
        print(f"  Flow {r['flow_id']}: {r['predicted_class']:25s} conf={r['confidence']:.6f}")
        print(f"    Top class confidence: {max(r['top_3_probabilities'].values()):.10f}")
        print(f"    SYN={r['key_features']['SYN Flag Count']:.0f}, FIN={r['key_features']['FIN Flag Count']:.0f}, PSH={r['key_features']['PSH Flag Count']:.0f}, ACK={r['key_features']['ACK Flag Count']:.0f}")
    
    return {
        "portscan_count": portscan_count,
        "dos_hulk_count": dos_hulk_count,
        "avg_confidence": np.mean([r['confidence'] for r in results])
    }

phase1a_analysis = analyze_results(phase1a_results, "PHASE 1A (Baseline with SYN/FIN)")
phase2a_analysis = analyze_results(phase2a_results, "PHASE 2A (SYN/FIN removed)")

# ========================================================================
# STEP 8: Hypothesis assessment
# ========================================================================
print("\n" + "=" * 100)
print("HYPOTHESIS ASSESSMENT")
print("=" * 100)

print(f"\nBaseline (Phase 1A):")
print(f"  PortScan: {phase1a_analysis['portscan_count']}/5 ({phase1a_analysis['portscan_count']/5*100:.1f}%)")
print(f"  DoS Hulk: {phase1a_analysis['dos_hulk_count']}/5 ({phase1a_analysis['dos_hulk_count']/5*100:.1f}%)")

print(f"\nTest (Phase 2A):")
print(f"  PortScan: {phase2a_analysis['portscan_count']}/5 ({phase2a_analysis['portscan_count']/5*100:.1f}%)")
print(f"  DoS Hulk: {phase2a_analysis['dos_hulk_count']}/5 ({phase2a_analysis['dos_hulk_count']/5*100:.1f}%)")

print(f"\nChange:")
portscan_change = phase2a_analysis['portscan_count'] - phase1a_analysis['portscan_count']
dos_change = phase2a_analysis['dos_hulk_count'] - phase1a_analysis['dos_hulk_count']
print(f"  PortScan: {portscan_change:+d} flows")
print(f"  DoS Hulk: {dos_change:+d} flows")

if phase1a_analysis['portscan_count'] == 5 and phase2a_analysis['portscan_count'] < 5:
    print(f"\n✓ HYPOTHESIS SUPPORTED: Removing SYN/FIN changed classification away from PortScan")
elif phase1a_analysis['portscan_count'] == 5 and phase2a_analysis['portscan_count'] == 5:
    print(f"\n✗ HYPOTHESIS REJECTED: Removing SYN/FIN had NO EFFECT (still PortScan)")
elif phase1a_analysis['portscan_count'] < 5:
    print(f"\n⚠ BASELINE MISMATCH: Phase 1A baseline did not reproduce 100% PortScan - STOP")
else:
    print(f"\n⚠ UNEXPECTED: Unknown result pattern")

# ========================================================================
# STEP 9: Save detailed results
# ========================================================================
print("\n[STEP 9] Saving results...")

results_file = os.path.join(TASKS_DIR, "phase2a_reproduction_results.json")
results_data = {
    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    "method": "Manual offline feature extraction (identical to Phase 1 script)",
    "phase1a_baseline": {
        "description": "Phase 1 generator with SYN/FIN flags (extended duration ~1.1s)",
        "pcap": phase1a_pcap,
        "flows_processed": len(phase1a_results),
        "predictions": phase1a_results,
        "summary": phase1a_analysis,
    },
    "phase2a_test": {
        "description": "Phase 2A generator with SYN/FIN flags removed",
        "pcap": phase2a_pcap,
        "flows_processed": len(phase2a_results),
        "predictions": phase2a_results,
        "summary": phase2a_analysis,
    },
    "hypothesis": {
        "baseline_reproduced": phase1a_analysis['portscan_count'] == 5,
        "syn_fin_removed": True,
        "classification_changed": portscan_change != 0 or dos_change != 0,
        "verdict": "SUPPORTED" if (phase1a_analysis['portscan_count'] == 5 and phase2a_analysis['portscan_count'] < 5) else ("REJECTED" if (phase1a_analysis['portscan_count'] == 5 and phase2a_analysis['portscan_count'] == 5) else "INCONCLUSIVE")
    }
}

with open(results_file, "w") as f:
    json.dump(results_data, f, indent=2)

print(f"[OK] Results saved: {results_file}")

print("\n" + "=" * 100)
print("REPRODUCTION COMPLETE")
print("=" * 100)
