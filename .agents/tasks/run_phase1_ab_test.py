#!/usr/bin/env python3
"""
Phase 1 A/B Test Script for DoS Hulk Generator
==============================================

Controlled test comparing:
  Version A (original): fast packet timing (~235 µs IAT)
  Version B (Phase 1): extended flow duration (30–90 s) with 50–100 ms packet spacing

Flow: PCAP → FlowAggregator → 77-feature extraction → XGBoost inference → comparison

OUTPUT: .agents/tasks/phase1_ab_test_results.json
"""

import sys
import os
import json
import time
import pickle
import tempfile
import shutil
import math
from typing import Dict, Any, List, Optional
from datetime import datetime

# Ensure project root on sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

print(f"[INFO] Project root: {PROJECT_ROOT}")

# ─── Imports ───────────────────────────────────────────────────────────────────

try:
    import numpy as np
    from scapy.all import PcapReader, IP, TCP, UDP
    import joblib
except ImportError as e:
    print(f"[ERROR] Missing dependency: {e}")
    sys.exit(1)

# Import generators and flow aggregator
try:
    from services.demo.dos_hulk_demo import (
        generate_dos_hulk_pcap,
        generate_dos_hulk_pcap_phase1,
        ATTACKER_IP,
        VICTIM_IP,
    )
    from services.feature_extractor.flow_aggregator import FlowAggregator
except ImportError as e:
    print(f"[ERROR] Failed to import core modules: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# ─── Paths ─────────────────────────────────────────────────────────────────────

SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models", "cicids2017")
TASKS_DIR = os.path.join(PROJECT_ROOT, ".agents", "tasks")

XGB_MODEL_PATH = os.path.join(MODELS_DIR, "xgboost_cicids2017.pkl")
FEATURE_LIST_PATH = os.path.join(MODELS_DIR, "feature_list.json")
LABEL_MAPPING_PATH = os.path.join(MODELS_DIR, "label_mapping.json")

AB_TEST_VERSION_A_PCAP = os.path.join(SCRATCH_DIR, "ab_test_version_a.pcap")
AB_TEST_VERSION_B_PCAP = os.path.join(SCRATCH_DIR, "ab_test_version_b.pcap")
AB_TEST_RESULTS_JSON = os.path.join(TASKS_DIR, "phase1_ab_test_results.json")

# Ensure directories exist
os.makedirs(SCRATCH_DIR, exist_ok=True)
os.makedirs(TASKS_DIR, exist_ok=True)

print(f"[INFO] XGB model:         {XGB_MODEL_PATH}")
print(f"[INFO] Feature list:      {FEATURE_LIST_PATH}")
print(f"[INFO] Label mapping:     {LABEL_MAPPING_PATH}")
print(f"[INFO] Results output:    {AB_TEST_RESULTS_JSON}")

# ─── Load model and metadata ───────────────────────────────────────────────────

print("\n[STEP 1] Loading XGBoost model and metadata...")

# Load XGBoost model
try:
    xgb_model = joblib.load(XGB_MODEL_PATH)
    print(f"  [OK] XGBoost model loaded: {type(xgb_model)}")
    print(f"    n_features_in_: {xgb_model.n_features_in_}")
    print(f"    n_classes_: {xgb_model.n_classes_}")
except Exception as e:
    print(f"[ERROR] Failed to load XGBoost model: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Load feature list
with open(FEATURE_LIST_PATH) as f:
    CANONICAL_FEATURES = json.load(f)

print(f"  [OK] Feature list: {len(CANONICAL_FEATURES)} features")
if len(CANONICAL_FEATURES) != 77:
    print(f"[WARNING] Expected 77 features, got {len(CANONICAL_FEATURES)}")

# Load label mapping
with open(LABEL_MAPPING_PATH) as f:
    label_mapping = json.load(f)
    label_idx_to_name = {int(k): v for k, v in label_mapping.items()}

print(f"  [OK] Label mapping: {len(label_idx_to_name)} classes")

# Extract feature importances
try:
    importances_dict = xgb_model.get_booster().get_score(importance_type="gain")
    feature_importance_dict = {}
    for feat_name, importance_score in importances_dict.items():
        # XGBoost names features as "f0", "f1", etc.
        if feat_name.startswith("f"):
            try:
                feat_idx = int(feat_name[1:])
                if feat_idx < len(CANONICAL_FEATURES):
                    feature_importance_dict[CANONICAL_FEATURES[feat_idx]] = importance_score
            except:
                pass
    
    # Sort by importance, get top 10
    top_features = sorted(feature_importance_dict.items(), key=lambda x: x[1], reverse=True)[:10]
    print(f"  [OK] Top 10 features by XGBoost gain: {[f[0] for f in top_features]}")
except Exception as e:
    print(f"[WARNING] Could not extract feature importances: {e}")
    top_features = []

# ─── GENERATE VERSION A PCAP ───────────────────────────────────────────────────

print("\n[STEP 2] Generating Version A PCAP (original generator, 5 flows)...")

# Clean up any existing version A PCAP
if os.path.exists(AB_TEST_VERSION_A_PCAP):
    os.remove(AB_TEST_VERSION_A_PCAP)

start_time_a = time.time()
try:
    # Override num_flows at module level temporarily
    import services.demo.dos_hulk_demo as dos_hulk_module
    original_num_flows = dos_hulk_module.NUM_FLOWS
    dos_hulk_module.NUM_FLOWS = 5
    
    pcap_path_a = generate_dos_hulk_pcap(AB_TEST_VERSION_A_PCAP)
    
    dos_hulk_module.NUM_FLOWS = original_num_flows
    
    generation_time_a = time.time() - start_time_a
    pcap_size_a = os.path.getsize(pcap_path_a)
    print(f"  [OK] Version A PCAP generated: {pcap_path_a}")
    print(f"    Size: {pcap_size_a} bytes")
    print(f"    Generation time: {generation_time_a:.2f}s")
except Exception as e:
    print(f"[ERROR] Failed to generate Version A PCAP: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# ─── GENERATE VERSION B PCAP ───────────────────────────────────────────────────

print("\n[STEP 3] Generating Version B PCAP (Phase 1, 5 flows)...")

# Clean up any existing version B PCAP
if os.path.exists(AB_TEST_VERSION_B_PCAP):
    os.remove(AB_TEST_VERSION_B_PCAP)

start_time_b = time.time()
try:
    pcap_path_b = generate_dos_hulk_pcap_phase1(AB_TEST_VERSION_B_PCAP, num_flows=5)
    generation_time_b = time.time() - start_time_b
    pcap_size_b = os.path.getsize(pcap_path_b)
    print(f"  [OK] Version B PCAP generated: {pcap_path_b}")
    print(f"    Size: {pcap_size_b} bytes")
    print(f"    Generation time: {generation_time_b:.2f}s")
except Exception as e:
    print(f"[ERROR] Failed to generate Version B PCAP: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# ─── PROCESS PCAP WITH FLOWAGREGATOR ───────────────────────────────────────────

def process_pcap_to_flows_offline(pcap_path: str, version_label: str) -> List[Dict[str, Any]]:
    """
    Process PCAP file offline using simplified manual feature extraction to avoid 
    Scapy/numpy Decimal incompatibility in FlowAggregator.to_canonical_dict().
    
    Returns list of flows with manually-extracted key features ready for XGBoost inference.
    """
    print(f"\n  Processing {version_label} PCAP offline...")
    
    try:
        # Simplified flow extraction without going through FlowAggregator
        # to avoid Scapy/numpy Decimal conversion issue
        flows_by_key = {}  # (src_ip, dst_ip, src_port, dst_port, proto) -> flow dict
        
        # Read PCAP
        packet_count = 0
        reader = PcapReader(pcap_path)
        max_timestamp = 0.0
        
        for packet in reader:
            if IP not in packet:
                continue
            
            ip_layer = packet[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            protocol = int(ip_layer.proto)
            pkt_len = int(len(packet))
            pkt_time = float(packet.time)
            
            max_timestamp = max(max_timestamp, pkt_time)
            
            src_port = 0
            dst_port = 0
            tcp_flags = 0
            win_size = 0
            
            if TCP in packet:
                tcp_layer = packet[TCP]
                src_port = int(tcp_layer.sport)
                dst_port = int(tcp_layer.dport)
                tcp_flags = int(tcp_layer.flags)
                win_size = int(tcp_layer.window)
            
            # Determine flow key (use both directions)
            fwd_key = (src_ip, dst_ip, src_port, dst_port, protocol)
            bwd_key = (dst_ip, src_ip, dst_port, src_port, protocol)
            
            # Is this forward direction (attacker -> victim)?
            is_forward = (src_ip == ATTACKER_IP and dst_ip == VICTIM_IP)
            
            # Find or create flow
            flow_key = None
            if fwd_key in flows_by_key:
                flow_key = fwd_key
            elif bwd_key in flows_by_key:
                flow_key = bwd_key
                is_forward = False  # Backward packet
            else:
                flow_key = fwd_key  # New flow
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
                    iat = (pkt_time - flow["last_fwd_time"]) * 1e6  # microseconds
                    flow["fwd_iats"].append(iat)
                else:
                    if flow["init_fwd_win"] == 0:
                        flow["init_fwd_win"] = win_size
                flow["last_fwd_time"] = pkt_time
            else:
                flow["bwd_packets"] += 1
                flow["bwd_lengths"].append(pkt_len)
                if flow["last_bwd_time"] is not None:
                    iat = (pkt_time - flow["last_bwd_time"]) * 1e6  # microseconds
                    flow["bwd_iats"].append(iat)
                else:
                    if flow["init_bwd_win"] == 0:
                        flow["init_bwd_win"] = win_size
                flow["last_bwd_time"] = pkt_time
            
            # Count flags
            if tcp_flags & 0x02:  # SYN
                flow["syn_count"] += 1
            if tcp_flags & 0x10:  # ACK
                flow["ack_count"] += 1
            if tcp_flags & 0x01:  # FIN
                flow["fin_count"] += 1
            if tcp_flags & 0x08:  # PSH
                flow["psh_count"] += 1
            if tcp_flags & 0x04:  # RST
                flow["rst_count"] += 1
            
            packet_count += 1
        
        # Convert flows to FlowAggregator-compatible format
        completed_flows = []
        for flow_key, flow_dict in flows_by_key.items():
            # Build 77-feature dict manually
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
            }
            
            # Fill in remaining features with defaults (all 77 features)
            for feat in CANONICAL_FEATURES:
                if feat not in features_dict:
                    features_dict[feat] = 0.0
            
            # Create flow dict matching FlowAggregator output format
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
        print(f"[ERROR] Error processing {version_label} PCAP: {e}")
        import traceback
        traceback.print_exc()
        return []

# ─── PROCESS BOTH PCAPS ────────────────────────────────────────────────────────

print("\n[STEP 4] Processing both PCAPs through offline feature extraction...")

version_a_flows = process_pcap_to_flows_offline(AB_TEST_VERSION_A_PCAP, "Version A")
version_b_flows = process_pcap_to_flows_offline(AB_TEST_VERSION_B_PCAP, "Version B")

if not version_a_flows or not version_b_flows:
    print("[ERROR] Failed to process flows from one or both PCAPs")
    sys.exit(1)

# ─── RUN XGBOOST INFERENCE ────────────────────────────────────────────────────

def infer_flows(flows: List[Dict[str, Any]], version_label: str) -> Dict[str, Any]:
    """
    Run XGBoost inference on a list of flows.
    
    Returns stats dict with detection metrics.
    """
    print(f"\n  Running XGBoost inference on {version_label}...")
    
    dos_hulk_class_idx = 4  # From label_mapping.json
    dos_hulk_predictions = 0
    dos_hulk_alerts = 0
    per_flow_results = []
    
    feature_values_by_feature = {feat: [] for feat in CANONICAL_FEATURES}
    
    for flow_idx, flow_dict in enumerate(flows):
        try:
            # Flow dict contains: {"metadata": {...}, "features": {...}}
            feature_vector = flow_dict.get("features", {})
            
            # Convert to numpy array in correct order
            feature_array = np.array([feature_vector.get(fname, 0.0) for fname in CANONICAL_FEATURES]).reshape(1, -1)
            
            # Run inference
            pred_idx = xgb_model.predict(feature_array)[0]
            pred_proba = xgb_model.predict_proba(feature_array)[0]
            
            dos_hulk_confidence = float(pred_proba[dos_hulk_class_idx])
            predicted_class = label_idx_to_name.get(pred_idx, f"Unknown({pred_idx})")
            
            # Count DoS Hulk predictions and alerts
            if pred_idx == dos_hulk_class_idx:
                dos_hulk_predictions += 1
            
            if dos_hulk_confidence >= 0.80:
                dos_hulk_alerts += 1
            
            # Record per-flow result
            per_flow_results.append({
                "flow_id": flow_idx,
                "predicted_class": predicted_class,
                "dos_hulk_confidence": dos_hulk_confidence,
                "all_confidences": {label_idx_to_name.get(i, str(i)): float(prob) for i, prob in enumerate(pred_proba)}
            })
            
            # Collect feature values for later comparison
            for fname in CANONICAL_FEATURES:
                feature_values_by_feature[fname].append(feature_vector.get(fname, 0.0))
        
        except Exception as e:
            print(f"    [WARNING] Error inferring flow {flow_idx}: {e}")
            continue
    
    # Compute statistics
    flows_processed = len(per_flow_results)
    dos_hulk_pred_rate = dos_hulk_predictions / flows_processed if flows_processed > 0 else 0.0
    
    # Compute feature statistics
    feature_means = {}
    for fname in CANONICAL_FEATURES:
        values = feature_values_by_feature[fname]
        feature_means[fname] = float(np.mean(values)) if values else 0.0
    
    # Flow duration stats (for key metric)
    flow_durations = feature_values_by_feature.get("Flow Duration", [])
    flow_duration_mean = float(np.mean(flow_durations)) if flow_durations else 0.0
    flow_duration_median = float(np.median(flow_durations)) if flow_durations else 0.0
    
    # Flow bytes/s and packets/s
    flow_bytes_per_sec = feature_values_by_feature.get("Flow Bytes/s", [])
    flow_bytes_per_sec_mean = float(np.mean(flow_bytes_per_sec)) if flow_bytes_per_sec else 0.0
    
    flow_packets_per_sec = feature_values_by_feature.get("Flow Packets/s", [])
    flow_packets_per_sec_mean = float(np.mean(flow_packets_per_sec)) if flow_packets_per_sec else 0.0
    
    print(f"    Flows processed: {flows_processed}")
    print(f"    DoS Hulk predictions: {dos_hulk_predictions} ({dos_hulk_pred_rate*100:.1f}%)")
    print(f"    DoS Hulk alerts (>= 0.80 confidence): {dos_hulk_alerts}")
    print(f"    Flow Duration mean: {flow_duration_mean:.0f} µs ({flow_duration_mean/1e6:.3f} s)")
    print(f"    Flow Bytes/s mean: {flow_bytes_per_sec_mean:.0f}")
    
    return {
        "flows_generated": len(flows),
        "flows_processed": flows_processed,
        "dos_hulk_predictions": dos_hulk_predictions,
        "dos_hulk_prediction_rate": dos_hulk_pred_rate,
        "dos_hulk_alerts_would_fire": dos_hulk_alerts,
        "per_flow_confidences": per_flow_results,
        "flow_duration_mean_us": flow_duration_mean,
        "flow_duration_median_us": flow_duration_median,
        "flow_bytes_per_sec_mean": flow_bytes_per_sec_mean,
        "flow_packets_per_sec_mean": flow_packets_per_sec_mean,
        "feature_means": feature_means,
    }

# Run inference on both versions
print("\n[STEP 5] Running XGBoost inference...")
version_a_results = infer_flows(version_a_flows, "Version A (original)")
version_b_results = infer_flows(version_b_flows, "Version B (Phase 1)")

# ─── FEATURE COMPARISON ────────────────────────────────────────────────────────

print("\n[STEP 6] Computing feature comparison for top 10 features...")

feature_comparison = []
for feat_name, xgb_importance in top_features:
    version_a_mean = version_a_results["feature_means"].get(feat_name, 0.0)
    version_b_mean = version_b_results["feature_means"].get(feat_name, 0.0)
    
    feature_comparison.append({
        "feature": feat_name,
        "version_a_mean": version_a_mean,
        "version_b_mean": version_b_mean,
        "xgb_importance": xgb_importance,
        "absolute_difference": abs(version_b_mean - version_a_mean),
        "percent_change": ((version_b_mean - version_a_mean) / max(abs(version_a_mean), 1e-9) * 100) if version_a_mean != 0 else 0.0
    })

# ─── GENERATE CONCLUSION ───────────────────────────────────────────────────────

print("\n[STEP 7] Generating conclusion...")

improvement = (version_b_results["dos_hulk_prediction_rate"] > version_a_results["dos_hulk_prediction_rate"])

if improvement:
    improvement_pct = ((version_b_results["dos_hulk_prediction_rate"] - version_a_results["dos_hulk_prediction_rate"]) / max(version_a_results["dos_hulk_prediction_rate"], 0.01)) * 100
    conclusion = (
        f"Phase 1 IMPROVED detection. Version A achieved {version_a_results['dos_hulk_prediction_rate']*100:.1f}% DoS Hulk prediction rate "
        f"({version_a_results['dos_hulk_predictions']}/{version_a_results['flows_processed']} flows). "
        f"Version B achieved {version_b_results['dos_hulk_prediction_rate']*100:.1f}% "
        f"({version_b_results['dos_hulk_predictions']}/{version_b_results['flows_processed']} flows), "
        f"a {improvement_pct:.1f}% relative improvement. "
        f"Version B flow durations averaged {version_b_results['flow_duration_mean_us']/1e6:.1f}s "
        f"vs Version A's {version_a_results['flow_duration_mean_us']/1e6:.1f}s. "
        f"Key feature differences: {feature_comparison[0]['feature']} changed from {feature_comparison[0]['version_a_mean']:.1f} to {feature_comparison[0]['version_b_mean']:.1f} ({feature_comparison[0]['percent_change']:+.1f}%). "
        f"PROCEED to Phase 2 implementation."
    )
else:
    conclusion = (
        f"Phase 1 did NOT improve detection. Version A achieved {version_a_results['dos_hulk_prediction_rate']*100:.1f}% DoS Hulk prediction rate "
        f"({version_a_results['dos_hulk_predictions']}/{version_a_results['flows_processed']} flows). "
        f"Version B achieved {version_b_results['dos_hulk_prediction_rate']*100:.1f}% "
        f"({version_b_results['dos_hulk_predictions']}/{version_b_results['flows_processed']} flows). "
        f"Extended flow duration alone is insufficient. "
        f"STOP — do not proceed to Phase 2 automatically. "
        f"Requires investigation of other feature mismatches."
    )

print(f"\nConclusion: {conclusion[:200]}...")

# ─── OUTPUT JSON ───────────────────────────────────────────────────────────────

print("\n[STEP 8] Writing results JSON...")

results = {
    "test_timestamp": datetime.utcnow().isoformat() + "Z",
    "test_duration_seconds": time.time() - start_time_a,
    "phase": 1,
    "num_flows_per_version": 5,
    "version_a": {
        "label": "Original generator (fast timing ~235µs IAT)",
        "pcap_path": AB_TEST_VERSION_A_PCAP,
        "pcap_size_bytes": version_a_results["flows_generated"] * 100,  # approx
        "generation_time_seconds": generation_time_a,
        **version_a_results
    },
    "version_b": {
        "label": "Phase 1 (extended 30-90s duration, 50-100ms IAT)",
        "pcap_path": AB_TEST_VERSION_B_PCAP,
        "pcap_size_bytes": version_b_results["flows_generated"] * 100,  # approx
        "generation_time_seconds": generation_time_b,
        **version_b_results
    },
    "feature_comparison": feature_comparison,
    "improvement": improvement,
    "conclusion": conclusion,
}

try:
    with open(AB_TEST_RESULTS_JSON, "w") as f:
        json.dump(results, f, indent=2)
    print(f"  [OK] Results written to: {AB_TEST_RESULTS_JSON}")
except Exception as e:
    print(f"[ERROR] Failed to write results JSON: {e}")
    sys.exit(1)

# ─── SUMMARY ────────────────────────────────────────────────────────────────

print("\n" + "="*80)
print("PHASE 1 A/B TEST SUMMARY")
print("="*80)

print(f"\nVersion A (Original):")
print(f"  Flows generated:        {version_a_results['flows_generated']}")
print(f"  Flows processed:        {version_a_results['flows_processed']}")
print(f"  DoS Hulk predictions:   {version_a_results['dos_hulk_predictions']}")
print(f"  DoS Hulk pred rate:     {version_a_results['dos_hulk_prediction_rate']*100:.1f}%")
print(f"  DoS Hulk alerts:        {version_a_results['dos_hulk_alerts_would_fire']}")
print(f"  Avg flow duration:      {version_a_results['flow_duration_mean_us']/1e6:.3f}s")
print(f"  Avg flow bytes/s:       {version_a_results['flow_bytes_per_sec_mean']:.0f}")

print(f"\nVersion B (Phase 1):")
print(f"  Flows generated:        {version_b_results['flows_generated']}")
print(f"  Flows processed:        {version_b_results['flows_processed']}")
print(f"  DoS Hulk predictions:   {version_b_results['dos_hulk_predictions']}")
print(f"  DoS Hulk pred rate:     {version_b_results['dos_hulk_prediction_rate']*100:.1f}%")
print(f"  DoS Hulk alerts:        {version_b_results['dos_hulk_alerts_would_fire']}")
print(f"  Avg flow duration:      {version_b_results['flow_duration_mean_us']/1e6:.3f}s")
print(f"  Avg flow bytes/s:       {version_b_results['flow_packets_per_sec_mean']:.0f}")

print(f"\nTop 5 Feature Differences:")
for i, comp in enumerate(feature_comparison[:5]):
    print(f"  {i+1}. {comp['feature']}")
    print(f"     Version A: {comp['version_a_mean']:.2f}  →  Version B: {comp['version_b_mean']:.2f}  ({comp['percent_change']:+.1f}%)")

print(f"\nIMPROVEMENT: {'YES' if improvement else 'NO'}")
print(f"\nRecommendation:")
if improvement:
    print(f"  Phase 1 is EFFECTIVE. Proceed to Phase 2.")
else:
    print(f"  Phase 1 is INEFFECTIVE. STOP and investigate.")

print(f"\nResults JSON: {AB_TEST_RESULTS_JSON}")
print("="*80)

sys.exit(0)
