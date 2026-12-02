#!/usr/bin/env python3
"""
Phase 2A Simple A/B Test

Tests whether removing SYN/FIN flags changes PortScan classification to DoS Hulk.

Compares Phase 1A (baseline with SYN/FIN) vs Phase 2A (SYN/FIN removed).
"""

import pandas as pd
import numpy as np
import json
import pickle
import sys
import os
from pathlib import Path

sys.path.insert(0, '.')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap_phase1, generate_dos_hulk_pcap_phase2a
from services.feature_extractor.flow_aggregator import FlowAggregator
from scapy.all import PcapReader

print("=" * 100)
print("PHASE 2A A/B TEST: SYN/FIN Flag Removal")
print("=" * 100)

# Load models and features
print("\n[SETUP] Loading XGBoost model and feature list...")
with open('models/cicids2017/label_mapping.json') as f:
    label_map = json.load(f)
idx_to_label = {int(k): v for k, v in label_map.items()}

with open('models/cicids2017/xgboost_cicids2017.pkl', 'rb') as f:
    xgb_model = pickle.load(f)

with open('models/cicids2017/feature_list.json') as f:
    feature_names = json.load(f)

print(f"[OK] Loaded {len(idx_to_label)} classes")
print(f"[OK] Loaded XGBoost model")
print(f"[OK] Loaded {len(feature_names)} features")

# Key features to track (from diagnostic)
key_features = {
    'SYN Flag Count': None,
    'FIN Flag Count': None,
    'PSH Flag Count': None,
    'ACK Flag Count': None,
    'Flow Duration': None,
    'Flow Packets/s': None,
    'Packet Length Variance': None,
    'Bwd Packet Length Std': None,
    'Idle Mean': None,
    'Fwd Seg Size Min': None,
    'Active Min': None,
    'Bwd Packet Length Mean': None,
    'Bwd IAT Min': None,
    'Packet Length Mean': None,
    'Subflow Fwd Packets': None
}

# Map feature names to indices
key_feature_indices = {}
for feat_name in key_features.keys():
    try:
        idx = feature_names.index(feat_name)
        key_feature_indices[feat_name] = idx
    except ValueError:
        print(f"[WARN] Feature not found in list: {feat_name}")

print(f"[OK] Mapped {len(key_feature_indices)} key features")

def process_pcap_flows(pcap_path, phase_name):
    """Process PCAP through FlowAggregator and run XGBoost inference."""
    print(f"\n--- Processing {phase_name} ---")
    print(f"PCAP: {pcap_path}")
    
    # Initialize FlowAggregator
    aggregator = FlowAggregator('models/cicids2017/feature_list.json', flow_timeout_seconds=2.0)
    
    # Process packets
    flows_list = []
    packet_count = 0
    
    try:
        with PcapReader(pcap_path) as pcap_reader:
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
                    flows_list.append(completed_flow)
        
        # Flush remaining flows
        remaining = aggregator.flush_all()
        flows_list.extend(remaining)
        
        print(f"[OK] Processed {packet_count} packets → {len(flows_list)} flows")
        
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()
        return None
    
    # Extract features and run inference
    print(f"[INFERENCE] Running XGBoost on {len(flows_list)} flows...")
    
    results = []
    for flow_idx, flow in enumerate(flows_list):
        # Extract features from flow dict
        if isinstance(flow, dict) and 'features' in flow:
            feat_dict = flow['features']
            feat_array = np.array([feat_dict.get(name, 0.0) for name in feature_names], dtype=np.float32)
        else:
            print(f"  Flow {flow_idx}: Unexpected format")
            continue
        
        # Predict
        try:
            pred_idx = int(xgb_model.predict([feat_array])[0])
            pred_prob = xgb_model.predict_proba([feat_array])[0]
            pred_label = idx_to_label[pred_idx]
            confidence = float(pred_prob[pred_idx])
            
            # Extract key features
            key_feat_values = {}
            for feat_name, feat_idx in key_feature_indices.items():
                key_feat_values[feat_name] = float(feat_array[feat_idx])
            
            # Build probabilities dict (top 3 classes)
            top_3_idx = np.argsort(pred_prob)[-3:][::-1]
            probs = {idx_to_label[int(i)]: float(pred_prob[int(i)]) for i in top_3_idx}
            
            result = {
                "flow_index": flow_idx + 1,
                "predicted_label": pred_label,
                "confidence": confidence,
                "xgboost_probabilities": probs,
                "key_features": key_feat_values,
                "raw_features_77": feat_array.tolist()
            }
            
            results.append(result)
            
            print(f"  Flow {flow_idx + 1}/5: {pred_label:20s} conf={confidence:.6f}")
            
        except Exception as e:
            print(f"  Flow {flow_idx + 1}: Prediction error: {e}")
    
    return results

# ========================================================================
# STEP 1: Generate PCAPs
# ========================================================================
print("\n" + "=" * 100)
print("STEP 1: Generate Phase 1A and Phase 2A PCAPs")
print("=" * 100)

pcap_dir = Path("scratch")
pcap_dir.mkdir(exist_ok=True)

phase1a_pcap = str(pcap_dir / "dos_hulk_phase1a.pcap")
phase2a_pcap = str(pcap_dir / "dos_hulk_phase2a.pcap")

print(f"\n[GENERATE] Phase 1A (baseline with SYN/FIN)...")
result1a = generate_dos_hulk_pcap_phase1(output_path=phase1a_pcap, num_flows=5)
print(f"[OK] {result1a}")

print(f"\n[GENERATE] Phase 2A (SYN/FIN removed)...")
result2a = generate_dos_hulk_pcap_phase2a(output_path=phase2a_pcap, num_flows=5)
print(f"[OK] {result2a}")

# ========================================================================
# STEP 2: Process both PCAPs through FlowAggregator + XGBoost
# ========================================================================
print("\n" + "=" * 100)
print("STEP 2: Process both PCAPs through production pipeline")
print("=" * 100)

phase1a_results = process_pcap_flows(phase1a_pcap, "Phase 1A (SYN/FIN present)")
phase2a_results = process_pcap_flows(phase2a_pcap, "Phase 2A (SYN/FIN removed)")

if not phase1a_results or not phase2a_results:
    print("[ERROR] Failed to process PCAPs")
    sys.exit(1)

# ========================================================================
# STEP 3: A/B Comparison
# ========================================================================
print("\n" + "=" * 100)
print("STEP 3: A/B COMPARISON RESULTS")
print("=" * 100)

# Count predictions
phase1a_dos_count = sum(1 for r in phase1a_results if r["predicted_label"] == "DoS Hulk")
phase1a_portscan_count = sum(1 for r in phase1a_results if r["predicted_label"] == "PortScan")

phase2a_dos_count = sum(1 for r in phase2a_results if r["predicted_label"] == "DoS Hulk")
phase2a_portscan_count = sum(1 for r in phase2a_results if r["predicted_label"] == "PortScan")

print(f"\n### BASELINE (Phase 1A - with SYN/FIN) ###")
print(f"  Flows processed: {len(phase1a_results)}")
print(f"  DoS Hulk: {phase1a_dos_count}/5 ({phase1a_dos_count/5*100:.1f}%)")
print(f"  PortScan: {phase1a_portscan_count}/5 ({phase1a_portscan_count/5*100:.1f}%)")
print(f"  Avg confidence: {np.mean([r['confidence'] for r in phase1a_results]):.6f}")

print(f"\n### TEST (Phase 2A - SYN/FIN removed) ###")
print(f"  Flows processed: {len(phase2a_results)}")
print(f"  DoS Hulk: {phase2a_dos_count}/5 ({phase2a_dos_count/5*100:.1f}%)")
print(f"  PortScan: {phase2a_portscan_count}/5 ({phase2a_portscan_count/5*100:.1f}%)")
print(f"  Avg confidence: {np.mean([r['confidence'] for r in phase2a_results]):.6f}")

print(f"\n### CHANGE ###")
dos_change = phase2a_dos_count - phase1a_dos_count
portscan_change = phase2a_portscan_count - phase1a_portscan_count
print(f"  DoS Hulk change: {dos_change:+d} flows ({dos_change/5*100:+.1f}%)")
print(f"  PortScan change: {portscan_change:+d} flows ({portscan_change/5*100:+.1f}%)")

print(f"\n### HYPOTHESIS ASSESSMENT ###")
if phase2a_dos_count > phase1a_dos_count:
    print(f"  ✓ HYPOTHESIS SUPPORTED")
    print(f"    Removing SYN/FIN flags INCREASED DoS Hulk classification")
    print(f"    → SYN/FIN flags were a strong signal for PortScan classification")
elif phase2a_dos_count == phase1a_dos_count:
    print(f"  ✗ HYPOTHESIS REJECTED")
    print(f"    Removing SYN/FIN flags had NO EFFECT on classification")
    print(f"    → Different features are driving the PortScan decision")
else:
    print(f"  ⚠ UNEXPECTED")
    print(f"    DoS Hulk count DECREASED after SYN/FIN removal")

# ========================================================================
# STEP 4: Detailed Feature Comparison
# ========================================================================
print(f"\n" + "=" * 100)
print(f"STEP 4: DETAILED FEATURE COMPARISON (5 Key Features)")
print(f"=" * 100)

key_features_to_show = [
    'SYN Flag Count',
    'FIN Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'Flow Duration'
]

print(f"\n{'Feature':<25} {'Phase 1A (Mean)':<20} {'Phase 2A (Mean)':<20} {'Expected Change':<20}")
print("-" * 85)

for feat_name in key_features_to_show:
    if feat_name in key_feature_indices:
        feat_idx = key_feature_indices[feat_name]
        phase1a_vals = [r['key_features'].get(feat_name, 0) for r in phase1a_results]
        phase2a_vals = [r['key_features'].get(feat_name, 0) for r in phase2a_results]
        
        phase1a_mean = np.mean(phase1a_vals)
        phase2a_mean = np.mean(phase2a_vals)
        
        expected = ""
        if feat_name == 'SYN Flag Count':
            expected = "2.0 → 0 (removed)"
        elif feat_name == 'FIN Flag Count':
            expected = "1.0 → 0 (removed)"
        else:
            expected = "(unchanged)"
        
        print(f"{feat_name:<25} {phase1a_mean:<20.2f} {phase2a_mean:<20.2f} {expected:<20}")

# ========================================================================
# STEP 5: Save Results
# ========================================================================
print(f"\n" + "=" * 100)
print(f"STEP 5: SAVE RESULTS")
print(f"=" * 100)

results_path = Path(".agents/tasks/phase2a_ab_test_results.json")
results_path.parent.mkdir(parents=True, exist_ok=True)

full_results = {
    "timestamp": pd.Timestamp.now().isoformat(),
    "experiment": "Phase 2A: SYN/FIN Flag Removal",
    "phase1a": {
        "description": "Baseline with SYN/FIN flags (extended duration ~1.1s)",
        "flows_processed": len(phase1a_results),
        "predictions": phase1a_results,
        "summary": {
            "dos_hulk_count": phase1a_dos_count,
            "dos_hulk_rate": phase1a_dos_count / 5,
            "portscan_count": phase1a_portscan_count,
            "portscan_rate": phase1a_portscan_count / 5,
            "avg_confidence": float(np.mean([r['confidence'] for r in phase1a_results]))
        }
    },
    "phase2a": {
        "description": "SYN and FIN flags removed from all packets",
        "flows_processed": len(phase2a_results),
        "predictions": phase2a_results,
        "summary": {
            "dos_hulk_count": phase2a_dos_count,
            "dos_hulk_rate": phase2a_dos_count / 5,
            "portscan_count": phase2a_portscan_count,
            "portscan_rate": phase2a_portscan_count / 5,
            "avg_confidence": float(np.mean([r['confidence'] for r in phase2a_results]))
        }
    },
    "hypothesis": {
        "expected": "SYN/FIN flags driving PortScan classification",
        "prediction": "Phase 2A (without SYN/FIN) should increase DoS Hulk classification",
        "result": "SUPPORTED" if phase2a_dos_count > phase1a_dos_count else ("REJECTED" if phase2a_dos_count == phase1a_dos_count else "UNEXPECTED"),
        "dos_change": dos_change,
        "portscan_change": portscan_change
    }
}

with open(results_path, "w") as f:
    json.dump(full_results, f, indent=2)

print(f"[OK] Results saved: {results_path}")

# ========================================================================
# Final Summary
# ========================================================================
print(f"\n" + "=" * 100)
print(f"PHASE 2A A/B TEST COMPLETE")
print(f"=" * 100)
print(f"\nVERDICT: ", end="")
if phase2a_dos_count > phase1a_dos_count:
    print("✓ HYPOTHESIS SUPPORTED - SYN/FIN flags are the root cause")
elif phase2a_dos_count == phase1a_dos_count:
    print("✗ HYPOTHESIS REJECTED - SYN/FIN removal had no effect")
else:
    print("⚠ UNEXPECTED - Further investigation needed")

print(f"\nNext step: See detailed results in {results_path}")
