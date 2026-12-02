#!/usr/bin/env python3
"""
Phase 2A A/B Test Runner

Tests whether removing SYN/FIN flags changes PortScan classification to DoS Hulk.

Runs both Phase 1A (baseline) and Phase 2A (SYN/FIN removed) through:
1. PCAP replay
2. FlowAggregator (77-feature extraction)
3. Preprocessing
4. XGBoost inference
5. Database recording

Captures all predictions, probabilities, and 77-feature vectors.
"""

import os
import sys
import json
import time
import subprocess
from pathlib import Path
import numpy as np
import pandas as pd

# Add repo to path
sys.path.insert(0, '.')

from services.demo.dos_hulk_demo import generate_dos_hulk_pcap_phase1, generate_dos_hulk_pcap_phase2a
from app.utils.pcap_player import PcapPlayer
from app.network_traffic.flow_aggregator import FlowAggregator
from app.ml.ml_pipeline import MLPipeline
from app.database.models import Alert, FlowRecord
from database.db import DatabaseManager
from feature_list import FEATURE_LIST


def run_phase2a_ab_test():
    """Execute full A/B test through production pipeline."""
    
    print("=" * 80)
    print("PHASE 2A A/B TEST: SYN/FIN Flag Removal")
    print("=" * 80)
    
    # Ensure scratch directory exists
    scratch_dir = Path("scratch")
    scratch_dir.mkdir(exist_ok=True)
    
    results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "phase1a": {
            "description": "Baseline: Phase 1 with SYN/FIN flags (extended duration ~1.1s)",
            "flows_generated": 0,
            "flows_processed": 0,
            "predictions": [],
            "summary": {}
        },
        "phase2a": {
            "description": "Phase 2A: SYN/FIN flags removed",
            "flows_generated": 0,
            "flows_processed": 0,
            "predictions": [],
            "summary": {}
        }
    }
    
    # ========================================================================
    # STEP 1: Generate PCAPs
    # ========================================================================
    print("\n" + "=" * 80)
    print("STEP 1: Generate Phase 1A and Phase 2A PCAP files")
    print("=" * 80)
    
    phase1a_pcap = "scratch/dos_hulk_phase1a.pcap"
    phase2a_pcap = "scratch/dos_hulk_phase2a.pcap"
    
    print(f"\n[GENERATE] Phase 1A (baseline)...")
    result1a = generate_dos_hulk_pcap_phase1(output_path=phase1a_pcap, num_flows=5)
    print(f"[OK] Generated: {result1a}")
    results["phase1a"]["flows_generated"] = 5
    
    print(f"\n[GENERATE] Phase 2A (SYN/FIN removed)...")
    result2a = generate_dos_hulk_pcap_phase2a(output_path=phase2a_pcap, num_flows=5)
    print(f"[OK] Generated: {result2a}")
    results["phase2a"]["flows_generated"] = 5
    
    # ========================================================================
    # STEP 2: Run through production pipeline for each PCAP
    # ========================================================================
    print("\n" + "=" * 80)
    print("STEP 2: Run both PCAPs through production pipeline")
    print("=" * 80)
    
    db = DatabaseManager()
    ml_pipeline = MLPipeline()
    
    for phase_name, pcap_path in [("phase1a", phase1a_pcap), ("phase2a", phase2a_pcap)]:
        print(f"\n--- Processing {phase_name.upper()} ---")
        print(f"PCAP: {pcap_path}")
        
        # Clear previous flows/alerts from DB for clean test
        print("[INFO] Clearing previous test data from database...")
        db.execute("DELETE FROM alerts WHERE attack_type = 'DoS Hulk' AND alert_time > datetime('now', '-5 minutes')")
        db.execute("DELETE FROM flow_records WHERE label = 'DoS Hulk' AND timestamp > datetime('now', '-5 minutes')")
        db.commit()
        
        # Replay PCAP
        print(f"[REPLAY] Replaying {pcap_path}...")
        player = PcapPlayer(pcap_path)
        player.play()
        
        # Wait for flow aggregation
        print("[WAIT] Waiting for flow aggregation (15s)...")
        time.sleep(15)
        
        # Extract flows and features from database
        print("[QUERY] Extracting flows from database...")
        cursor = db.execute("""
            SELECT id, src_ip, src_port, dst_ip, dst_port, protocol, 
                   flow_duration, total_fwd_packets, total_bwd_packets,
                   predicted_label, confidence, xgboost_probabilities
            FROM flow_records 
            WHERE timestamp > datetime('now', '-5 minutes')
            ORDER BY timestamp DESC
            LIMIT 5
        """)
        
        flows = cursor.fetchall()
        results[phase_name]["flows_processed"] = len(flows)
        
        print(f"[OK] Retrieved {len(flows)} flows")
        
        # Process each flow
        for i, flow in enumerate(flows, 1):
            flow_id, src_ip, src_port, dst_ip, dst_port, protocol, \
            duration, fwd_pkts, bwd_pkts, pred_label, conf, prob_json = flow
            
            # Parse probabilities
            try:
                probs = json.loads(prob_json) if prob_json else {}
            except:
                probs = {}
            
            print(f"\n  Flow {i}/{len(flows)}:")
            print(f"    ID: {flow_id}")
            print(f"    {src_ip}:{src_port} → {dst_ip}:{dst_port}")
            print(f"    Predicted: {pred_label} (confidence: {conf:.4f})")
            print(f"    Probabilities: {probs}")
            
            # Extract 77-feature vector
            print(f"    [EXTRACT] Extracting 77-feature vector...")
            aggregator = FlowAggregator()
            flow_record = db.execute("""
                SELECT features_json FROM flow_records WHERE id = ?
            """, (flow_id,)).fetchone()
            
            features_dict = {}
            if flow_record and flow_record[0]:
                try:
                    features_dict = json.loads(flow_record[0])
                    print(f"    [OK] Extracted {len(features_dict)} features")
                except:
                    print(f"    [WARN] Failed to parse features JSON")
            
            # Record flow result
            flow_result = {
                "flow_id": flow_id,
                "index": i,
                "source": f"{src_ip}:{src_port}",
                "destination": f"{dst_ip}:{dst_port}",
                "protocol": protocol,
                "duration_ms": duration,
                "fwd_packets": fwd_pkts,
                "bwd_packets": bwd_pkts,
                "predicted_label": pred_label,
                "confidence": float(conf) if conf else 0.0,
                "xgboost_probabilities": probs,
                "features_77": features_dict
            }
            
            results[phase_name]["predictions"].append(flow_result)
        
        # Compute summary statistics
        predictions = results[phase_name]["predictions"]
        dos_hulk_count = sum(1 for p in predictions if p["predicted_label"] == "DoS Hulk")
        portscan_count = sum(1 for p in predictions if p["predicted_label"] == "PortScan")
        
        results[phase_name]["summary"] = {
            "total_flows": len(predictions),
            "dos_hulk_count": dos_hulk_count,
            "dos_hulk_rate": dos_hulk_count / len(predictions) if predictions else 0.0,
            "portscan_count": portscan_count,
            "portscan_rate": portscan_count / len(predictions) if predictions else 0.0,
            "avg_confidence": np.mean([p["confidence"] for p in predictions]) if predictions else 0.0
        }
        
        print(f"\n[SUMMARY] {phase_name.upper()}:")
        print(f"  Flows processed: {results[phase_name]['flows_processed']}")
        print(f"  DoS Hulk: {dos_hulk_count}/5 ({dos_hulk_count/5*100:.1f}%)")
        print(f"  PortScan: {portscan_count}/5 ({portscan_count/5*100:.1f}%)")
        print(f"  Avg confidence: {results[phase_name]['summary']['avg_confidence']:.4f}")
    
    # ========================================================================
    # STEP 3: Compare results
    # ========================================================================
    print("\n" + "=" * 80)
    print("STEP 3: A/B Comparison Results")
    print("=" * 80)
    
    phase1a_dos_count = results["phase1a"]["summary"]["dos_hulk_count"]
    phase2a_dos_count = results["phase2a"]["summary"]["dos_hulk_count"]
    
    print(f"\nPhase 1A (SYN/FIN present): {phase1a_dos_count}/5 DoS Hulk ({phase1a_dos_count/5*100:.1f}%)")
    print(f"Phase 2A (SYN/FIN removed): {phase2a_dos_count}/5 DoS Hulk ({phase2a_dos_count/5*100:.1f}%)")
    print(f"\nChange: {phase2a_dos_count - phase1a_dos_count} flows (+{(phase2a_dos_count - phase1a_dos_count)/5*100:.1f}%)")
    
    if phase2a_dos_count > phase1a_dos_count:
        print("\n✓ HYPOTHESIS SUPPORTED: Removing SYN/FIN increased DoS Hulk classification")
        print("  → SYN/FIN flags were driving PortScan classification")
    elif phase2a_dos_count == phase1a_dos_count:
        print("\n✗ HYPOTHESIS REJECTED: Removing SYN/FIN had NO effect")
        print("  → Different features are driving PortScan classification")
    else:
        print("\n⚠ UNEXPECTED: Phase 2A classification decreased (unlikely)")
    
    # ========================================================================
    # STEP 4: Save results
    # ========================================================================
    results_path = Path(".agents/tasks/phase2a_ab_test_results.json")
    results_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(results_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    
    print(f"\n[SAVED] Results: {results_path}")
    
    return results


if __name__ == "__main__":
    try:
        results = run_phase2a_ab_test()
        print("\n" + "=" * 80)
        print("✓ Phase 2A A/B test completed successfully")
        print("=" * 80)
    except Exception as e:
        print(f"\n✗ ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
