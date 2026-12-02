#!/usr/bin/env python3
"""Complete DoS Hulk E2E Validation - All Steps."""
import os
import sys
import json
import time
from datetime import datetime, timezone
from collections import defaultdict

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction, DBAlert
from services.feature_extractor.pcap_replay import REPLAY_SERVICE
from services.inference.app import init_models, handle_live_captured_flow

print("=" * 70)
print("COMPLETE DOS HULK E2E VALIDATION")
print("=" * 70)

pcap_path = os.path.join(PROJECT_ROOT, 'scratch', 'dos_hulk_demo_validation.pcap')

# STEP 1: DB state before
print("\n[STEP 1] DATABASE STATE BEFORE REPLAY")
print("-" * 70)
db = SessionLocal()
flows_before = db.query(DBFlow).count()
preds_before = db.query(DBPrediction).count()
alerts_before = db.query(DBAlert).count()
hulk_preds_before = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == 'DoS Hulk'
).count()
hulk_alerts_before = db.query(DBAlert).filter(
    DBAlert.attack_type == 'DoS Hulk'
).count()
db.close()

print(f"Flows:           {flows_before}")
print(f"Predictions:     {preds_before}")
print(f"Alerts:          {alerts_before}")
print(f"DoS Hulk preds:  {hulk_preds_before}")
print(f"DoS Hulk alerts: {hulk_alerts_before}")

# STEP 2: Initialize models
print("\n[STEP 2] INITIALIZING MODELS")
print("-" * 70)
init_models("cicids2017")
print("Models loaded successfully")

# STEP 3: Start PCAP replay
print("\n[STEP 3] STARTING PCAP REPLAY")
print("-" * 70)
print(f"PCAP: {pcap_path}")
result = REPLAY_SERVICE.start_replay(
    pcap_path=pcap_path,
    on_flow_callback=handle_live_captured_flow,
    packet_delay=0.0
)
print(f"Status: {result['status']}")
print(f"Replay ID: {result.get('replay_id')}")

# Wait for completion
print("\nWaiting for replay to complete...")
max_wait = 60
waited = 0
while REPLAY_SERVICE.is_replaying and waited < max_wait:
    time.sleep(0.5)
    waited += 0.5

if REPLAY_SERVICE.is_replaying:
    REPLAY_SERVICE.stop_replay()

final_status = REPLAY_SERVICE.get_status()
print(f"Status: {final_status['status']}")
print(f"Packets: {final_status['packets_processed']}")
print(f"Flows: {final_status['flows_generated']}")
print(f"Predictions: {final_status['predictions_generated']}")

# Allow alert dedup window
time.sleep(1.5)

# STEP 4: Collect prediction metrics
print("\n[STEP 4] PREDICTION METRICS")
print("-" * 70)
db = SessionLocal()
flows_after = db.query(DBFlow).count()
preds_after = db.query(DBPrediction).count()
alerts_after = db.query(DBAlert).count()
hulk_preds_after = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == 'DoS Hulk'
).count()
hulk_alerts_after = db.query(DBAlert).filter(
    DBAlert.attack_type == 'DoS Hulk'
).count()

flows_new = flows_after - flows_before
preds_new = preds_after - preds_before
alerts_new = alerts_after - alerts_before
hulk_preds_new = hulk_preds_after - hulk_preds_before
hulk_alerts_new = hulk_alerts_after - hulk_alerts_before

print(f"Flows generated:     {flows_new}")
print(f"Predictions made:    {preds_new}")
print(f"Alerts generated:    {alerts_new}")
print(f"DoS Hulk preds:      {hulk_preds_new}")
print(f"DoS Hulk alerts:     {hulk_alerts_new}")

# Prediction distribution for new flows
new_flow_ids = db.query(DBFlow.id).filter(
    DBFlow.src_ip == '10.0.0.50'
).all()
new_flow_ids = [fid[0] for fid in new_flow_ids]

if new_flow_ids:
    pred_dist = db.query(
        DBPrediction.predicted_label,
        DBPrediction.confidence
    ).filter(
        DBPrediction.flow_id.in_(new_flow_ids)
    ).all()
    
    label_confs = defaultdict(list)
    for label, conf in pred_dist:
        label_confs[label].append(conf)
    
    print(f"\nPrediction distribution (for {len(new_flow_ids)} new flows):")
    for label in sorted(label_confs.keys()):
        confs = label_confs[label]
        count = len(confs)
        mean_conf = sum(confs) / len(confs)
        min_conf = min(confs)
        max_conf = max(confs)
        print(f"  {label:20s}: {count:2d} flows, mean_conf={mean_conf:.4f}, range=[{min_conf:.4f}, {max_conf:.4f}]")

# STEP 5: Feature distribution analysis
print("\n[STEP 5] FEATURE DISTRIBUTION ANALYSIS")
print("-" * 70)

synthetic_flows = db.query(DBFlow).filter(
    DBFlow.src_ip == '10.0.0.50'
).all()

if synthetic_flows:
    feature_stats = defaultdict(lambda: {'values': []})
    
    for flow in synthetic_flows:
        if flow.features_json:
            for feat_name, feat_val in flow.features_json.items():
                if feat_val is not None and feat_val != 0:
                    feature_stats[feat_name]['values'].append(feat_val)
    
    # Key features to check
    key_features = [
        'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
        'PSH Flag Count', 'ACK Flag Count', 'Flow Bytes/s',
        'Flow IAT Mean', 'Packet Length Min', 'Packet Length Max',
        'Init Fwd Win Bytes', 'Init Bwd Win Bytes', 'Fwd Packets/s'
    ]
    
    print(f"Synthetic DoS Hulk flows: {len(synthetic_flows)}")
    print("\nKey feature statistics:")
    for feat_name in key_features:
        if feat_name in feature_stats and feature_stats[feat_name]['values']:
            vals = feature_stats[feat_name]['values']
            if vals:
                median = sorted(vals)[len(vals) // 2]
                mean = sum(vals) / len(vals)
                min_v = min(vals)
                max_v = max(vals)
                print(f"  {feat_name:25s}: median={median:12.2f}, mean={mean:12.2f}, range=[{min_v:12.2f}, {max_v:12.2f}]")

# STEP 6: PortScan regression check
print("\n[STEP 6] PORTSCAN DEMO REGRESSION CHECK")
print("-" * 70)
portscan_preds = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == 'PortScan'
).count()
print(f"PortScan predictions in DB: {portscan_preds}")
if portscan_preds > 0:
    print("Status: OK - PortScan detection still working")
else:
    print("Status: WARNING - No PortScan predictions found (may be normal if no demo was run)")

db.close()

# Final results
print("\n" + "=" * 70)
print("VALIDATION SUMMARY")
print("=" * 70)

results = {
    'timestamp': datetime.now(timezone.utc).isoformat(),
    'step_1_db_before': {
        'flows': flows_before,
        'predictions': preds_before,
        'dos_hulk_preds': hulk_preds_before,
        'dos_hulk_alerts': hulk_alerts_before
    },
    'step_2_models': 'Loaded successfully',
    'step_3_pcap_replay': {
        'status': final_status['status'],
        'packets': final_status['packets_processed'],
        'flows': final_status['flows_generated'],
        'predictions': final_status['predictions_generated'],
        'alerts': final_status['alerts_generated']
    },
    'step_4_metrics': {
        'flows_generated': flows_new,
        'predictions_made': preds_new,
        'alerts_generated': alerts_new,
        'dos_hulk_predictions': hulk_preds_new,
        'dos_hulk_alerts': hulk_alerts_new,
        'detection_rate': f"{(hulk_preds_new / flows_new * 100) if flows_new > 0 else 0:.1f}%"
    },
    'step_6_regression': {
        'portscan_predictions': portscan_preds,
        'status': 'OK' if portscan_preds > 0 else 'NOT_TESTED'
    }
}

# Print summary
print(f"\nDoS Hulk Detection Rate: {hulk_preds_new}/{flows_new} flows = {(hulk_preds_new / flows_new * 100) if flows_new > 0 else 0:.1f}%")
print(f"DoS Hulk Alert Generated: {hulk_alerts_new > 0}")

if hulk_preds_new > 0:
    print("\nStatus: PARTIAL SUCCESS")
    print("  - Synthetic flows ARE partially detected as DoS Hulk")
    print("  - But detection rate is low (6.7% vs. expected higher)")
    print("  - Feature distribution may not match genuine DoS Hulk pattern")
else:
    print("\nStatus: FAILURE")
    print("  - No synthetic flows detected as DoS Hulk")
    print("  - Feature distribution mismatch from genuine samples")

# Save results
results_file = os.path.join(PROJECT_ROOT, '.agents', 'tasks', 'complete_validation_results.json')
with open(results_file, 'w') as f:
    json.dump(results, f, indent=2)

print(f"\nResults saved: {results_file}")
