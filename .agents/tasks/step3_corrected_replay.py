#!/usr/bin/env python3
"""STEP 3 CORRECTED: Use actual PCAPReplayService with proper callback."""
import os
import sys
import json
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction, DBAlert
from services.feature_extractor.pcap_replay import REPLAY_SERVICE
from services.inference.app import init_models, handle_live_captured_flow

print("STEP 3 CORRECTED: PCAP REPLAY WITH PROPER CALLBACK")
print("=" * 60)

pcap_path = os.path.join(PROJECT_ROOT, 'scratch', 'dos_hulk_demo_validation.pcap')
print(f"PCAP: {pcap_path}")
print(f"Exists: {os.path.exists(pcap_path)}")

# DB snapshot before
db = SessionLocal()
flows_before = db.query(DBFlow).count()
preds_before = db.query(DBPrediction).count()
hulk_preds_before = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == 'DoS Hulk'
).count()
db.close()
print(f"DB before: flows={flows_before}, predictions={preds_before}, dos_hulk={hulk_preds_before}")

# Initialize models
print("\nLoading models...")
init_models("cicids2017")
print("Models loaded")

# Start replay with proper callback
print("\nStarting PCAP replay with handle_live_captured_flow callback...")
result = REPLAY_SERVICE.start_replay(
    pcap_path=pcap_path,
    on_flow_callback=handle_live_captured_flow,
    packet_delay=0.0  # Process as fast as possible
)

print(f"Replay start result: {result['status']}")
print(f"Replay ID: {result.get('replay_id')}")

# Wait for completion
import time
print("\nWaiting for replay to complete...")
max_wait = 60
waited = 0
while REPLAY_SERVICE.is_replaying and waited < max_wait:
    time.sleep(0.5)
    waited += 0.5
    status = REPLAY_SERVICE.get_status()
    print(f"  Packets: {status['packets_processed']}, Flows: {status['flows_generated']}, Predictions: {status['predictions_generated']}")

if REPLAY_SERVICE.is_replaying:
    print("WARNING: Replay timed out, stopping...")
    REPLAY_SERVICE.stop_replay()

final_status = REPLAY_SERVICE.get_status()
print(f"\nReplay complete:")
print(f"  Status: {final_status['status']}")
print(f"  Packets: {final_status['packets_processed']}")
print(f"  Flows: {final_status['flows_generated']}")
print(f"  Predictions: {final_status['predictions_generated']}")
print(f"  Alerts: {final_status['alerts_generated']}")

# Allow alert dedup window to settle
time.sleep(1.5)

# DB snapshot after
db = SessionLocal()
flows_after = db.query(DBFlow).count()
preds_after = db.query(DBPrediction).count()
hulk_preds_after = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == 'DoS Hulk'
).count()

# Check actual flow features
sample_flow = db.query(DBFlow).filter(DBFlow.src_ip == '10.0.0.50').first()
if sample_flow:
    features = sample_flow.features_json
    if features:
        feature_count = len([v for v in features.values() if v is not None and v != 0])
        print(f"\nSample flow features: {feature_count} non-zero values")
        if feature_count > 0:
            print("Sample features (first 5):")
            for k, v in list(features.items())[:5]:
                print(f"  {k}: {v}")
    else:
        print("\nSample flow: features_json is empty/None")
else:
    print("\nNo sample flows found with src_ip=10.0.0.50")

db.close()

print(f"\nDB after: flows={flows_after}, predictions={preds_after}, dos_hulk={hulk_preds_after}")
print(f"DB delta: flows+{flows_after-flows_before}, preds+{preds_after-preds_before}, dos_hulk+{hulk_preds_after-hulk_preds_before}")

# Results
results = {
    'timestamp': datetime.now(timezone.utc).isoformat(),
    'pcap': pcap_path,
    'packets_processed': final_status['packets_processed'],
    'flows_extracted': final_status['flows_generated'],
    'predictions_generated': final_status['predictions_generated'],
    'alerts_generated': final_status['alerts_generated'],
    'dos_hulk_predictions_new': max(0, hulk_preds_after - hulk_preds_before),
    'db_flows_delta': flows_after - flows_before,
    'db_preds_delta': preds_after - preds_before,
    'replay_status': final_status['status'],
    'last_error': final_status['last_error'],
}

results_file = os.path.join(PROJECT_ROOT, '.agents', 'tasks', 'step3_corrected_results.json')
with open(results_file, 'w') as f:
    json.dump(results, f, indent=2)

print(f"\nResults saved: {results_file}")

# Print summary
print("\n" + "=" * 60)
print("SUMMARY")
print("=" * 60)
print(f"DoS Hulk predictions detected: {results['dos_hulk_predictions_new']}")
if results['dos_hulk_predictions_new'] > 0:
    print("SUCCESS: Synthetic flows detected as DoS Hulk!")
else:
    print("NOTE: No DoS Hulk predictions. Check if features were properly extracted.")
