#!/usr/bin/env python3
"""Analyze flow 189 features to understand why it's misclassified"""
import os, sys, json
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction

db = SessionLocal()

# Get flow 189
flow = db.query(DBFlow).filter(DBFlow.id == 189).first()
pred = db.query(DBPrediction).filter(DBPrediction.id == 189).first()

if not flow:
    print("Flow 189 not found")
    sys.exit(1)

print("="*80)
print(f"FLOW 189 ANALYSIS")
print("="*80)

print(f"\nMetadata:")
print(f"  Source: {flow.src_ip}:{flow.src_port if hasattr(flow, 'src_port') else '?'}")
print(f"  Destination: {flow.dst_ip}:{flow.dst_port if hasattr(flow, 'dst_port') else '?'}")
print(f"  Protocol: {flow.protocol if hasattr(flow, 'protocol') else '?'}")

if pred:
    print(f"\nPrediction:")
    print(f"  Label: {pred.predicted_label}")
    print(f"  Confidence: {pred.confidence:.4f}")
    print(f"  Alert fired: {pred.confidence >= 0.80} (threshold 0.80)")

features = flow.features_json if hasattr(flow, 'features_json') and flow.features_json else {}

if not features:
    print("\nERROR: No features found for flow 189")
    db.close()
    sys.exit(1)

print(f"\nFeatures ({len(features)} total):")
print("\nKEY FEATURES (potentially problematic):")

# Features that are typically important for DoS detection
key_features = [
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Fwd Packet Length Min',
    'Fwd Packet Length Max',
    'Fwd Packet Length Mean',
    'Fwd IAT Mean',
    'Fwd IAT Min',
    'Fwd IAT Max',
    'Bwd Packet Length Min',
    'Bwd Packet Length Max',
    'Bwd IAT Mean',
    'Bwd IAT Min',
    'Flow IAT Mean',
    'Flow IAT Min',
    'ACK Flag Count',
    'PSH Flag Count',
    'Packet Length Min',
    'Packet Length Max',
    'Packet Length Mean',
    'Init Fwd Win Bytes',
    'Init Bwd Win Bytes',
    'Flow Bytes/s',
    'Flow Packets/s',
]

for feat in key_features:
    val = features.get(feat)
    if val is not None:
        print(f"  {feat:<30} {val:>15.2f}")

# Save to file
output_file = os.path.join(PROJECT_ROOT, "scratch", "flow_189_features.json")
with open(output_file, 'w') as f:
    json.dump({
        'flow_id': 189,
        'src_ip': flow.src_ip,
        'dst_ip': flow.dst_ip,
        'prediction': {
            'label': pred.predicted_label if pred else None,
            'confidence': pred.confidence if pred else None
        },
        'all_features': features
    }, f, indent=2)

print(f"\nFull feature vector saved to: {output_file}")

db.close()
