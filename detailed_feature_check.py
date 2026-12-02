#!/usr/bin/env python3
import os, sys, json
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction

db = SessionLocal()
flows = db.query(DBFlow).all()
preds = db.query(DBPrediction).all()

print(f'Total flows: {len(flows)}')
print(f'Total predictions: {len(preds)}')

# Detailed analysis
pkt_len_mins = []
flow_iat_mins = []
dos_hulk_confs = []

for i, flow in enumerate(flows):
    if flow.features_json:
        feat = flow.features_json
        pkt_len = feat.get("Packet Length Min")
        iat = feat.get("Flow IAT Min")
        
        if pkt_len is not None:
            pkt_len_mins.append(pkt_len)
        if iat is not None and iat >= 0:  # Filter out negative/invalid values
            flow_iat_mins.append(iat)

for pred in preds:
    if pred.predicted_label == 'DoS Hulk':
        dos_hulk_confs.append(pred.confidence)

print(f'\nPacket Length Min Analysis:')
print(f'  Values collected: {len(pkt_len_mins)}')
if pkt_len_mins:
    valid_pkt = [p for p in pkt_len_mins if p >= 0]
    print(f'  Valid values: {len(valid_pkt)}')
    print(f'  Min: {min(valid_pkt)}, Max: {max(valid_pkt)}, Mean: {sum(valid_pkt)/len(valid_pkt):.1f}')
    
    # Show distribution
    print(f'  Distribution:')
    for val in sorted(set(valid_pkt))[:10]:
        count = sum(1 for v in valid_pkt if v == val)
        print(f'    {val}: {count} flows')

print(f'\nFlow IAT Min Analysis:')
print(f'  Values collected: {len(flow_iat_mins)}')
if flow_iat_mins:
    print(f'  Min: {min(flow_iat_mins):.2f}, Max: {max(flow_iat_mins):.2f}, Mean: {sum(flow_iat_mins)/len(flow_iat_mins):.2f}')
    
    # Show distribution
    print(f'  First 10 values: {[f"{v:.2f}" for v in flow_iat_mins[:10]]}')
    
    # Count how many are < 1000µs (our target)
    low_iat = sum(1 for v in flow_iat_mins if v < 1000)
    print(f'  Values < 1000µs: {low_iat} / {len(flow_iat_mins)} ({low_iat/len(flow_iat_mins)*100:.1f}%)')

print(f'\nDoS Hulk Predictions:')
print(f'  Count: {len(dos_hulk_confs)}')
if dos_hulk_confs:
    print(f'  Mean confidence: {sum(dos_hulk_confs)/len(dos_hulk_confs):.4f}')
    print(f'  Min: {min(dos_hulk_confs):.4f}, Max: {max(dos_hulk_confs):.4f}')
    
    # Count high-confidence predictions
    high_conf = sum(1 for c in dos_hulk_confs if c >= 0.80)
    print(f'  Confidence ≥ 0.80: {high_conf} / {len(dos_hulk_confs)}')

db.close()
