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

# Extract key features
pkt_len_mins = []
fwd_pkt_len_mins = []
bwd_pkt_len_mins = []
flow_iat_mins = []
fwd_iat_mins = []

if flows:
    print('\nRecent flow features:')
    for flow in flows[-5:]:
        if flow.features_json:
            feat = flow.features_json
            print(f'  Pkt Len Min={feat.get("Packet Length Min")}, '
                  f'Fwd Min={feat.get("Fwd Packet Length Min")}, '
                  f'Bwd Min={feat.get("Bwd Packet Length Min")}')
            print(f'    Flow IAT Min={feat.get("Flow IAT Min")}, '
                  f'Fwd IAT Min={feat.get("Fwd IAT Min")}')
            
            pkt_len_mins.append(feat.get("Packet Length Min", 0))
            fwd_pkt_len_mins.append(feat.get("Fwd Packet Length Min", 0))
            bwd_pkt_len_mins.append(feat.get("Bwd Packet Length Min", 0))
            flow_iat_mins.append(feat.get("Flow IAT Min", 0))
            fwd_iat_mins.append(feat.get("Fwd IAT Min", 0))

print(f'\nAggregate stats from all {len(flows)} flows:')
if pkt_len_mins:
    print(f'  Pkt Len Min: min={min(pkt_len_mins)}, max={max(pkt_len_mins)}, mean={sum(pkt_len_mins)/len(pkt_len_mins):.1f}')
if flow_iat_mins:
    print(f'  Flow IAT Min (µs): min={min(flow_iat_mins)}, max={max(flow_iat_mins)}, mean={sum(flow_iat_mins)/len(flow_iat_mins):.2f}')

# Predictions
dos_hulk_confs = [p.confidence for p in preds if p.predicted_label == 'DoS Hulk']
if dos_hulk_confs:
    print(f'\nDoS Hulk predictions: count={len(dos_hulk_confs)}, mean_conf={sum(dos_hulk_confs)/len(dos_hulk_confs):.4f}')

db.close()
