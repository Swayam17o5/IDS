#!/usr/bin/env python3
"""Quick check of E2E validation progress"""
import os, sys, time
PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction, DBAlert

db = SessionLocal()
flows = db.query(DBFlow).all()
preds = db.query(DBPrediction).all()
alerts = db.query(DBAlert).all()

print(f'Current DB state:')
print(f'  Flows: {len(flows)}')
print(f'  Predictions: {len(preds)}')
print(f'  Alerts: {len(alerts)}')

# Extract DoS Hulk stats
dos_hulk_preds = [p for p in preds if p.predicted_label == 'DoS Hulk']
dos_hulk_alerts = [a for a in alerts if a.attack_type == 'DoS Hulk']

if dos_hulk_preds:
    confs = [p.confidence for p in dos_hulk_preds]
    print(f'\nDoS Hulk Predictions:')
    print(f'  Count: {len(dos_hulk_preds)}')
    print(f'  Mean conf: {sum(confs)/len(confs):.4f}')
    print(f'  Min/Max: {min(confs):.4f} / {max(confs):.4f}')
    high_conf = sum(1 for c in confs if c >= 0.80)
    print(f'  ≥0.80: {high_conf}/{len(confs)} ({high_conf/len(confs)*100:.1f}%)')

if dos_hulk_alerts:
    print(f'\nDoS Hulk Alerts: {len(dos_hulk_alerts)}')

db.close()
