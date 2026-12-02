"""
run_demo_with_capture.py
========================

Run DoS Hulk and PortScan demos, capturing predictions and alerts.
"""

import os
import sys
import json
import time

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

print("=" * 130)
print("DEMO RUNNER: DoS Hulk and PortScan Detection")
print("=" * 130)
print()

# ─────────────────────────────────────────────────────────────────────────────
# Initialize services
# ─────────────────────────────────────────────────────────────────────────────

print("[SETUP] Initializing services...")

try:
    from services.inference.app import init_models
    from database.db import SessionLocal, engine
    from database.models import Base, DBPrediction, DBAlert
    
    # Initialize DB
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    
    # Initialize models
    init_models("cicids2017")
    
    print("[OK] Services initialized")
except Exception as e:
    print(f"[ERROR] Failed to initialize: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print()

# ─────────────────────────────────────────────────────────────────────────────
# Get baseline counts
# ─────────────────────────────────────────────────────────────────────────────

print("[BASELINE] Counting existing predictions and alerts...")

initial_dos_hulk_count = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == "DoS Hulk"
).count()

initial_dos_hulk_alerts = db.query(DBAlert).filter(
    DBAlert.attack_type == "DoS Hulk"
).count()

initial_portscan_count = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == "PortScan"
).count()

initial_portscan_alerts = db.query(DBAlert).filter(
    DBAlert.attack_type == "PortScan"
).count()

print(f"  DoS Hulk predictions (baseline): {initial_dos_hulk_count}")
print(f"  DoS Hulk alerts (baseline): {initial_dos_hulk_alerts}")
print(f"  PortScan predictions (baseline): {initial_portscan_count}")
print(f"  PortScan alerts (baseline): {initial_portscan_alerts}")

db.close()

print()

# ─────────────────────────────────────────────────────────────────────────────
# Run DoS Hulk demo
# ─────────────────────────────────────────────────────────────────────────────

print("[DEMO 1] Running DoS Hulk demonstration...")

try:
    from services.demo.dos_hulk_demo import DosHulkDemoRunner
    
    demo = DosHulkDemoRunner()
    demo.start_demonstration(num_flows=5)  # 5 flows for quick test
    
    # Wait for demo to complete
    max_wait = 120
    waited = 0
    while demo.is_running and waited < max_wait:  # is_running is a boolean, not a method
        time.sleep(1)
        waited += 1
        status = demo.get_status()
        if waited % 5 == 0:
            print(f"  Waiting... ({waited}s) - Status: {status.get('status')}")
    
    if demo.is_running:
        print("  WARNING: Demo still running after 120s")
    else:
        print(f"  [OK] Demo completed")
    
    # Get final logs
    demo_logs = demo.output_logs  # Use output_logs attribute
    print(f"  Demo output:")
    for line in demo_logs[-5:]:  # Last 5 lines
        print(f"    {line}")
    
except Exception as e:
    print(f"  [ERROR] DoS Hulk demo failed: {e}")
    import traceback
    traceback.print_exc()

print()

# ─────────────────────────────────────────────────────────────────────────────
# Check DoS Hulk results
# ─────────────────────────────────────────────────────────────────────────────

print("[RESULTS 1] DoS Hulk detection results...")

time.sleep(2)  # Allow DB to settle

db = SessionLocal()

final_dos_hulk_count = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == "DoS Hulk"
).count()

final_dos_hulk_alerts = db.query(DBAlert).filter(
    DBAlert.attack_type == "DoS Hulk"
).count()

dos_hulk_new = final_dos_hulk_count - initial_dos_hulk_count
dos_hulk_alerts_new = final_dos_hulk_alerts - initial_dos_hulk_alerts

print(f"  New DoS Hulk predictions: {dos_hulk_new}")
print(f"  New DoS Hulk alerts: {dos_hulk_alerts_new}")

if dos_hulk_new > 0:
    # Get sample predictions
    recent = db.query(DBPrediction).filter(
        DBPrediction.predicted_label == "DoS Hulk"
    ).order_by(DBPrediction.id.desc()).limit(3).all()
    
    print(f"  Sample predictions:")
    for pred in recent:
        print(f"    - Confidence: {pred.confidence:.2%}, Model: {pred.model_name}")

print()

# ─────────────────────────────────────────────────────────────────────────────
# Run PortScan demo
# ─────────────────────────────────────────────────────────────────────────────

print("[DEMO 2] Running PortScan demonstration...")

try:
    from services.demo.nmap_demo import NmapDemonstrationRunner
    
    demo2 = NmapDemonstrationRunner()
    # Lab-only demo targeting localhost on common ports
    demo2.start_demonstration(target="127.0.0.1", ports="22,80,443", scan_type="syn")
    
    # Wait for demo to complete
    max_wait = 120
    waited = 0
    while demo2.is_running and waited < max_wait:  # is_running is a boolean, not a method
        time.sleep(1)
        waited += 1
        status = demo2.get_status()
        if waited % 5 == 0:
            print(f"  Waiting... ({waited}s) - Status: {status.get('status')}")
    
    if demo2.is_running:
        print("  WARNING: Demo still running after 120s")
    else:
        print(f"  [OK] Demo completed")
    
    # Get final logs
    demo_logs = demo2.output_logs  # Use output_logs attribute
    print(f"  Demo output:")
    for line in demo_logs[-5:]:  # Last 5 lines
        print(f"    {line}")
    
except Exception as e:
    print(f"  [ERROR] PortScan demo failed: {e}")
    import traceback
    traceback.print_exc()

print()

# ─────────────────────────────────────────────────────────────────────────────
# Check PortScan results
# ─────────────────────────────────────────────────────────────────────────────

print("[RESULTS 2] PortScan detection results...")

time.sleep(2)

final_portscan_count = db.query(DBPrediction).filter(
    DBPrediction.predicted_label == "PortScan"
).count()

final_portscan_alerts = db.query(DBAlert).filter(
    DBAlert.attack_type == "PortScan"
).count()

portscan_new = final_portscan_count - initial_portscan_count
portscan_alerts_new = final_portscan_alerts - initial_portscan_alerts

print(f"  New PortScan predictions: {portscan_new}")
print(f"  New PortScan alerts: {portscan_alerts_new}")

if portscan_new > 0:
    # Get sample predictions
    recent = db.query(DBPrediction).filter(
        DBPrediction.predicted_label == "PortScan"
    ).order_by(DBPrediction.id.desc()).limit(3).all()
    
    print(f"  Sample predictions:")
    for pred in recent:
        print(f"    - Confidence: {pred.confidence:.2%}, Model: {pred.model_name}")

db.close()

print()

# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────

print("=" * 130)
print("SUMMARY")
print("=" * 130)
print()

print(f"DoS Hulk Detection:")
print(f"  Predictions detected: {dos_hulk_new}")
print(f"  Alerts generated: {dos_hulk_alerts_new}")
print(f"  Status: {'PASS' if dos_hulk_new > 0 else 'FAIL'}")
print()

print(f"PortScan Detection:")
print(f"  Predictions detected: {portscan_new}")
print(f"  Alerts generated: {portscan_alerts_new}")
print(f"  Status: {'PASS' if portscan_new > 0 else 'FAIL'}")
print()

print("=" * 130)
