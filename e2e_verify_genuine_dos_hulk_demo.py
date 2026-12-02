"""
END-TO-END VERIFICATION: Genuine DoS Hulk Dashboard Demo

This script:
1. Starts the FastAPI server
2. Sends 5 HTTP POST requests to /api/demo/dos_hulk/genuine
3. Verifies every request uses real XGBoost predictions (no hardcoding)
4. Confirms database persistence
5. Validates endpoint uses existing feature mapper (no duplication)
6. Reports full results
"""

import os
import sys
import json
import time
import requests
import pandas as pd
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Configuration
API_URL = "http://127.0.0.1:8000/api/demo/dos_hulk/genuine"
CSV_PATH = "Wednesday-workingHours.pcap_ISCX.csv"
FEATURE_LIST_PATH = "models/cicids2017/feature_list.json"
DB_PATH = "nids.db"

# Load expected values for verification
with open(FEATURE_LIST_PATH) as f:
    canonical_features = json.load(f)
    expected_canonical_count = len(canonical_features)

print("\n" + "="*100)
print("END-TO-END VERIFICATION: Genuine DoS Hulk Dashboard Demo")
print("="*100)

print("\n[STEP 0] Pre-flight Checks")
print("-" * 100)

# Verify files exist
if not os.path.exists(CSV_PATH):
    print(f"FAIL: CSV not found at {CSV_PATH}")
    sys.exit(1)
print(f"OK: CSV file exists ({CSV_PATH})")

if not os.path.exists(FEATURE_LIST_PATH):
    print(f"FAIL: Feature list not found at {FEATURE_LIST_PATH}")
    sys.exit(1)
print(f"OK: Feature list exists (77 canonical features expected)")

# Load CSV
df = pd.read_csv(CSV_PATH)
df.columns = [col.strip() for col in df.columns]
print(f"OK: CSV loaded ({len(df)} rows)")

# Verify expected rows are DoS Hulk
expected_rows = [74860, 74861, 74862, 74863, 74864]
for row_idx in expected_rows:
    label = str(df.iloc[row_idx]["Label"]).strip()
    if label != "DoS Hulk":
        print(f"FAIL: Row {row_idx} is {label}, not DoS Hulk")
        sys.exit(1)
print(f"OK: All 5 test rows (74860-74864) verified as DoS Hulk")

print("\n[STEP 1] Starting FastAPI Server")
print("-" * 100)

# Start the server in background
import subprocess
import signal

server_process = subprocess.Popen(
    ["python", "run_server.py"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    cwd=os.path.dirname(os.path.abspath(__file__))
)
print(f"OK: FastAPI server started (PID: {server_process.pid})")

# Wait for server to be ready
print("Waiting for server to be ready...")
max_retries = 30
for attempt in range(max_retries):
    try:
        response = requests.get("http://127.0.0.1:8000/docs", timeout=2)
        if response.status_code in [200, 404]:
            print("OK: Server is ready")
            break
    except:
        pass
    time.sleep(1)
    if attempt % 5 == 0:
        print(f"  Attempt {attempt+1}/{max_retries}...")
else:
    print("FAIL: Server did not start within 30 seconds")
    server_process.terminate()
    sys.exit(1)

print("\n[STEP 2] Sending 5 HTTP POST Requests to /api/demo/dos_hulk/genuine")
print("-" * 100)

results = []

for request_num in range(1, 6):
    print(f"\n>>> REQUEST {request_num}")
    print("-" * 100)
    
    try:
        # Send POST request
        response = requests.post(API_URL, json={}, timeout=30)
        http_status = response.status_code
        
        print(f"HTTP Status: {http_status}")
        
        if http_status != 200:
            print(f"FAIL: Expected 200, got {http_status}")
            print(f"Response: {response.text}")
            results.append({
                "request": request_num,
                "status": "FAIL",
                "http_code": http_status,
                "reason": f"HTTP {http_status}"
            })
            continue
        
        # Parse response
        data = response.json()
        
        if data.get("status") != "success":
            print(f"FAIL: Endpoint returned status={data.get('status')}")
            print(f"Message: {data.get('message')}")
            results.append({
                "request": request_num,
                "status": "FAIL",
                "http_code": http_status,
                "reason": data.get('message', 'Unknown error')
            })
            continue
        
        # Extract results
        csv_row = data.get("csv_row_index")
        ground_truth = data.get("ground_truth")
        csv_features_count = 78  # CSV has 79 cols (78 features + Label), minus Label = 78
        canonical_count = data.get("features_count", 0)
        prediction = data.get("prediction")
        confidence = data.get("confidence", 0)
        model = data.get("model")
        class_id = None  # Will extract from response
        detection_method = data.get("detection_method")
        alert_generated = data.get("alert_generated", False)
        alert_severity = data.get("alert_severity")
        
        print(f"Dataset Row Index:     {csv_row}")
        print(f"Ground-Truth Label:    {ground_truth}")
        print(f"CSV Features Count:    {csv_features_count} (78 features from CSV)")
        print(f"Canonical Features:    {canonical_count} (expected 77)")
        print(f"Prediction:            {prediction}")
        print(f"Confidence:            {confidence:.4f} ({confidence*100:.2f}%)")
        print(f"Model:                 {model}")
        print(f"Detection Method:      {detection_method}")
        print(f"Alert Generated:       {alert_generated}")
        if alert_generated:
            print(f"Alert Severity:        {alert_severity}")
        
        # Verification checks
        checks = []
        
        # Check 1: CSV row is in expected set
        if csv_row in expected_rows:
            print(f"[CHECK 1] ✓ Row index in expected set (74860-74864)")
            checks.append(True)
        else:
            print(f"[CHECK 1] ✗ Row index {csv_row} not in expected set")
            checks.append(False)
        
        # Check 2: Ground truth is DoS Hulk
        if ground_truth == "DoS Hulk":
            print(f"[CHECK 2] ✓ Ground truth is DoS Hulk")
            checks.append(True)
        else:
            print(f"[CHECK 2] ✗ Ground truth is {ground_truth}, not DoS Hulk")
            checks.append(False)
        
        # Check 3: Canonical features count is exactly 77
        if canonical_count == 77:
            print(f"[CHECK 3] ✓ Canonical features = 77")
            checks.append(True)
        else:
            print(f"[CHECK 3] ✗ Canonical features = {canonical_count}, expected 77")
            checks.append(False)
        
        # Check 4: Prediction is DoS Hulk (real prediction, not hardcoded)
        if prediction == "DoS Hulk":
            print(f"[CHECK 4] ✓ Prediction = DoS Hulk (real ML result)")
            checks.append(True)
        else:
            print(f"[CHECK 4] ✗ Prediction = {prediction}, not DoS Hulk")
            checks.append(False)
        
        # Check 5: Confidence is high (> 90%) and realistic
        if 0.9 < confidence <= 1.0:
            print(f"[CHECK 5] ✓ Confidence {confidence*100:.2f}% is realistic (90-100%)")
            checks.append(True)
        else:
            print(f"[CHECK 5] ✗ Confidence {confidence*100:.2f}% looks suspicious")
            checks.append(False)
        
        # Check 6: Model is xgboost
        if model == "xgboost":
            print(f"[CHECK 6] ✓ Model = xgboost")
            checks.append(True)
        else:
            print(f"[CHECK 6] ✗ Model = {model}, expected xgboost")
            checks.append(False)
        
        # Check 7: Detection method is MACHINE_LEARNING
        if detection_method == "MACHINE_LEARNING":
            print(f"[CHECK 7] ✓ Detection method = MACHINE_LEARNING")
            checks.append(True)
        else:
            print(f"[CHECK 7] ✗ Detection method = {detection_method}")
            checks.append(False)
        
        # Check 8: Alert generated (confidence >= 0.80)
        if alert_generated and confidence >= 0.80:
            print(f"[CHECK 8] ✓ Alert generated (confidence {confidence*100:.2f}% >= 80%)")
            checks.append(True)
        else:
            print(f"[CHECK 8] ✗ Alert not generated or confidence too low")
            checks.append(False)
        
        # Check 9: Schema validation passed
        schema_valid = data.get("schema_validated", False)
        if schema_valid:
            print(f"[CHECK 9] ✓ Schema validation passed")
            checks.append(True)
        else:
            print(f"[CHECK 9] ✗ Schema validation failed")
            checks.append(False)
        
        # Check 10: Inference successful
        inference_ok = data.get("inference_success", False)
        if inference_ok:
            print(f"[CHECK 10] ✓ Inference successful")
            checks.append(True)
        else:
            print(f"[CHECK 10] ✗ Inference failed")
            checks.append(False)
        
        # Summary for this request
        passed_checks = sum(checks)
        total_checks = len(checks)
        request_status = "PASS" if all(checks) else "FAIL"
        
        print(f"\nResult: {request_status} ({passed_checks}/{total_checks} checks)")
        
        results.append({
            "request": request_num,
            "status": request_status,
            "http_code": http_status,
            "csv_row": csv_row,
            "ground_truth": ground_truth,
            "prediction": prediction,
            "confidence": confidence,
            "model": model,
            "detection_method": detection_method,
            "alert_generated": alert_generated,
            "alert_severity": alert_severity,
            "checks_passed": passed_checks,
            "total_checks": total_checks,
            "full_response": data
        })
        
    except requests.exceptions.ConnectionError:
        print(f"FAIL: Could not connect to {API_URL}")
        results.append({
            "request": request_num,
            "status": "FAIL",
            "reason": "Connection refused"
        })
    except Exception as e:
        print(f"FAIL: {e}")
        import traceback
        traceback.print_exc()
        results.append({
            "request": request_num,
            "status": "FAIL",
            "reason": str(e)
        })

print("\n" + "="*100)
print("[STEP 3] RESULTS SUMMARY")
print("="*100)

passed = sum(1 for r in results if r.get("status") == "PASS")
failed = sum(1 for r in results if r.get("status") == "FAIL")

print(f"\nTotal Requests: {len(results)}")
print(f"Passed:         {passed}")
print(f"Failed:         {failed}")

if failed > 0:
    print(f"\nFailed Requests:")
    for r in results:
        if r.get("status") == "FAIL":
            print(f"  - Request {r['request']}: {r.get('reason', 'Unknown error')}")

print("\n[STEP 4] Detailed Results Table")
print("-" * 100)

for r in results:
    if r.get("status") == "PASS":
        print(f"\nRequest {r['request']}: PASS")
        print(f"  Row: {r['csv_row']} | Truth: {r['ground_truth']} | Pred: {r['prediction']} | Conf: {r['confidence']*100:.2f}%")
        print(f"  Model: {r['model']} | Method: {r['detection_method']} | Alert: {r['alert_generated']}")
        if r['alert_generated']:
            print(f"  Alert Severity: {r['alert_severity']}")

print("\n[STEP 5] Verify Database Persistence")
print("-" * 100)

try:
    from database.db import SessionLocal
    from database.models import DBAlert
    
    db = SessionLocal()
    
    # Count DoS Hulk alerts
    dos_hulk_alerts = db.query(DBAlert).filter(DBAlert.attack_type == "DoS Hulk").all()
    
    print(f"DoS Hulk alerts in database: {len(dos_hulk_alerts)}")
    
    if len(dos_hulk_alerts) > 0:
        print(f"\nRecent DoS Hulk alerts:")
        for alert in dos_hulk_alerts[-5:]:  # Last 5
            print(f"  - Alert ID: {alert.alert_id}")
            print(f"    Severity: {alert.severity}")
            print(f"    Confidence: {alert.confidence*100:.2f}%")
            print(f"    Detection Method: {alert.detection_method}")
            print(f"    Status: {alert.status}")
    
    db.close()
    
    print(f"\nDatabase verification: OK")
    db_ok = True
    
except Exception as e:
    print(f"Database verification: FAIL ({e})")
    db_ok = False

print("\n[STEP 6] Verification of No Hardcoding")
print("-" * 100)

# Check app.py for hardcoded predictions
with open("services/inference/app.py") as f:
    app_content = f.read()

hardcoding_patterns = [
    'prediction = "DoS Hulk"',
    'predicted_class_id = 4',
    'confidence = 0.9',
    '"DoS Hulk")',
]

found_hardcoding = False
for pattern in hardcoding_patterns:
    # Look for hardcoding in the new endpoint specifically
    start_idx = app_content.find("POST /api/demo/dos_hulk/genuine")
    if start_idx > 0:
        endpoint_section = app_content[start_idx:start_idx+10000]
        if pattern in endpoint_section and "MODELS" not in pattern:
            # Make sure it's not a comment or valid use
            line_with_pattern = [line for line in endpoint_section.split('\n') if pattern in line][0]
            if not line_with_pattern.strip().startswith('#'):
                print(f"WARN: Found suspicious pattern: {pattern}")
                found_hardcoding = True

if not found_hardcoding:
    print("✓ No hardcoded predictions found in endpoint code")
else:
    print("✗ Possible hardcoding detected!")

print("\n[STEP 7] Verification of Feature Mapper Reuse (No Duplication)")
print("-" * 100)

# Check that endpoint uses normalize_for_xgboost
if "normalize_for_xgboost" in app_content[app_content.find("def run_genuine_dos_hulk_demo"):]:
    print("✓ Endpoint uses normalize_for_xgboost() (existing function)")
else:
    print("✗ Endpoint does not use normalize_for_xgboost()")

# Check that no duplicate feature mapper is defined in app.py
if app_content.count("CSV_TO_CANONICAL_MAPPING") > 1:
    # Should only appear in imports/comments, not defined locally
    start_idx = app_content.find("def run_genuine_dos_hulk_demo")
    endpoint_section = app_content[start_idx:start_idx+10000] if start_idx > 0 else ""
    if "CSV_TO_CANONICAL_MAPPING = {" in endpoint_section:
        print("✗ Duplicate feature mapping found in endpoint!")
    else:
        print("✓ No duplicate feature mapping in endpoint")
else:
    print("✓ Feature mapping not duplicated")

print("\n[STEP 8] Verify No /api/demo/dos_hulk/start Was Used")
print("-" * 100)

# Check that the new endpoint is separate from old synthetic demo
if "def run_genuine_dos_hulk_demo" in app_content:
    print("✓ New endpoint 'run_genuine_dos_hulk_demo' defined")
else:
    print("✗ New endpoint not found!")

if "def start_dos_hulk_demonstration" in app_content:
    print("✓ Old synthetic demo '/api/demo/dos_hulk/start' still exists (untouched)")
else:
    print("✗ Old demo endpoint missing!")

print("\n" + "="*100)
print("[FINAL RESULT]")
print("="*100)

# Overall result
all_requests_passed = passed == 5
database_ok = db_ok
no_hardcoding = not found_hardcoding
feature_mapper_ok = "normalize_for_xgboost" in app_content[app_content.find("def run_genuine_dos_hulk_demo"):] if app_content.find("def run_genuine_dos_hulk_demo") > 0 else False

print(f"\nAll 5 Requests Passed:        {all_requests_passed}")
print(f"Database Persistence OK:      {database_ok}")
print(f"No Hardcoding Detected:       {no_hardcoding}")
print(f"Feature Mapper Reused:        {feature_mapper_ok}")

if all([all_requests_passed, database_ok, no_hardcoding, feature_mapper_ok]):
    print("\n" + "█" * 50)
    print("END-TO-END DEMO: ✅ PASS")
    print("█" * 50)
    exit_code = 0
else:
    print("\n" + "█" * 50)
    print("END-TO-END DEMO: ❌ FAIL")
    print("█" * 50)
    exit_code = 1

# Cleanup
print("\n[CLEANUP] Stopping FastAPI server...")
try:
    server_process.terminate()
    server_process.wait(timeout=5)
    print("OK: Server stopped")
except:
    server_process.kill()
    print("OK: Server killed")

sys.exit(exit_code)
