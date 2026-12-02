"""Step 5: Make direct HTTP POST to the endpoint"""
import subprocess
import time
import requests
import sys

print("=" * 80)
print("STEP 5: Make actual HTTP POST request to endpoint")
print("=" * 80)

print("\n[5a] Starting fresh Uvicorn server...")
proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "services.inference.app:app", "--host", "127.0.0.1", "--port", "8000"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    cwd="c:\\Major Project\\IDS",
    text=True
)
print(f"    PID: {proc.pid}")

print("\n[5b] Waiting for server to start...")
for i in range(30):
    try:
        r = requests.get("http://127.0.0.1:8000/health", timeout=2)
        print("    ✓ Server is ready")
        break
    except:
        pass
    time.sleep(1)
else:
    print("    ✗ Server did not respond")
    proc.terminate()
    sys.exit(1)

time.sleep(2)

print("\n[5c] Making POST request to /api/demo/dos_hulk/genuine...")
try:
    r = requests.post("http://127.0.0.1:8000/api/demo/dos_hulk/genuine", json={}, timeout=15)
    
    print(f"    HTTP Status: {r.status_code}")
    print(f"    Response Headers: {dict(r.headers)}")
    
    try:
        resp_json = r.json()
        print(f"    Response JSON: {resp_json}")
    except:
        print(f"    Response Text: {r.text[:200]}")
    
    if r.status_code == 200:
        print("\n    ✓ SUCCESS: Endpoint returned 200")
        print("\n[5d] Extracting results...")
        data = r.json()
        print(f"      CSV Row: {data.get('csv_row_index', 'N/A')}")
        print(f"      Ground Truth: {data.get('ground_truth', 'N/A')}")
        print(f"      Prediction: {data.get('prediction', 'N/A')}")
        print(f"      Confidence: {data.get('confidence_percent', 'N/A')}")
        print(f"      Alert Generated: {data.get('alert_generated', 'N/A')}")
        print(f"      Alert Severity: {data.get('alert_severity', 'N/A')}")
    elif r.status_code == 404:
        print("\n    ✗ FAIL: Route not found (404)")
    elif r.status_code == 500:
        print("\n    ⚠ Server error (500)")
        print(f"    Error: {r.text[:500]}")
    else:
        print(f"\n    ? Unexpected status {r.status_code}")
        
except Exception as e:
    print(f"    ✗ Request failed: {e}")
    proc.terminate()
    sys.exit(1)

print("\n[5e] Stopping server...")
proc.terminate()
try:
    proc.wait(timeout=5)
except:
    proc.kill()
print("    ✓ Server stopped")

print("\n" + "=" * 80)
