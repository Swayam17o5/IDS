"""Capture server logs to see if there are any warnings/errors"""
import subprocess
import time
import requests
import sys
import threading

print("=" * 80)
print("Capturing Uvicorn server logs")
print("=" * 80)

print("\n[1] Starting Uvicorn with log capture...")
proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "services.inference.app:app", "--host", "127.0.0.1", "--port", "8000", "--log-level", "debug"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    cwd="c:\\Major Project\\IDS",
    text=True,
    bufsize=1
)

print(f"PID: {proc.pid}")

# Read output in background
output_lines = []
def read_output():
    while True:
        line = proc.stdout.readline()
        if not line:
            break
        output_lines.append(line)
        if "ENDPOINT" in line or "endpoint" in line or "genuine" in line or "ERROR" in line or "error" in line:
            print(f"[LOG] {line.rstrip()}")

thread = threading.Thread(target=read_output, daemon=True)
thread.start()

print("\n[2] Waiting for server...")
for i in range(30):
    try:
        r = requests.get("http://127.0.0.1:8000/health", timeout=2)
        print("Server ready")
        break
    except:
        pass
    time.sleep(1)

time.sleep(2)

print("\n[3] Making request...")
try:
    r = requests.post("http://127.0.0.1:8000/api/demo/dos_hulk/genuine", json={}, timeout=10)
    print(f"Response: {r.status_code}")
except Exception as e:
    print(f"Request error: {e}")

time.sleep(1)

print("\n[4] Stopping server...")
proc.terminate()
time.sleep(2)

print("\n[5] Server output (last 30 lines):")
print("-" * 80)
for line in output_lines[-30:]:
    print(line.rstrip())

proc.kill()
