"""Step 2: Check if route appears in running server's OpenAPI"""
import subprocess
import time
import requests
import sys

print("=" * 80)
print("STEP 2: Check if route appears in running server's OpenAPI schema")
print("=" * 80)

print("\n[2a] Starting Uvicorn server...")
proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "services.inference.app:app", "--host", "127.0.0.1", "--port", "8000"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    cwd="c:\\Major Project\\IDS",
    text=True
)
print(f"    PID: {proc.pid}")

print("\n[2b] Waiting for server to start...")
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

print("\n[2c] Fetching OpenAPI schema from running server...")
try:
    r = requests.get("http://127.0.0.1:8000/openapi.json", timeout=5)
    if r.status_code != 200:
        print(f"    ✗ Failed with status {r.status_code}")
        proc.terminate()
        sys.exit(1)
    openapi = r.json()
except Exception as e:
    print(f"    ✗ Error: {e}")
    proc.terminate()
    sys.exit(1)

print("    ✓ OpenAPI schema retrieved")

print("\n[2d] Checking for /api/demo/dos_hulk/genuine in paths...")
paths = openapi.get("paths", {})
genuine_path = None

for path in paths:
    if 'genuine' in path:
        genuine_path = path
        print(f"    ✓ FOUND: {path}")
        if 'post' in paths[path]:
            print(f"      POST method exists")
        else:
            print(f"      ERROR: No POST method!")
        break

if not genuine_path:
    print(f"    ✗ Route NOT found in OpenAPI")
    print(f"\n    All /api/demo routes in running server:")
    for path in sorted(paths):
        if '/api/demo' in path:
            print(f"      {path}")
    print(f"\n    Total paths in running server: {len(paths)}")
    proc.terminate()
    sys.exit(1)

print("\n[2e] Stopping server...")
proc.terminate()
try:
    proc.wait(timeout=5)
except:
    proc.kill()
print("    ✓ Server stopped")

print("\n" + "=" * 80)
print("STEP 2: PASS ✓ - Route exists in running server's OpenAPI")
print("=" * 80)
