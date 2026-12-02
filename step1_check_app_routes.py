"""Step 1: Import the exact app and check if route exists"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

print("=" * 80)
print("STEP 1: Verify route exists in imported FastAPI application")
print("=" * 80)

print("\n[1a] Importing app from services.inference.app...")
try:
    from services.inference.app import app
    print("    ✓ Import successful")
except Exception as e:
    print(f"    ✗ Import failed: {e}")
    sys.exit(1)

print("\n[1b] Checking all routes in imported app...")
all_routes = [(r.path, list(r.methods or [])) for r in app.routes if hasattr(r, 'path') and hasattr(r, 'methods')]

print(f"    Total routes: {len(all_routes)}")
print(f"\n    Looking for: /api/demo/dos_hulk/genuine")

genuine_route = None
for path, methods in all_routes:
    if 'genuine' in path:
        print(f"    ✓ FOUND: {path} {methods}")
        genuine_route = (path, methods)
        break

if not genuine_route:
    print(f"    ✗ NOT FOUND in imported app")
    print(f"\n    All /api/demo routes:")
    for path, methods in all_routes:
        if '/api/demo' in path:
            print(f"      {path} {methods}")
    sys.exit(1)

print("\n[1c] Verify it's a POST endpoint...")
if 'POST' in genuine_route[1]:
    print(f"    ✓ POST method found")
else:
    print(f"    ✗ POST method NOT found. Methods: {genuine_route[1]}")
    sys.exit(1)

print("\n" + "=" * 80)
print("STEP 1: PASS ✓ - Route exists in imported application")
print("=" * 80)
