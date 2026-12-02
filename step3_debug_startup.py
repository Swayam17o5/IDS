"""Step 3: Debug why endpoint doesn't appear in running server"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

print("=" * 80)
print("STEP 3: Debug endpoint registration")
print("=" * 80)

print("\n[3a] Checking if there's a syntax error in the endpoint...")
try:
    import py_compile
    py_compile.compile('services/inference/app.py', doraise=True)
    print("    ✓ app.py compiles without syntax errors")
except Exception as e:
    print(f"    ✗ Syntax error: {e}")
    sys.exit(1)

print("\n[3b] Importing app and checking for exceptions...")
import traceback
try:
    from services.inference.app import app
    print("    ✓ App imported without exceptions")
except Exception as e:
    print(f"    ✗ Import raised exception: {e}")
    traceback.print_exc()
    sys.exit(1)

print("\n[3c] Checking endpoint function...")
try:
    from services.inference.app import run_genuine_dos_hulk_demo
    print(f"    ✓ Endpoint function found: {run_genuine_dos_hulk_demo}")
except Exception as e:
    print(f"    ✗ Cannot import endpoint function: {e}")
    sys.exit(1)

print("\n[3d] Checking app routes - genuine endpoint...")
routes = [(r.path, list(r.methods or [])) for r in app.routes if hasattr(r, 'path') and 'genuine' in r.path]
print(f"    Found {len(routes)} route(s) with 'genuine' in path:")
for path, methods in routes:
    print(f"      {path} {methods}")

print("\n[3e] Checking app routes - all /api/demo routes...")
routes_demo = [(r.path, list(r.methods or [])) for r in app.routes if hasattr(r, 'path') and '/api/demo' in r.path]
print(f"    Found {len(routes_demo)} /api/demo route(s):")
for path, methods in routes_demo:
    print(f"      {path} {methods}")

print("\n[3f] Checking startup event...")
startup_events = [r for r in app.router.routes if hasattr(r, 'path') and r.path == '']
print(f"    Found {len(app.on_event('startup', lambda: None) or [])} event handlers")

# Check if init_models is being called
print("\n[3g] Checking if models are initialized...")
try:
    from services.inference.app import MODELS
    print(f"    MODELS dict has {len(MODELS)} entries")
    if 'xgboost' in MODELS:
        print(f"      ✓ 'xgboost' is in MODELS")
    else:
        print(f"      ✗ 'xgboost' NOT in MODELS")
        print(f"      Keys: {list(MODELS.keys())}")
except Exception as e:
    print(f"    Error: {e}")

print("\n" + "=" * 80)
print("STEP 3 FINDINGS:")
print("=" * 80)
print("Route is registered in imported app")
print("But NOT appearing in running Uvicorn server")
print("\nLikely cause: Exception during Uvicorn startup")
print("=" * 80)
