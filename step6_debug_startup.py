"""Step 6: Debug startup event and models initialization"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

print("=" * 80)
print("STEP 6: Debug startup event and MODELS initialization")
print("=" * 80)

print("\n[6a] Importing app...")
try:
    from services.inference.app import app, init_models, MODELS, CANONICAL_FEATURES, LABEL_MAPPING
    print("    ✓ Import successful")
except Exception as e:
    print(f"    ✗ Import failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n[6b] Checking MODELS dict before init_models()...")
print(f"    MODELS: {len(MODELS)} entries")
if MODELS:
    print(f"    Keys: {list(MODELS.keys())[:5]}")

print("\n[6c] Checking CANONICAL_FEATURES...")
print(f"    CANONICAL_FEATURES: {len(CANONICAL_FEATURES)} features")

print("\n[6d] Manually calling init_models('cicids2017')...")
try:
    init_models("cicids2017")
    print("    ✓ init_models() succeeded")
except Exception as e:
    print(f"    ✗ init_models() failed: {e}")
    import traceback
    traceback.print_exc()

print("\n[6e] Checking MODELS dict AFTER init_models()...")
print(f"    MODELS: {len(MODELS)} entries")
print(f"    Keys: {list(MODELS.keys())}")

if "xgboost" in MODELS:
    print(f"    ✓ 'xgboost' is in MODELS")
    model = MODELS["xgboost"]
    print(f"      Model type: {type(model)}")
    print(f"      Feature count: {len(model.feature_names_in_) if hasattr(model, 'feature_names_in_') else 'N/A'}")
else:
    print(f"    ✗ 'xgboost' NOT in MODELS")

print("\n[6f] Checking if startup event is registered...")
startup_handlers = [r for r in app.router.routes if hasattr(r, 'path') and r.path == '']
print(f"    Found {len(startup_handlers)} routes with empty path (websocket/lifespan)")

print("\n[6g] Listing all routes again...")
routes = [(r.path, list(r.methods or [])) for r in app.routes if hasattr(r, 'path')]
print(f"    Total routes: {len(routes)}")
demo_routes = [r for r in routes if '/api/demo' in r[0]]
print(f"    Demo routes ({len(demo_routes)}):")
for path, methods in demo_routes:
    has_genuine = "✓" if "genuine" in path else " "
    print(f"      {has_genuine} {path} {methods}")

print("\n" + "=" * 80)
print("STEP 6 COMPLETE")
print("=" * 80)
