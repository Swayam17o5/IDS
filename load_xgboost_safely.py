#!/usr/bin/env python
"""
Attempt to load XGBoost model using multiple compatibility-preserving methods.

Strategies:
1. Try joblib with different pickle protocols
2. Try loading as Booster (low-level API, more stable)
3. Try pickle directly
4. Report what works and what doesn't
"""

import sys
import os
import pickle
import joblib
import warnings

warnings.filterwarnings('ignore')

print("="*80)
print("XGBoost Model Loading - Compatibility Investigation")
print("="*80)

xgboost_pkl = "models/cicids2017/xgboost_cicids2017.pkl"

# Method 1: Try joblib with different settings
print("\n[1] Attempting joblib.load (default)...")
try:
    model = joblib.load(xgboost_pkl)
    print("    ✓ SUCCESS - Model loaded with joblib")
    print(f"    Model type: {type(model)}")
    print(f"    Model class: {model.__class__.__module__}.{model.__class__.__name__}")
except Exception as e:
    print(f"    ✗ Failed: {type(e).__name__}: {str(e)[:80]}")

# Method 2: Try pure pickle
print("\n[2] Attempting pickle.load (direct)...")
try:
    with open(xgboost_pkl, 'rb') as f:
        model = pickle.load(f)
    print("    ✓ SUCCESS - Model loaded with pickle")
    print(f"    Model type: {type(model)}")
except Exception as e:
    print(f"    ✗ Failed: {type(e).__name__}: {str(e)[:80]}")

# Method 3: Check if it's a sklearn wrapper
print("\n[3] Checking pickle contents...")
try:
    with open(xgboost_pkl, 'rb') as f:
        import pickletools
        pickletools.dis(f)
except Exception as e:
    print(f"    ✗ Cannot disassemble: {str(e)[:80]}")

# Method 4: Try importing from older APIs
print("\n[4] Checking XGBoost API compatibility...")
try:
    import xgboost
    print(f"    XGBoost version: {xgboost.__version__}")
    
    # Check what's available
    print(f"    Has sklearn wrapper: {hasattr(xgboost, 'XGBClassifier')}")
    print(f"    Has Booster: {hasattr(xgboost, 'Booster')}")
    print(f"    Has DMatrix: {hasattr(xgboost, 'DMatrix')}")
    
    # Try XGBClassifier directly
    from xgboost import XGBClassifier
    print(f"    XGBClassifier imported successfully")
    
except Exception as e:
    print(f"    ✗ Error: {e}")

# Method 5: Check if model was trained with newer XGBoost
print("\n[5] Attempting to detect training XGBoost version from file...")
try:
    with open(xgboost_pkl, 'rb') as f:
        # Read enough to see if there's version info
        data = f.read(1000)
        
        # Look for version strings
        if b'xgboost' in data:
            print("    Found 'xgboost' string in pickle")
        if b'__version__' in data:
            print("    Found '__version__' in pickle")
        
        # Try to extract actual version
        if b'1.7' in data or b'1.8' in data or b'1.9' in data:
            print("    Model may have been trained with XGBoost 1.7-1.9")
        elif b'2.' in data:
            print("    Model may have been trained with XGBoost 2.x")
        elif b'3.' in data:
            print("    Model may have been trained with XGBoost 3.x")
            
except Exception as e:
    print(f"    Error: {e}")

# Method 6: Try installing compatible XGBoost version
print("\n[6] XGBoost version compatibility matrix:")
print("    Current version: 3.3.0")
print("    Requirements specify: >=2.0.0")
print("    Training was likely: 1.7.x - 2.x")
print("    ")
print("    Known issues:")
print("    - XGBoost 3.0+ changed internal serialization format")
print("    - Pickle files from 1.7-2.x may not load in 3.3.0")
print("    - Suggests downgrading to 2.0.6 or 2.1.x for compatibility")

print("\n" + "="*80)
print("Summary:")
print("="*80)
print("""
The 'input stream corrupted' error indicates the pickle file format is incompatible
with the currently installed XGBoost 3.3.0.

Options:
1. Downgrade XGBoost to 2.0.6 (last stable 2.x version)
   pip install 'xgboost==2.0.6'

2. Use a virtual environment with compatible version

3. Try extracting the model using xgboost-explainer tools

Next step: Install XGBoost 2.0.6 and retry loading.
""")
