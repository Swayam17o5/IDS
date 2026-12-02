"""
Check the exact feature names used during training
"""
import json

# Load current feature list
with open('models/cicids2017/feature_list.json') as f:
    current_features = json.load(f)

print("=" * 100)
print("CURRENT INFERENCE FEATURE LIST")
print("=" * 100)
print(f"Count: {len(current_features)}")
for i, feat in enumerate(current_features):
    print(f"{i:2d}. {feat}")

# Now check what features are in the training data
# by examining the Parquet files structure
print("\n" + "=" * 100)
print("CHECKING TRAINING DATA COLUMN NAMES")
print("=" * 100)

try:
    import pandas as pd
    # Try to load one of the training parquet files to see column names
    # Use only Benign for speed
    df_benign = pd.read_parquet("CICIDS2017/Benign-Monday-no-metadata.parquet")
    print(f"\nBenign-Monday-no-metadata.parquet shape: {df_benign.shape}")
    print(f"Columns ({len(df_benign.columns)}):")
    for i, col in enumerate(sorted(df_benign.columns)):
        marker = "✓" if col in current_features else "✗"
        print(f"  {marker} {i:2d}. {col}")
    
    print(f"\nTotal columns in training data: {len(df_benign.columns)}")
    print(f"Current feature_list.json: {len(current_features)}")
    
    # Find differences
    training_cols = set(df_benign.columns)
    feature_list = set(current_features)
    
    in_training_not_in_list = training_cols - feature_list
    in_list_not_in_training = feature_list - training_cols
    
    if in_training_not_in_list:
        print(f"\n❌ IN TRAINING DATA BUT NOT IN feature_list.json ({len(in_training_not_in_list)}):")
        for col in sorted(in_training_not_in_list):
            print(f"  - {col}")
    
    if in_list_not_in_training:
        print(f"\n❌ IN feature_list.json BUT NOT IN TRAINING DATA ({len(in_list_not_in_training)}):")
        for col in sorted(in_list_not_in_training):
            print(f"  - {col}")
    
    if not in_training_not_in_list and not in_list_not_in_training:
        print("\n✓ PERFECT MATCH: All features in feature_list.json match training data")

except Exception as e:
    print(f"Error loading training data: {e}")
