import pandas as pd

# Read the full Friday DDos file and find DDoS rows
ddos_path = "c:\\Major Project\\IDS\\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
print("Reading full CSV...")
df = pd.read_csv(ddos_path, low_memory=False)

print(f"Total rows: {len(df)}")
print(f"Label distribution:\n{df[' Label'].value_counts()}")

# Get DDoS rows
ddos_mask = df[' Label'] == 'DDoS'
ddos_rows = df[ddos_mask]
print(f"\nDDoS rows: {len(ddos_rows)}")

# Check if we have enough
if len(ddos_rows) >= 20:
    print("✓ Found sufficient DDoS rows for analysis")
    # Print sample statistics
    for col in df.columns[:20]:
        sample_vals = pd.to_numeric(ddos_rows[col], errors='coerce').dropna()
        if len(sample_vals) > 0:
            print(f"{col}: median={sample_vals.median():.2f}, mean={sample_vals.mean():.2f}, std={sample_vals.std():.2f}")
else:
    print("ERROR: Not enough DDoS rows")
