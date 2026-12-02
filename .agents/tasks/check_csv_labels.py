import pandas as pd

# Check the Friday DDos file
ddos_path = "c:\\Major Project\\IDS\\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
df = pd.read_csv(ddos_path, low_memory=False, nrows=5000)
print("Friday DDos file:")
print(f"Columns: {df.columns.tolist()[-5:]}")
print(f"Label unique values:\n{df.iloc[:, -1].value_counts()}")

# This file seems to have DDoS, not specific DoS Hulk subtypes
# Check if there's a more detailed label column
print("\nAll columns:")
for col in df.columns:
    print(f"  {col}")
