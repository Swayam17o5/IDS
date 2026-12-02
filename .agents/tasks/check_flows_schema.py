import sqlite3

conn = sqlite3.connect("c:\\Major Project\\IDS\\nids.db")
cursor = conn.cursor()

# Get table schema
cursor.execute("PRAGMA table_info(flows)")
columns = cursor.fetchall()
print("=== Flows table schema ===")
for col in columns:
    print(f"  {col[1]:30s} {col[2]:15s}")

# Check for DoS Hulk predictions
print("\n=== Sample flows ===")
cursor.execute("SELECT * FROM flows LIMIT 3")
cols = [description[0] for description in cursor.description]
rows = cursor.fetchall()
for row in rows:
    print(dict(zip(cols, row)))

conn.close()
