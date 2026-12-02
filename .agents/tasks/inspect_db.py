import sqlite3
import sys

DB_PATH = "c:\\Major Project\\IDS\\nids.db"
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

# Get all tables
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()
print("Tables:", [t[0] for t in tables])

# Get flows schema
cursor.execute("PRAGMA table_info(flows)")
cols = cursor.fetchall()
print("\nFlows table columns:")
for col in cols:
    print(f"  {col[1]}: {col[2]}")

# Count flows
cursor.execute("SELECT COUNT(*) FROM flows")
count = cursor.fetchone()[0]
print(f"\nTotal flows: {count}")

# Check for flow 189
cursor.execute("SELECT * FROM flows WHERE flow_id = 189")
row = cursor.fetchone()
if row:
    print("\nFlow 189 found:")
    print(f"  Columns: {[desc[0] for desc in cursor.description]}")
    for i, desc in enumerate(cursor.description):
        print(f"  {desc[0]}: {row[i]}")
else:
    print("\nFlow 189 NOT found - checking first few flows...")
    cursor.execute("SELECT flow_id, prediction, confidence FROM flows LIMIT 5")
    rows = cursor.fetchall()
    print(f"  Columns: {[desc[0] for desc in cursor.description]}")
    for row in rows:
        print(f"  Flow {row[0]}: pred={row[1]}, conf={row[2]}")

conn.close()
