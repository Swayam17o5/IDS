import sqlite3

DB_PATH = "c:\\Major Project\\IDS\\nids.db"
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("PRAGMA table_info(predictions)")
cols = cursor.fetchall()
print("Predictions table columns:")
for col in cols:
    print(f"  {col[1]}: {col[2]}")

cursor.execute("SELECT COUNT(*) FROM predictions")
print(f"\nTotal predictions: {cursor.fetchone()[0]}")

cursor.execute("SELECT * FROM predictions LIMIT 1")
desc = [d[0] for d in cursor.description]
print(f"\nColumns: {desc}")
row = cursor.fetchone()
if row:
    for i, col in enumerate(desc):
        if row[i] is not None and len(str(row[i])) < 100:
            print(f"  {col}: {row[i]}")

conn.close()
