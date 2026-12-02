#!/usr/bin/env python3
"""Check database state before clearing."""
import sqlite3
import os

db_path = os.path.join(os.path.dirname(__file__), '..', '..', 'nids.db')
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Get all tables
cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
tables = [row[0] for row in cursor.fetchall()]
print(f"\nTables found: {tables}\n")

snapshot = {}
for table in tables:
    cursor.execute(f"SELECT COUNT(*) FROM {table};")
    count = cursor.fetchone()[0]
    print(f"  {table:20s}: {count:6d} rows")
    snapshot[table] = count

print("\nSnapshot before clearing:")
print(snapshot)

conn.close()
