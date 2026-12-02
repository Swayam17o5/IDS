#!/usr/bin/env python3
"""STEP 1: Back up database and clear prior demo data."""
import os
import shutil
import sqlite3
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
DB_PATH = os.path.join(PROJECT_ROOT, 'nids.db')
BACKUP_DIR = os.path.join(PROJECT_ROOT, '.agents', 'tasks', 'db_backups')

# Create backup directory
os.makedirs(BACKUP_DIR, exist_ok=True)

# Back up database
backup_name = f"nids_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
backup_path = os.path.join(BACKUP_DIR, backup_name)
shutil.copy(DB_PATH, backup_path)
print(f"✓ Database backed up to: {backup_path}")

# Take snapshot before
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

snapshot_before = {}
for table in ['flows', 'predictions', 'alerts', 'incidents', 'incident_alerts', 'incident_notes', 'pcap_replays']:
    cursor.execute(f"SELECT COUNT(*) FROM {table};")
    count = cursor.fetchone()[0]
    snapshot_before[table] = count

print("\n=== BEFORE CLEARING ===")
for table, count in snapshot_before.items():
    print(f"  {table:20s}: {count:6d} rows")

# Clear demo-related data
# The dos_hulk_demo uses IPs: 10.0.0.50 (attacker), 10.0.0.100 (victim)
# The nmap_demo uses: 127.0.0.1 (localhost only)
print("\n=== CLEARING DEMO DATA ===")

# Delete flows from demo IP ranges
demo_ips_patterns = [
    ("10.0.0.%", "Demo IP range"),
    ("192.168.100.%", "Demo IP range"),
    ("192.168.101.%", "Demo IP range"),
]

flows_deleted = 0
for ip_pattern, reason in demo_ips_patterns:
    cursor.execute(f"SELECT COUNT(*) FROM flows WHERE src_ip LIKE ?", (ip_pattern,))
    count = cursor.fetchone()[0]
    if count > 0:
        cursor.execute("DELETE FROM flows WHERE src_ip LIKE ?", (ip_pattern,))
        flows_deleted += count
        print(f"  Deleted {count} flows from {ip_pattern} ({reason})")

# Delete predictions for deleted flows
cursor.execute("DELETE FROM predictions WHERE flow_id NOT IN (SELECT id FROM flows);")
preds_deleted = cursor.rowcount
if preds_deleted > 0:
    print(f"  Deleted {preds_deleted} orphaned predictions")

# Delete alerts from demo attack types or IPs
demo_attack_types = ["DoS Hulk", "PortScan"]
for attack_type in demo_attack_types:
    cursor.execute(f"SELECT COUNT(*) FROM alerts WHERE attack_type = ?", (attack_type,))
    count = cursor.fetchone()[0]
    if count > 0:
        cursor.execute("DELETE FROM alerts WHERE attack_type = ?", (attack_type,))
        print(f"  Deleted {count} alerts of type '{attack_type}'")

# Also delete alerts from demo IPs
for ip_pattern, reason in demo_ips_patterns:
    cursor.execute(f"SELECT COUNT(*) FROM alerts WHERE src_ip LIKE ?", (ip_pattern,))
    count = cursor.fetchone()[0]
    if count > 0:
        cursor.execute("DELETE FROM alerts WHERE src_ip LIKE ?", (ip_pattern,))
        print(f"  Deleted {count} alerts from {ip_pattern}")

# Clean up orphaned incident_alerts
cursor.execute("DELETE FROM incident_alerts WHERE alert_id NOT IN (SELECT id FROM alerts);")
ia_deleted = cursor.rowcount
if ia_deleted > 0:
    print(f"  Deleted {ia_deleted} orphaned incident_alerts")

conn.commit()

# Take snapshot after
snapshot_after = {}
for table in ['flows', 'predictions', 'alerts', 'incidents', 'incident_alerts', 'incident_notes', 'pcap_replays']:
    cursor.execute(f"SELECT COUNT(*) FROM {table};")
    count = cursor.fetchone()[0]
    snapshot_after[table] = count

print("\n=== AFTER CLEARING ===")
deltas = {}
for table in snapshot_before.keys():
    before = snapshot_before[table]
    after = snapshot_after[table]
    deleted = before - after
    deltas[table] = deleted
    if deleted > 0:
        print(f"  {table:20s}: {after:6d} rows ({deleted} deleted)")
    else:
        print(f"  {table:20s}: {after:6d} rows")

conn.close()

print("\n=== SUMMARY ===")
print(f"Backup: {backup_path}")
print(f"Flows deleted: {flows_deleted}")
print(f"Predictions deleted: {preds_deleted}")
print(f"Database cleared and ready for validation run")
