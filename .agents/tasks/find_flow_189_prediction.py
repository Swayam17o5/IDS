import sqlite3
import json

conn = sqlite3.connect("c:\\Major Project\\IDS\\nids.db")
cursor = conn.cursor()

# Check predictions table schema
print("=== Predictions table schema ===")
cursor.execute("PRAGMA table_info(predictions)")
columns = cursor.fetchall()
for col in columns:
    print(f"  {col[1]:30s} {col[2]:15s}")

# Find flow 189
print("\n=== Looking for flow 189 ===")
cursor.execute("""
    SELECT * FROM flows WHERE id = 189
""")
flow_result = cursor.fetchone()
if flow_result:
    print("Found flow 189")
    flow_dict = dict(zip([d[0] for d in cursor.description], flow_result))
    print(f"Flow ID: {flow_dict['id']}")
    print(f"Flow ID string: {flow_dict['flow_id']}")
    
    features = json.loads(flow_dict['features_json'])
    print(f"Number of features: {len(features)}")
    print("\n=== All 77 Features ===")
    for i, (key, value) in enumerate(sorted(features.items()), 1):
        print(f"{i:3d}. {key:40s} = {value}")
    
    # Look for matching prediction
    flow_flow_id = flow_dict['flow_id']
    if flow_flow_id:
        print(f"\n=== Looking for prediction for flow_id: {flow_flow_id} ===")
        cursor.execute("""
            SELECT * FROM predictions WHERE flow_id = ?
        """, (flow_flow_id,))
        pred = cursor.fetchone()
        if pred:
            pred_dict = dict(zip([d[0] for d in cursor.description], pred))
            print(f"Prediction: {pred_dict}")
    
    # Also check by flow table id
    print(f"\n=== Looking for recent predictions ===")
    cursor.execute("""
        SELECT * FROM predictions ORDER BY id DESC LIMIT 10
    """)
    preds = cursor.fetchall()
    for p in preds:
        p_dict = dict(zip([d[0] for d in cursor.description], p))
        print(f"ID: {p_dict.get('id')}, Flow ID: {p_dict.get('flow_id')}, Prediction: {p_dict.get('predicted_label')}, Confidence: {p_dict.get('confidence')}")
else:
    print("Flow 189 not found")
    print("\n=== Finding most recent DoS Hulk prediction ===")
    cursor.execute("""
        SELECT f.id, f.flow_id, f.features_json, p.predicted_label, p.confidence 
        FROM flows f
        LEFT JOIN predictions p ON f.flow_id = p.flow_id
        WHERE p.predicted_label = 'DoS Hulk' OR p.predicted_label = 4
        ORDER BY f.id DESC
        LIMIT 5
    """)
    results = cursor.fetchall()
    for row in results:
        print(f"Flow ID: {row[0]}, Prediction: {row[3]}, Confidence: {row[4]}")

conn.close()
