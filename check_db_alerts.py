from database.db import SessionLocal
from database.models import DBAlert
import json

db = SessionLocal()
alerts = db.query(DBAlert).order_by(DBAlert.timestamp.desc()).limit(10).all()

print(f"Total alerts found: {len(alerts)}\n")

if alerts:
    print("Last 5 alerts:")
    for alert in alerts[:5]:
        print(f"  ID: {alert.alert_id}")
        print(f"    Confidence: {alert.confidence}")
        print(f"    Detection Method: {alert.detection_method}")
        print(f"    Timestamp: {alert.timestamp}")
        print(f"    Type/Description: {alert.description if hasattr(alert, 'description') else 'N/A'}")
        print()
