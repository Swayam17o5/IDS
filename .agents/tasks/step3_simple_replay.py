#!/usr/bin/env python3
"""STEP 3 SIMPLIFIED: Replay PCAP and count predictions."""
import os
import sys
import json
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction, DBAlert
from services.feature_extractor.flow_aggregator import FlowAggregator
from services.inference.app import init_models, execute_flow_prediction, FlowPredictRequest

print("STEP 3: PCAP REPLAY")
print("=" * 60)

pcap_path = os.path.join(PROJECT_ROOT, 'scratch', 'dos_hulk_demo_validation.pcap')
print(f"PCAP: {pcap_path}")
print(f"Exists: {os.path.exists(pcap_path)}")

# DB snapshot before
db = SessionLocal()
flows_before = db.query(DBFlow).count()
preds_before = db.query(DBPrediction).count()
db.close()
print(f"DB before: flows={flows_before}, predictions={preds_before}")

# Initialize models
print("Loading models...")
init_models("cicids2017")
print("Models loaded")

# Aggregator
print("Initializing FlowAggregator...")
aggregator = FlowAggregator(
    canonical_features_path=os.path.join(PROJECT_ROOT, 'models', 'cicids2017', 'feature_list.json'),
    flow_timeout_seconds=2.0
)
print("Aggregator ready")

# Replay
print("\nReplaying PCAP...")
pkt_count = 0
flow_count = 0
dos_hulk_count = 0
errors = []

try:
    from scapy.all import PcapReader, IP, TCP, UDP
    
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            pkt_count += 1
            
            if not pkt.haslayer(IP):
                continue
            
            ip = pkt[IP]
            proto = ip.proto
            src_ip = ip.src
            dst_ip = ip.dst
            src_port = 0
            dst_port = 0
            tcp_flags = 0
            win_size = 0
            hdr_len = 20
            
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = int(tcp.flags)
                win_size = tcp.window
                hdr_len = tcp.dataofs * 4 if tcp.dataofs else 20
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                hdr_len = 8
            
            ts = float(pkt.time) if hasattr(pkt, "time") else 0.0
            length = len(pkt)
            
            completed_flow = aggregator.process_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                length=length,
                timestamp=ts,
                tcp_flags=tcp_flags,
                win_size=win_size,
                header_len=hdr_len
            )
            
            if completed_flow:
                flow_count += 1
                try:
                    features = completed_flow.get('features_json', {})
                    req = FlowPredictRequest(
                        features=features,
                        metadata={
                            "src_ip": completed_flow.get('src_ip'),
                            "dst_ip": completed_flow.get('dst_ip'),
                        }
                    )
                    db_local = SessionLocal()
                    res = execute_flow_prediction(req, db_local)
                    db_local.close()
                    
                    label = res.get('final_verdict', {}).get('predicted_label', 'Unknown')
                    if label == 'DoS Hulk':
                        dos_hulk_count += 1
                except Exception as e:
                    errors.append(str(e))
    
    # Flush remaining
    remaining = aggregator.flush_all()
    for flow in remaining:
        flow_count += 1
        try:
            features = flow.get('features_json', {})
            req = FlowPredictRequest(
                features=features,
                metadata={"src_ip": flow.get('src_ip'), "dst_ip": flow.get('dst_ip')}
            )
            db_local = SessionLocal()
            res = execute_flow_prediction(req, db_local)
            db_local.close()
            
            label = res.get('final_verdict', {}).get('predicted_label', 'Unknown')
            if label == 'DoS Hulk':
                dos_hulk_count += 1
        except Exception as e:
            errors.append(str(e))

except Exception as e:
    print(f"ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print(f"Packets: {pkt_count}")
print(f"Flows: {flow_count}")
print(f"DoS Hulk predictions: {dos_hulk_count}")
print(f"Errors: {len(errors)}")

# Check DB
db = SessionLocal()
flows_after = db.query(DBFlow).count()
preds_after = db.query(DBPrediction).count()
hulk_preds = db.query(DBPrediction).filter(DBPrediction.predicted_label == 'DoS Hulk').count()
db.close()

print(f"\nDB after: flows={flows_after}, predictions={preds_after}, dos_hulk={hulk_preds}")
print(f"DB delta: flows+{flows_after-flows_before}, preds+{preds_after-preds_before}")

# Save results
results = {
    'timestamp': datetime.now(timezone.utc).isoformat(),
    'packets': pkt_count,
    'flows_extracted': flow_count,
    'dos_hulk_predictions': dos_hulk_count,
    'errors_count': len(errors),
    'db_flows_before': flows_before,
    'db_flows_after': flows_after,
    'db_preds_before': preds_before,
    'db_preds_after': preds_after,
}

results_file = os.path.join(PROJECT_ROOT, '.agents', 'tasks', 'step3_results.json')
with open(results_file, 'w') as f:
    json.dump(results, f, indent=2)

print(f"Results: {results_file}")
