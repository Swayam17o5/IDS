#!/usr/bin/env python3
"""STEP 3: Replay DoS Hulk PCAP through production pipeline."""
import os
import sys
import time
import json
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal
from database.models import DBFlow, DBPrediction, DBAlert
from services.feature_extractor.pcap_replay import REPLAY_SERVICE
from services.feature_extractor.flow_aggregator import FlowAggregator
from services.inference.app import init_models, execute_flow_prediction, FlowPredictRequest

print("=== STEP 3: PCAP REPLAY THROUGH PRODUCTION PIPELINE ===\n")

pcap_path = os.path.join(PROJECT_ROOT, 'scratch', 'dos_hulk_demo_validation.pcap')
print(f"Input PCAP: {pcap_path}")

if not os.path.exists(pcap_path):
    print(f"[ERROR] PCAP file not found!")
    sys.exit(1)

# Snapshot before replay
db = SessionLocal()
flows_before = db.query(DBFlow).count()
preds_before = db.query(DBPrediction).count()
alerts_before = db.query(DBAlert).count()
db.close()

print(f"DB state before:\n  Flows: {flows_before}, Predictions: {preds_before}, Alerts: {alerts_before}\n")

# Initialize models first
print("Loading ML models...")
try:
    init_models("cicids2017")
    print("[OK] ML ensemble loaded")
except Exception as e:
    print(f"[ERROR] Failed to load models: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Initialize flow aggregator
print("Initializing FlowAggregator...")
aggregator = FlowAggregator(
    canonical_features_path=os.path.join(PROJECT_ROOT, 'models', 'cicids2017', 'feature_list.json'),
    flow_timeout_seconds=2.0
)
print("[OK] FlowAggregator initialized\n")

# Replay PCAP
print("Replaying PCAP packets...")
packet_count = 0
flow_results = []
errors = []

try:
    from scapy.all import PcapReader, IP, TCP, UDP
    
    with PcapReader(pcap_path) as pcap_reader:
        for pkt in pcap_reader:
            packet_count += 1
            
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
            
            ts = float(pkt.time) if hasattr(pkt, "time") else time.time()
            length = len(pkt)
            
            # Process through aggregator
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
            
            # If flow completed, run inference
            if completed_flow:
                try:
                    # Extract features
                    features_dict = completed_flow.get('features_json', {})
                    
                    # Build request for production inference
                    req = FlowPredictRequest(
                        features=features_dict,
                        metadata={
                            "src_ip": completed_flow.get('src_ip'),
                            "dst_ip": completed_flow.get('dst_ip'),
                            "src_port": completed_flow.get('src_port'),
                            "dst_port": completed_flow.get('dst_port'),
                        }
                    )
                    
                    # Call production inference
                    db_local = SessionLocal()
                    prediction_result = execute_flow_prediction(req, db_local)
                    db_local.close()
                    
                    verdict = prediction_result.get('final_verdict', {})
                    
                    flow_results.append({
                        'flow_id': completed_flow.get('flow_id'),
                        'src_ip': completed_flow.get('src_ip'),
                        'dst_ip': completed_flow.get('dst_ip'),
                        'src_port': completed_flow.get('src_port'),
                        'dst_port': completed_flow.get('dst_port'),
                        'predicted_label': verdict.get('predicted_label'),
                        'confidence': verdict.get('confidence'),
                        'probabilities': verdict.get('probabilities'),
                    })
                    
                except Exception as e:
                    errors.append(f"Inference error on flow {completed_flow.get('flow_id')}: {e}")
    
    # Flush remaining flows
    remaining = aggregator.flush_all()
    for flow in remaining:
        try:
            features_dict = flow.get('features_json', {})
            
            req = FlowPredictRequest(
                features=features_dict,
                metadata={
                    "src_ip": flow.get('src_ip'),
                    "dst_ip": flow.get('dst_ip'),
                    "src_port": flow.get('src_port'),
                    "dst_port": flow.get('dst_port'),
                }
            )
            
            db_local = SessionLocal()
            prediction_result = execute_flow_prediction(req, db_local)
            db_local.close()
            
            verdict = prediction_result.get('final_verdict', {})
            
            flow_results.append({
                'flow_id': flow.get('flow_id'),
                'src_ip': flow.get('src_ip'),
                'dst_ip': flow.get('dst_ip'),
                'src_port': flow.get('src_port'),
                'dst_port': flow.get('dst_port'),
                'predicted_label': verdict.get('predicted_label'),
                'confidence': verdict.get('confidence'),
                'probabilities': verdict.get('probabilities'),
            })
        except Exception as e:
            errors.append(f"Inference error on flushed flow: {e}")

except Exception as e:
    print(f"[ERROR] PCAP replay failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print(f"[OK] Replay complete")
print(f"  Total packets processed: {packet_count}")
print(f"  Total flows extracted: {len(flow_results)}")
if errors:
    print(f"  Errors during inference: {len(errors)}")
    for err in errors[:5]:
        print(f"    - {err}")

# Analyze results
print("\n=== FLOW PREDICTION RESULTS ===\n")

from collections import defaultdict
label_counts = defaultdict(int)
label_confidence = defaultdict(list)

for result in flow_results:
    label = result['predicted_label']
    conf = result['confidence']
    label_counts[label] += 1
    label_confidence[label].append(conf)
    
    # Print first 20 flows
    if len([r for r in flow_results if r == result or flow_results.index(r) < 20]) <= 20:
        print(f"Flow {result['flow_id']}: {label:20s} confidence={conf:.4f}")

print("\n=== STATISTICS ===\n")
print(f"Total flows: {len(flow_results)}")

for label in sorted(label_counts.keys()):
    count = label_counts[label]
    confs = label_confidence[label]
    mean_conf = sum(confs) / len(confs) if confs else 0.0
    min_conf = min(confs) if confs else 0.0
    max_conf = max(confs) if confs else 0.0
    
    print(f"\n{label}:")
    print(f"  Count: {count}")
    print(f"  Mean confidence: {mean_conf:.4f}")
    print(f"  Min/Max: {min_conf:.4f} / {max_conf:.4f}")

# Check DoS Hulk specifically
dos_hulk_count = label_counts.get('DoS Hulk', 0)
dos_hulk_high_conf = sum(1 for r in flow_results if r['predicted_label'] == 'DoS Hulk' and r['confidence'] >= 0.80)

print(f"\n=== DOS HULK DETECTION ===")
print(f"DoS Hulk predictions: {dos_hulk_count}")
print(f"High-confidence (>=0.80): {dos_hulk_high_conf}")

if dos_hulk_count > 0:
    print(f"[OK] SUCCESS: Generated flows detected as DoS Hulk")
else:
    print(f"[WARNING] No flows detected as DoS Hulk - feature distribution may not match model expectations")

# Save results to file
results_file = os.path.join(PROJECT_ROOT, '.agents', 'tasks', 'step3_replay_results.json')
with open(results_file, 'w') as f:
    json.dump({
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'packet_count': packet_count,
        'flow_count': len(flow_results),
        'errors_count': len(errors),
        'label_distribution': dict(label_counts),
        'dos_hulk_count': dos_hulk_count,
        'dos_hulk_high_conf': dos_hulk_high_conf,
        'sample_flows': flow_results[:5],
    }, f, indent=2)

print(f"\n[OK] Results saved to: {results_file}")
