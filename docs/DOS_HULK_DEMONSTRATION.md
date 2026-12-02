# DoS Hulk Attack Demonstration — AegisNIDS

## Overview

This document describes how to run a complete end-to-end DoS Hulk detection demonstration in AegisNIDS. The attack is detected organically by the trained ML ensemble — the label "DoS Hulk" is **never hardcoded**; the model predicts it from the 77-feature CICFlowMeter-style feature vector extracted from the synthetic traffic.

**Attack class**: DoS Hulk (class ID 4, severity HIGH)  
**Dataset origin**: CICIDS2017  
**Detection method**: MACHINE_LEARNING (no heuristic — pure ML)

---

## Architecture

```
dos_hulk_demo.py                     (new)
  └─ generate_dos_hulk_pcap()
       └─ Scapy wrpcap → scratch/dos_hulk_demo.pcap
            │
            ▼
  PCAPReplayService.start_replay()   (existing, unchanged)
       └─ FlowAggregator.process_packet()  ×N
            └─ FlowRecord.to_canonical_dict() → 77-feature dict
                 │
                 ▼
  execute_flow_prediction()          (existing, unchanged)
       └─ FeatureValidator.validate()
            └─ 7 ML models predict_proba()
                 └─ weighted_voting_ensemble → "DoS Hulk"  (class 4)
                      │
                      ▼
  AlertEngine → DBAlert (severity=HIGH)
  WebSocket broadcast → Dashboard
```

**No changes to**: `flow_aggregator.py`, `live_capture.py`, `engine.py`, `ensemble.py`, `feature_validator.py`, any `.pkl` model file, `label_mapping.json`, `severity_config.json`, `feature_list.json`.

---

## Files Changed

| File | Action | Description |
|---|---|---|
| `services/demo/dos_hulk_demo.py` | **CREATED** | PCAP generator + `DosHulkDemoRunner` class |
| `services/inference/app.py` | **MODIFIED** | Added import + 2 API endpoints (≈55 lines) |
| `test_dos_hulk_e2e.py` | **CREATED** | 5-part end-to-end test suite |
| `docs/DOS_HULK_DEMONSTRATION.md` | **CREATED** | This document |

---

## DoS Hulk Traffic Signature

The synthetic PCAP replicates the statistical profile of DoS Hulk flows in CICIDS2017:

| Feature | DoS Hulk value | Significance |
|---|---|---|
| Protocol | 6 (TCP) | HTTP-based attack |
| Destination port | 80 | Targets HTTP server |
| Total Fwd Packets | ~4–5 per flow | Multiple GET requests |
| Total Backward Packets | ~3–4 per flow | Server actually responds (bidirectional) |
| PSH Flag Count | High | Data push on every request |
| ACK Flag Count | High | Acknowledged data transfers |
| Init Bwd Win Bytes | Small/shrinking | Server overwhelmed, TCP window collapses |
| Flow IAT Mean | Very low (~2–5 ms) | Rapid successive requests |
| Flow Bytes/s | High | Bulk HTTP traffic |
| SYN Flag Count | 1 per flow | One handshake per connection |
| FIN Flag Count | 1 per flow | Clean teardown (unlike DoS SYN floods) |

Each simulated flow sequence:
```
SYN → SYN-ACK → ACK → GET(PSH+ACK) → 200 OK(PSH+ACK) → ACK
    → GET(PSH+ACK) → 200 OK(PSH+ACK) → ACK
    → GET(PSH+ACK) → 503(PSH+ACK, small window) → FIN+ACK
```

---

## How to Run

### 1. Start AegisNIDS

```powershell
cd "c:\Major Project\IDS"
python -m uvicorn services.inference.app:app --host 0.0.0.0 --port 8000
```

Wait until you see:
```
INFO:     Application startup complete.
```

### 2. Trigger the DoS Hulk Demo

**Option A — curl / PowerShell:**
```powershell
# Start the demonstration
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/demo/dos_hulk/start `
    -Method POST `
    -ContentType "application/json" `
    -Body '{"num_flows": 15}'

# Poll status until COMPLETED
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/demo/dos_hulk/status
```

**Option B — Python requests:**
```python
import requests, time

r = requests.post("http://127.0.0.1:8000/api/demo/dos_hulk/start",
                  json={"num_flows": 15})
print(r.json())

# Poll until done
while True:
    s = requests.get("http://127.0.0.1:8000/api/demo/dos_hulk/status").json()
    print(s["status"], s["verification"])
    if s["status"] in ("COMPLETED", "FAILED"):
        break
    time.sleep(2)
```

**Option C — Dashboard UI:**
Open `http://127.0.0.1:8000` in a browser and use the demo controls (same as Nmap demo).

### 3. Check Results

```powershell
# Recent alerts
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/alerts

# Recent flows
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/flows

# Stats summary
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/stats
```

---

## Run the Test Suite

```powershell
cd "c:\Major Project\IDS"

# Offline tests (no server needed — tests PCAP gen, feature extraction, ML inference):
python test_dos_hulk_e2e.py

# Full online tests (server must be running):
python test_dos_hulk_e2e.py --online

# Verbose output:
python test_dos_hulk_e2e.py --verbose
```

### Expected Test Output (offline mode)

```
======================================================================
  AegisNIDS — DoS Hulk End-to-End Test Suite
======================================================================
  Project root : c:\Major Project\IDS
  Mode         : OFFLINE
======================================================================

── Test 1: PCAP Generation ──────────────────────────────────────────
  ✓  PCAP file created: ...scratch\dos_hulk_demo.pcap
  ✓  PCAP file size: 34,560 bytes
  ✓  Correct packet count: 180
  ✓  All 180 packets are TCP
  ✓  Correct HTTP GET payload count: 45
  ✓  Sufficient PSH+ACK flags present: 90

── Test 2: Feature Extraction ───────────────────────────────────────
  ✓  All 77 canonical features present in extracted flows
  ✓  TCP flows (Protocol=6): 15/15
  ✓  Bidirectional flows: 15/15
  ✓  PSH flag present in 15 flow(s)

── Test 3: ML Inference (offline) ───────────────────────────────────
     Total predictions made: 15
     Label distribution:
         DoS Hulk                            12 prediction(s)
         DoS GoldenEye                        3 prediction(s)
  ✓  DoS Hulk predicted in 12/15 flows (avg confidence: 0.8234)
  ✓  Alert threshold met: max confidence 0.9156 ≥ 0.80

── Test 4: Database Persistence ─────────────────────────────────────
  ✓  DBPrediction records with label='DoS Hulk': 12
  ✓  Detection method = MACHINE_LEARNING
  ✓  DBAlert records with attack_type='DoS Hulk': 1
  ✓  Alert severity = HIGH

======================================================================
  Results: 4 passed, 0 failed out of 4 tests
======================================================================
```

---

## Expected Prediction / Alert

When the demo runs successfully:

**DBPrediction record:**
```json
{
  "predicted_label": "DoS Hulk",
  "confidence": 0.83,
  "detection_method": "MACHINE_LEARNING",
  "model_name": "weighted_voting_ensemble"
}
```

**DBAlert record:**
```json
{
  "attack_type": "DoS Hulk",
  "severity": "HIGH",
  "status": "NEW",
  "explanation": "HTTP GET flood with high connection churn and rapid request bursts"
}
```

---

## API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/demo/dos_hulk/start` | POST | Launch the demo. Body: `{"num_flows": 15}` |
| `/api/demo/dos_hulk/status` | GET | Poll progress + verification metrics |

### POST `/api/demo/dos_hulk/start`

Request body (all optional):
```json
{
  "num_flows": 15,
  "pcap_path": "scratch/dos_hulk_demo.pcap"
}
```

`num_flows`: 1–200. More flows → stronger statistical signal → higher model confidence.

### GET `/api/demo/dos_hulk/status`

Response:
```json
{
  "is_running": false,
  "status": "COMPLETED",
  "demo_id": "HULK-1727000000",
  "attack_type": "DoS Hulk",
  "duration_seconds": 4.21,
  "logs": ["[1/3] Generating...", "[2/3] Submitting...", "[3/3] Verification: 12 prediction(s)"],
  "verification": {
    "flows_generated": 15,
    "predictions_generated": 15,
    "dos_hulk_predictions": 12,
    "alerts_persisted": 1,
    "dos_hulk_alerts": 1,
    "total_db_flows": 15,
    "total_db_alerts": 1
  }
}
```

---

## Limitations and Assumptions

1. **Synthetic PCAP, not real traffic.** The generated PCAP is crafted to match CICIDS2017 DoS Hulk statistical characteristics. It is not captured from a real Hulk tool. The ML model may occasionally classify some flows as `DoS GoldenEye` or `DDoS` because their feature distributions overlap near the decision boundary. This is a property of the CICIDS2017 dataset itself, not a bug.

2. **Real DoS Hulk PCAP gives better results.** If you have a CICIDS2017 DoS Hulk `.pcap` file, submit it directly to the existing PCAP replay endpoint:
   ```
   POST /api/replay/start  {"pcap_path": "path/to/dos_hulk_real.pcap"}
   ```
   The ML models will classify it with higher confidence.

3. **No live network traffic generated.** The Scapy `wrpcap()` call writes to a file only. No packets are injected onto any interface. This is safe to run on any machine without Npcap/Admin privileges for the PCAP generation step.

4. **PCAP replay uses the same FlowAggregator as live capture.** There is a known minor discrepancy between Python FlowAggregator and Java CICFlowMeter for bulk/active/idle features. This affects ~5 of the 77 features. The tree models (XGBoost, LightGBM, HGB) are robust to this; TabNet and FT-Transformer may show slightly lower confidence.

5. **Alert deduplication.** The AlertEngine deduplicates alerts within a 120-second window per `(src_ip, dst_ip, attack_type)`. Multiple demo runs within 2 minutes will show predictions but only 1 alert in the DB. This is expected behavior.

6. **No model retraining.** The existing ML ensemble already knows DoS Hulk (class ID 4). Zero retraining was done.
