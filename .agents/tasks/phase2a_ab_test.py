#!/usr/bin/env python3
"""
Phase 2A A/B Test Runner
========================

Controlled experiment to test whether SYN/FIN flags are responsible for synthetic
DoS Hulk traffic being classified as PortScan.

Version A: Phase 1 generator (with SYN/FIN flags)
Version B: Phase 2A generator (without SYN/FIN flags)

Both versions run through the EXACT production pipeline:
  PCAP generation → PCAP replay → FlowAggregator → execute_flow_prediction
  → database persistence → alert generation

Results are saved to: .agents/tasks/phase2a_ab_test_results.json
"""

import os
import sys
import json
import time
import logging
from typing import Dict, Any, List, Optional

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.db import SessionLocal, init_db
from database.models import DBPrediction, DBAlert, DBFlow
from services.feature_extractor.pcap_replay import REPLAY_SERVICE
from services.demo.dos_hulk_demo import (
    generate_dos_hulk_pcap_phase1,
    generate_dos_hulk_pcap_phase2a
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("phase2a_ab_test")

# Paths
RESULTS_DIR = os.path.join(PROJECT_ROOT, ".agents", "tasks")
RESULTS_FILE = os.path.join(RESULTS_DIR, "phase2a_ab_test_results.json")

# Feature list path
FEATURE_LIST_PATH = os.path.join(PROJECT_ROOT, "models", "cicids2017", "feature_list.json")

# Key features to capture from the 77-feature vector
KEY_FEATURES = [
    "SYN Flag Count",
    "FIN Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Flow Duration",
    "Flow Packets/s",
    "Packet Length Variance",
    "Bwd Packet Length Std",
    "Idle Mean",
    "Fwd Seg Size Min",
    "Active Min",
    "Bwd Packet Length Mean",
    "Bwd IAT Min",
    "Packet Length Mean",
    "Subflow Fwd Packets"
]


class Phase2ATestRunner:
    """Orchestrates the Phase 2A A/B test."""

    def __init__(self):
        self.version_a_results = []  # Phase 1 flows (A1-A5)
        self.version_b_results = []  # Phase 2A flows (B1-B5)
        self.initialized = False
        self.db_flow_ids_before = set()
        self.db_pred_ids_before = set()
        self.db_alert_ids_before = set()

    def initialize(self):
        """Initialize database and load feature list."""
        try:
            init_db()
            self.initialized = True
            logger.info("Database initialized")
        except Exception as e:
            logger.error("Database initialization failed: %s", e)
            raise

    def snapshot_db_before(self):
        """Record current DB state before experiments."""
        try:
            db = SessionLocal()
            self.db_flow_ids_before = set(f.id for f in db.query(DBFlow).all())
            self.db_pred_ids_before = set(p.id for p in db.query(DBPrediction).all())
            self.db_alert_ids_before = set(a.id for a in db.query(DBAlert).all())
            db.close()
            logger.info(
                "DB snapshot taken: flows=%d predictions=%d alerts=%d",
                len(self.db_flow_ids_before),
                len(self.db_pred_ids_before),
                len(self.db_alert_ids_before)
            )
        except Exception as e:
            logger.error("DB snapshot failed: %s", e)

    def run_version_a(self, num_flows: int = 5) -> bool:
        """Generate and run Phase 1 (baseline) flows."""
        logger.info("=== VERSION A: Phase 1 (Baseline with SYN/FIN) ===")
        try:
            pcap_path = os.path.join(PROJECT_ROOT, "scratch", "phase1a_test_flows.pcap")
            logger.info("Generating %d Phase 1 flows → %s", num_flows, pcap_path)
            pcap_path = generate_dos_hulk_pcap_phase1(output_path=pcap_path, num_flows=num_flows)
            logger.info("Phase 1 PCAP generated: %s", pcap_path)

            # Run through replay service
            logger.info("Submitting to production replay pipeline...")
            self._run_replay(pcap_path, version="A")
            logger.info("VERSION A replay completed")
            return True
        except Exception as e:
            logger.error("VERSION A failed: %s", e, exc_info=True)
            return False

    def run_version_b(self, num_flows: int = 5) -> bool:
        """Generate and run Phase 2A (SYN/FIN removed) flows."""
        logger.info("=== VERSION B: Phase 2A (SYN/FIN Removed) ===")
        try:
            pcap_path = os.path.join(PROJECT_ROOT, "scratch", "phase2a_test_flows.pcap")
            logger.info("Generating %d Phase 2A flows → %s", num_flows, pcap_path)
            pcap_path = generate_dos_hulk_pcap_phase2a(output_path=pcap_path, num_flows=num_flows)
            logger.info("Phase 2A PCAP generated: %s", pcap_path)

            # Run through replay service
            logger.info("Submitting to production replay pipeline...")
            self._run_replay(pcap_path, version="B")
            logger.info("VERSION B replay completed")
            return True
        except Exception as e:
            logger.error("VERSION B failed: %s", e, exc_info=True)
            return False

    def _run_replay(self, pcap_path: str, version: str):
        """Run PCAP through the production replay pipeline."""
        # Import the callback lazily to avoid circular imports
        flow_callback = None
        try:
            from services.inference.app import handle_live_captured_flow as _flow_cb
            flow_callback = _flow_cb
            logger.info("Inference server callback loaded successfully")
        except ImportError as e:
            logger.warning("Could not import flow callback from running server: %s", e)
            logger.info("Attempting to use local inference instead...")
            # Fall back to local inference if server isn't running
            flow_callback = self._local_flow_callback

        # Start replay
        result = REPLAY_SERVICE.start_replay(
            pcap_path=pcap_path,
            on_flow_callback=flow_callback,
            packet_delay=0.0,  # Process as fast as possible
        )

        if result.get("status") != "success":
            raise RuntimeError(f"Replay start failed: {result.get('message')}")

        replay_id = result.get("replay_id")
        logger.info("Replay started: %s (ID: %s)", os.path.basename(pcap_path), replay_id)

        # Wait for replay to complete
        wait_limit = 60
        waited = 0.0
        while REPLAY_SERVICE.is_replaying and waited < wait_limit:
            time.sleep(0.5)
            waited += 0.5

        if REPLAY_SERVICE.is_replaying:
            REPLAY_SERVICE.stop_replay()
            logger.warning("Replay timed out after %d seconds", wait_limit)
        else:
            logger.info(
                "Replay completed. Packets: %d, Flows: %d",
                REPLAY_SERVICE.packet_count,
                REPLAY_SERVICE.flow_count
            )

        # Allow alert dedup to settle
        time.sleep(1.0)

        # Collect results from DB
        self._collect_results(version, replay_id)

    def _local_flow_callback(self, flow_dict: Dict[str, Any]):
        """Fallback callback to run inference locally without the server."""
        try:
            db = SessionLocal()
            from services.inference.app import execute_flow_prediction, FlowPredictRequest
            
            meta = flow_dict.get("metadata", {})
            req = FlowPredictRequest(
                features=flow_dict["features"],
                metadata=meta
            )
            res = execute_flow_prediction(req, db=db)
            logger.debug("Local inference completed for flow: %s -> %s",
                        meta.get("src_ip"), res.get("final_verdict", {}).get("predicted_label"))
            db.close()
        except Exception as e:
            logger.error("Local inference callback error: %s", e, exc_info=True)
            try:
                db.rollback()
                db.close()
            except:
                pass

    def _collect_results(self, version: str, replay_id: str):
        """Extract flow, prediction, and alert data for this version."""
        try:
            db = SessionLocal()

            # Get all flows/predictions/alerts created during this replay
            new_flows = db.query(DBFlow).filter(~DBFlow.id.in_(self.db_flow_ids_before)).all()
            new_preds = db.query(DBPrediction).filter(~DBPrediction.id.in_(self.db_pred_ids_before)).all()
            new_alerts = db.query(DBAlert).filter(~DBAlert.id.in_(self.db_alert_ids_before)).all()

            logger.info(
                "VERSION %s: %d new flows, %d new predictions, %d new alerts",
                version, len(new_flows), len(new_preds), len(new_alerts)
            )

            # Update tracking for next version
            if version == "A":
                self.db_flow_ids_before = set(f.id for f in db.query(DBFlow).all())
                self.db_pred_ids_before = set(p.id for p in db.query(DBPrediction).all())
                self.db_alert_ids_before = set(a.id for a in db.query(DBAlert).all())

            # Map flows to predictions for easy lookup
            flow_to_pred = {p.flow_id: p for p in new_preds}

            # Build result records
            for idx, flow in enumerate(new_flows, 1):
                flow_id_letter = f"{version}{idx}"
                pred = flow_to_pred.get(flow.id)
                alert = next((a for a in new_alerts if a.id == pred.id), None) if pred else None

                result_rec = {
                    "flow_id": flow_id_letter,
                    "db_flow_id": flow.id,
                    "db_pred_id": pred.id if pred else None,
                    "predicted_label": pred.predicted_label if pred else "ERROR",
                    "confidence": float(pred.confidence) if pred else 0.0,
                    "detection_method": pred.detection_method if pred else None,
                    "probabilities": pred.probabilities_json if pred else {},
                    "key_features": self._extract_key_features(flow.features_json if flow.features_json else {}),
                    "all_features": flow.features_json if flow.features_json else {},
                    "alert_generated": alert is not None,
                    "alert_id": alert.alert_id if alert else None,
                }

                if version == "A":
                    self.version_a_results.append(result_rec)
                else:
                    self.version_b_results.append(result_rec)

                logger.info(
                    "VERSION %s Flow %s: label=%s confidence=%.4f method=%s",
                    version, flow_id_letter, result_rec["predicted_label"],
                    result_rec["confidence"], result_rec["detection_method"]
                )

            db.close()
        except Exception as e:
            logger.error("Result collection failed for VERSION %s: %s", version, e, exc_info=True)

    def _extract_key_features(self, features_dict: Dict[str, float]) -> Dict[str, float]:
        """Extract the 15 key features from the full 77-feature vector."""
        result = {}
        for feature_name in KEY_FEATURES:
            result[feature_name] = features_dict.get(feature_name, 0.0)
        return result

    def compute_summary(self) -> Dict[str, Any]:
        """Compute summary statistics for the A/B test."""
        summary = {
            "version_a_dos_hulk_count": sum(
                1 for r in self.version_a_results if r["predicted_label"] == "DoS Hulk"
            ),
            "version_a_portscan_count": sum(
                1 for r in self.version_a_results if r["predicted_label"] == "PortScan"
            ),
            "version_a_other_count": sum(
                1 for r in self.version_a_results
                if r["predicted_label"] not in ["DoS Hulk", "PortScan"]
            ),
            "version_a_alerts": sum(1 for r in self.version_a_results if r["alert_generated"]),
            "version_b_dos_hulk_count": sum(
                1 for r in self.version_b_results if r["predicted_label"] == "DoS Hulk"
            ),
            "version_b_portscan_count": sum(
                1 for r in self.version_b_results if r["predicted_label"] == "PortScan"
            ),
            "version_b_other_count": sum(
                1 for r in self.version_b_results
                if r["predicted_label"] not in ["DoS Hulk", "PortScan"]
            ),
            "version_b_alerts": sum(1 for r in self.version_b_results if r["alert_generated"]),
        }

        # Hypothesis result determination
        if summary["version_b_portscan_count"] > 0:
            if summary["version_b_dos_hulk_count"] > summary["version_a_dos_hulk_count"]:
                summary["hypothesis_result"] = "PARTIAL"  # Some improvement
            else:
                summary["hypothesis_result"] = "REJECTED"  # Still PortScan
        else:
            summary["hypothesis_result"] = "VALIDATED"  # All or most became DoS Hulk

        return summary

    def save_results(self):
        """Save results to JSON file."""
        output = {
            "experiment": "Phase2A_SYN_FIN_Removal",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "version_a": self.version_a_results,
            "version_b": self.version_b_results,
            "summary": self.compute_summary(),
        }

        os.makedirs(RESULTS_DIR, exist_ok=True)
        with open(RESULTS_FILE, "w") as f:
            json.dump(output, f, indent=2)
        logger.info("Results saved to: %s", RESULTS_FILE)
        return output


def main():
    """Main test runner."""
    logger.info("=== Phase 2A A/B Test Starting ===")
    logger.info("Project root: %s", PROJECT_ROOT)

    runner = Phase2ATestRunner()

    try:
        # Initialize DB
        runner.initialize()
        runner.snapshot_db_before()

        # VERSION A: Phase 1 (with SYN/FIN)
        if not runner.run_version_a(num_flows=5):
            logger.error("VERSION A failed; stopping test")
            sys.exit(1)

        # Take snapshot before VERSION B
        runner.snapshot_db_before()

        # VERSION B: Phase 2A (without SYN/FIN)
        if not runner.run_version_b(num_flows=5):
            logger.error("VERSION B failed; stopping test")
            sys.exit(1)

        # Save results
        output = runner.save_results()

        # Log summary
        summary = output["summary"]
        logger.info("=== TEST SUMMARY ===")
        logger.info("VERSION A (Phase 1 with SYN/FIN):")
        logger.info("  DoS Hulk: %d / PortScan: %d / Other: %d / Alerts: %d",
                    summary["version_a_dos_hulk_count"],
                    summary["version_a_portscan_count"],
                    summary["version_a_other_count"],
                    summary["version_a_alerts"])
        logger.info("VERSION B (Phase 2A without SYN/FIN):")
        logger.info("  DoS Hulk: %d / PortScan: %d / Other: %d / Alerts: %d",
                    summary["version_b_dos_hulk_count"],
                    summary["version_b_portscan_count"],
                    summary["version_b_other_count"],
                    summary["version_b_alerts"])
        logger.info("Hypothesis Result: %s", summary["hypothesis_result"])
        logger.info("=== TEST COMPLETED ===")

    except Exception as e:
        logger.error("Test failed: %s", e, exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
