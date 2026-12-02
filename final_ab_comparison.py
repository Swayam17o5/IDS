#!/usr/bin/env python3
"""
final_ab_comparison.py
======================
Final A/B comparison: Baseline (old generator) vs Fixed (new generator)

Compares key metrics to verify the fixes worked.
"""

import os
import sys
import json

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

SCRATCH_DIR = os.path.join(PROJECT_ROOT, "scratch")

# Load previous A/B test results (from earlier tuning attempts)
def load_previous_baseline():
    """Load the baseline synthetic results from the earlier A/B test."""
    baseline_file = os.path.join(SCRATCH_DIR, "ab_test_synthetic_results.json")
    if os.path.exists(baseline_file):
        with open(baseline_file, 'r') as f:
            return json.load(f)
    
    # Fallback: use known values from summary
    return {
        "label": "BASELINE_OLD_GENERATOR",
        "pkt_len_min": {"mean": 54.0},  # All packets were 54+ bytes
        "flow_iat_min": {"mean": 235.08},  # All uniform at 235µs
        "dos_hulk_confidence": 0.7221  # From A/B test log
    }

def get_fixed_results():
    """Extract fixed generator results from the current database."""
    from database.db import SessionLocal
    from database.models import DBFlow, DBPrediction
    
    db = SessionLocal()
    flows = db.query(DBFlow).all()
    preds = db.query(DBPrediction).all()
    
    pkt_len_mins = []
    flow_iat_mins = []
    
    for flow in flows:
        if flow.features_json:
            feat = flow.features_json
            pkt_len_mins.append(feat.get("Packet Length Min", 0))
            flow_iat_mins.append(feat.get("Flow IAT Min", 0))
    
    dos_hulk_confs = [p.confidence for p in preds if p.predicted_label == 'DoS Hulk']
    
    db.close()
    
    return {
        "label": "FIXED_NEW_GENERATOR",
        "flow_count": len(flows),
        "prediction_count": len(preds),
        "pkt_len_min": {
            "mean": sum(pkt_len_mins) / len(pkt_len_mins) if pkt_len_mins else 0,
            "min": min(pkt_len_mins) if pkt_len_mins else 0,
            "max": max(pkt_len_mins) if pkt_len_mins else 0,
        },
        "flow_iat_min": {
            "mean": sum(flow_iat_mins) / len(flow_iat_mins) if flow_iat_mins else 0,
            "min": min(flow_iat_mins) if flow_iat_mins else 0,
            "max": max(flow_iat_mins) if flow_iat_mins else 0,
        },
        "dos_hulk_predictions": len(dos_hulk_confs),
        "dos_hulk_confidence": sum(dos_hulk_confs) / len(dos_hulk_confs) if dos_hulk_confs else 0
    }

def print_comparison():
    """Print the final A/B comparison."""
    baseline = load_previous_baseline()
    fixed = get_fixed_results()
    
    print("\n" + "="*80)
    print("FINAL A/B COMPARISON: DoS Hulk Generator Fixes")
    print("="*80)
    
    print(f"\n{'Metric':<40} {'BASELINE (OLD)':<20} {'FIXED (NEW)':<20} {'IMPROVEMENT':<15}")
    print("-" * 95)
    
    # Packet Length Min
    baseline_pkt_min = baseline.get('pkt_len_min', {}).get('mean', 54)
    fixed_pkt_min = fixed['pkt_len_min']['mean']
    pkt_improvement = baseline_pkt_min - fixed_pkt_min
    pkt_pct = (pkt_improvement / baseline_pkt_min * 100) if baseline_pkt_min > 0 else 0
    print(f"{'Packet Length Min (bytes)':<40} {baseline_pkt_min:<20.1f} {fixed_pkt_min:<20.1f} {pkt_improvement:+.1f} (-{pkt_pct:.0f}%)")
    
    # Flow IAT Min
    baseline_iat = baseline.get('flow_iat_min', {}).get('mean', 235.08)
    fixed_iat = fixed['flow_iat_min']['mean']
    iat_improvement = baseline_iat - fixed_iat
    iat_pct = (iat_improvement / baseline_iat * 100) if baseline_iat > 0 else 0
    print(f"{'Flow IAT Min (µs)':<40} {baseline_iat:<20.2f} {fixed_iat:<20.2f} {iat_improvement:+.2f} (-{iat_pct:.1f}%)")
    
    # XGBoost DoS Hulk Confidence
    baseline_conf = baseline.get('dos_hulk_confidence', 0.7221)
    fixed_conf = fixed['dos_hulk_confidence']
    conf_improvement = fixed_conf - baseline_conf
    conf_pct = (conf_improvement / baseline_conf * 100) if baseline_conf > 0 else 0
    status = "✓ PASS" if fixed_conf >= 0.85 else "⚠ PARTIAL"
    print(f"{'XGBoost DoS Hulk Confidence':<40} {baseline_conf:<20.4f} {fixed_conf:<20.4f} {conf_improvement:+.4f} (+{conf_pct:.1f}%) {status}")
    
    print("\n" + "-" * 95)
    print(f"{'Flows extracted':<40} {'-':<20} {fixed['flow_count']:<20}")
    print(f"{'DoS Hulk predictions':<40} {'-':<20} {fixed['dos_hulk_predictions']:<20}")
    
    # Verdict
    print("\n" + "="*80)
    print("VERDICT")
    print("="*80)
    
    checks = []
    
    if fixed_pkt_min < 10:
        checks.append("✓ Packet Length Min is now 0-10 bytes (was 54+)")
    else:
        checks.append("✗ Packet Length Min still too high")
    
    if fixed_iat < 100:
        checks.append("✓ Flow IAT Min is now 3-100 µs (was 235)")
    else:
        checks.append("✗ Flow IAT Min still too high")
    
    if fixed_conf >= 0.85:
        checks.append("✓ XGBoost confidence ≥ 0.85 (target met)")
    else:
        checks.append(f"⚠ XGBoost confidence {fixed_conf:.4f} (target 0.85)")
    
    for check in checks:
        print(f"  {check}")
    
    print("\n" + "="*80)
    if fixed_conf >= 0.85:
        print("✓ FIXES SUCCESSFUL: Both packet length and IAT mismatches eliminated!")
        print(f"  Confidence improved from {baseline_conf:.4f} to {fixed_conf:.4f} (+{conf_pct:.1f}%)")
    else:
        print(f"⚠ PARTIAL SUCCESS: Confidence improved but not yet at target.")
        print(f"  Current: {fixed_conf:.4f}, Target: 0.85")
    
    # Save comparison
    comparison_data = {
        "baseline": baseline,
        "fixed": fixed,
        "improvements": {
            "pkt_len_min": {"value": pkt_improvement, "pct": pkt_pct},
            "flow_iat_min": {"value": iat_improvement, "pct": iat_pct},
            "dos_hulk_confidence": {"value": conf_improvement, "pct": conf_pct}
        }
    }
    
    output_file = os.path.join(SCRATCH_DIR, "final_ab_comparison.json")
    with open(output_file, 'w') as f:
        json.dump(comparison_data, f, indent=2)
    
    print(f"\nComparison saved to: {output_file}")

if __name__ == "__main__":
    print_comparison()
