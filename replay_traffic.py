#!/usr/bin/env python
"""
AegisNIDS CLI Traffic Flow Replayer
===================================

Streams genuine CICIDS2017 flow rows to the AegisNIDS backend
(POST /api/ingest-flow) so that non-PortScan attacks (DDoS, DoS GoldenEye,
DoS Hulk, DoS Slowhttptest, DoS slowloris, Heartbleed, SSH-Patator, Bot)
can be triggered from a terminal instead of the dashboard UI.

The ground-truth `Label` column is stripped from the payload BEFORE the
HTTP request — the backend never sees it — and is only printed after the
model's prediction comes back, so every replay is a live, unscripted
detection test of the trained ML ensemble.

Usage examples:
    python replay_traffic.py --list
    python replay_traffic.py --attack hulk --count 3 --delay 2
    python replay_traffic.py --attack ddos
    python replay_traffic.py --blind --count 3 --delay 2
"""

import argparse
import glob
import os
import random
import sys
import time
from typing import Dict, List, Optional, Tuple

import pandas as pd
import requests

# ─── Configuration ──────────────────────────────────────────────────────────

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))

# Known CICIDS2017 day-CSV filenames (canonical capitalization). Files are
# discovered case-insensitively, in the project root and one level of
# subfolders (e.g. data/), so downloads with different naming still work.
CSV_CANDIDATES = [
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
]

FEATURE_COUNT = 78               # 78 raw CSV feature columns (excl. Label) -> 77 canonical
TIMEOUT_SECONDS = 30

# Synthetic source IPs per attack family (used for the flow metadata only —
# the model never sees them). Varying the host octet avoids alert dedup.
ATTACK_SOURCE_SUBNETS = {
    "ddos": 10,
    "dos": 30,
    "heartbleed": 20,
    "ssh-patator": 60,
    "ftp-patator": 61,
    "bot": 70,
    "brute": 80,
    "xss": 81,
    "sql": 82,
    "infiltration": 90,
    "portscan": 99,
}

# Caches (per process):
#   _label_counts_cache: path -> pd.Series of label value counts (label-only read)
#   _full_csv_cache:     path -> full DataFrame (only loaded for the CSV(s) actually needed)
_label_counts_cache: Dict[str, pd.Series] = {}
_full_csv_cache: Dict[str, pd.DataFrame] = {}


# ─── CSV discovery ──────────────────────────────────────────────────────────

def discover_csv_paths() -> List[str]:
    """
    Find CICIDS2017 CSV files case-insensitively in the project root and one
    level of subfolders. Root copies win over subfolder copies.
    """
    pattern_dirs = [PROJECT_ROOT] + [
        d for d in glob.glob(os.path.join(PROJECT_ROOT, "*"))
        if os.path.isdir(d) and not d.endswith("__pycache__")
    ]
    found: Dict[str, str] = {}  # lowercase name -> path
    for d in pattern_dirs:
        for path in glob.glob(os.path.join(d, "*.csv")) + glob.glob(os.path.join(d, "*.CSV")):
            name = os.path.basename(path)
            key = name.lower()
            if ("iscx" in key) or (key in [c.lower() for c in CSV_CANDIDATES]):
                # Prefer shallower (root) paths
                if key not in found or os.path.dirname(path) == PROJECT_ROOT:
                    found[key] = path
    # Sort in the canonical candidate order for stable output
    order = [c.lower() for c in CSV_CANDIDATES]
    paths = sorted(found.values(), key=lambda p: (
        order.index(os.path.basename(p).lower())
        if os.path.basename(p).lower() in order else len(order),
        p,
    ))
    return paths


def csv_display_name(path: str) -> str:
    """Filename (or subfolder\\filename) shown to the user."""
    rel = os.path.relpath(path, PROJECT_ROOT)
    return rel if rel.startswith("..") else rel


# ─── CSV loading (memory-safe, two tiers) ────────────────────────────────────

def label_counts(path: str) -> pd.Series:
    """Cheap single-column read of the Label column (value counts, stripped)."""
    if path not in _label_counts_cache:
        # Column is ' Label' in official files; fall back to 'Label'
        try:
            series = pd.read_csv(path, usecols=[" Label"], low_memory=False)[" Label"]
        except ValueError:
            series = pd.read_csv(path, usecols=["Label"], low_memory=False)["Label"]
        series = series.astype(str).str.strip()
        counts = series.value_counts()
        _label_counts_cache[path] = counts
    return _label_counts_cache[path]


def load_full_csv(path: str) -> pd.DataFrame:
    """Full 79-column load. Only called for the CSV actually containing the selected rows."""
    if path not in _full_csv_cache:
        df = pd.read_csv(path, low_memory=False)
        df.columns = [c.strip() for c in df.columns]  # normalize ' Label' -> 'Label'
        _full_csv_cache[path] = df
    return _full_csv_cache[path]


def unique_labels() -> List[Tuple[str, str, int]]:
    """All unique labels across discovered CSVs: (label, display_name, row_count). No full loads."""
    rows = []
    for path in discover_csv_paths():
        for label, count in label_counts(path).items():
            rows.append((str(label), csv_display_name(path), int(count)))
    rows.sort(key=lambda r: (r[0] != "BENIGN", r[0]))
    return rows


# ─── Row selection ───────────────────────────────────────────────────────────

def select_rows(attack: str, count: int) -> List[Tuple[pd.Series, str, str]]:
    """Select `count` rows matching the (partial, case-insensitive) attack name."""
    needle = attack.strip().lower()

    # Cheap label-only scan to find which CSV(s) contain the attack
    matching_csvs = []
    for path in discover_csv_paths():
        labels = label_counts(path)
        if any(needle in str(lbl).lower() for lbl in labels.index if str(lbl).lower() != "benign"):
            matching_csvs.append(path)

    candidates: List[Tuple[str, int]] = []
    for path in matching_csvs:
        df = load_full_csv(path)  # full load only for matching CSV(s)
        mask = df["Label"].astype(str).str.strip().str.lower().str.contains(needle, regex=False)
        for idx in df.index[mask]:
            candidates.append((path, int(idx)))

    if not candidates:
        available = sorted({r[0] for r in unique_labels()})
        print(f"[ERROR] No CSV rows match '{attack}'.")
        print(f"        Labels available on this machine: {', '.join(available)}")
        sys.exit(1)

    if len(candidates) < count:
        print(f"[WARN ] Only {len(candidates)} rows of '{attack}' available (requested {count}).")

    chosen = random.sample(candidates, min(count, len(candidates)))
    result = []
    for path, idx in chosen:
        df = load_full_csv(path)
        result.append((df.iloc[idx], csv_display_name(path), str(df.iloc[idx]["Label"]).strip()))
    return result


def select_blind_rows(count: int) -> List[Tuple[pd.Series, str, str]]:
    """Select `count` random ATTACK rows (never BENIGN) from ANY discovered CSV."""
    # Weight each CSV by its attack-row count (label-only scan, no full loads)
    attack_weights: Dict[str, int] = {}
    for path in discover_csv_paths():
        counts = label_counts(path)
        n_attack = int(sum(c for lbl, c in counts.items() if str(lbl).lower() != "benign"))
        if n_attack > 0:
            attack_weights[path] = n_attack

    if not attack_weights:
        print("[ERROR] No attack rows found in available CSVs.")
        sys.exit(1)

    paths = list(attack_weights)
    weights = [attack_weights[p] for p in paths]
    chosen_paths = random.choices(paths, weights=weights, k=count)

    # Full-load only the distinct chosen CSV(s)
    per_path_indices: Dict[str, List[int]] = {}
    for path in dict.fromkeys(chosen_paths):  # unique, ordered
        df = load_full_csv(path)
        mask = df["Label"].astype(str).str.strip().str.lower() != "benign"
        per_path_indices[path] = list(df.index[mask])

    result = []
    for path in chosen_paths:
        idx = random.choice(per_path_indices[path])
        df = load_full_csv(path)
        result.append((df.iloc[idx], csv_display_name(path), str(df.iloc[idx]["Label"]).strip()))
    return result


# ─── Payload construction ────────────────────────────────────────────────────

def row_to_payload(row: pd.Series, csv_filename: str, seq: int) -> Tuple[dict, str]:
    """Build the JSON payload for one flow. Returns (payload, true_label)."""
    true_label = str(row["Label"]).strip()

    features: Dict[str, float] = {}
    for col, value in row.items():
        if col == "Label":
            continue  # ground truth stripped — never sent
        try:
            v = float(value)
            if v != v or v in (float("inf"), float("-inf")):  # NaN / Inf guard
                v = 0.0
        except (TypeError, ValueError):
            v = 0.0
        features[col] = v

    if len(features) < FEATURE_COUNT - 1:
        raise ValueError(
            f"Row has only {len(features)} feature columns; expected ~{FEATURE_COUNT} "
            f"(check CSV format of {csv_filename})"
        )

    label_key = true_label.lower()
    subnet = 50
    for key, sub in ATTACK_SOURCE_SUBNETS.items():
        if key in label_key:
            subnet = sub
            break
    source_ip = f"192.168.{subnet}.{20 + (seq % 200)}"

    dest_port = int(features.get("Destination Port", 0) or 0)

    payload = {
        "features": features,
        "source": "cli_replayer",
        "source_ip": source_ip,
        "dest_ip": "10.0.0.1",
        "dest_port": dest_port,
        "source_port": 40000 + (seq * 7) % 20000,
    }
    return payload, true_label


# ─── HTTP transport ──────────────────────────────────────────────────────────

def send_flow(url: str, payload: dict) -> dict:
    resp = requests.post(url, json=payload, timeout=TIMEOUT_SECONDS)
    resp.raise_for_status()
    return resp.json()


# ─── Output formatting ───────────────────────────────────────────────────────

def print_verdict(result: dict, true_label: str):
    predicted = result.get("predicted_class", "Unknown")
    confidence = float(result.get("confidence", 0.0)) * 100.0
    latency = float(result.get("latency_ms", 0.0))
    alert = "yes" if result.get("alert_generated") else "no"

    print(f"    Model Prediction : {predicted} ({confidence:.2f}%) | Latency: {latency:.1f}ms | Alert: {alert}")
    print(f"    Ground Truth     : {true_label}")
    match = predicted.strip().lower() == true_label.strip().lower()
    print(f"    Verification     : {'MATCH' if match else 'MISMATCH'}")


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="AegisNIDS CLI Traffic Flow Replayer — streams unlabeled CICIDS2017 "
                    "flows to the live detection pipeline.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--attack", type=str, default=None,
                        help="Case-insensitive partial match on the CSV Label column "
                             "(e.g. ddos, goldeneye, hulk, slowhttptest, slowloris, heartbleed, ssh-patator, bot)")
    parser.add_argument("--blind", action="store_true",
                        help="Replay a random attack flow WITHOUT revealing the label before sending "
                             "(anti-hardcoding proof)")
    parser.add_argument("--count", type=int, default=1,
                        help="Number of flows to send")
    parser.add_argument("--delay", type=float, default=1.5,
                        help="Delay in seconds between flows when count > 1")
    parser.add_argument("--list", action="store_true",
                        help="List all unique attack labels available in the CSVs and exit")
    parser.add_argument("--url", type=str, default="http://127.0.0.1:8000/api/ingest-flow",
                        help="Backend ingestion endpoint URL")
    args = parser.parse_args()

    # --list
    if args.list:
        labels = unique_labels()
        if not labels:
            print("[ERROR] No CICIDS2017 CSV files found in (or one level below) the project root.")
            print("        Expected one of: " + ", ".join(CSV_CANDIDATES))
            sys.exit(1)
        print("=" * 76)
        print(" CICIDS2017 labels available on this machine")
        print("=" * 76)
        for label, fname, count in labels:
            marker = " " if label == "BENIGN" else "*"
            print(f" {marker} {label:<30} {count:>8} rows   ({fname})")
        print("=" * 76)
        print(" (* = attack class — usable with --attack <name>)")
        return

    # Validate CSV availability
    if not discover_csv_paths():
        print("[ERROR] No CICIDS2017 CSV files found in (or one level below) the project root.")
        print("        Expected one of: " + ", ".join(CSV_CANDIDATES))
        sys.exit(1)

    if not args.blind and not args.attack:
        parser.error("Either --attack <name> or --blind is required (or use --list).")

    # Verify backend is reachable before starting
    base_url = "/".join(args.url.split("/")[:3])  # scheme://host:port
    try:
        r = requests.get(f"{base_url}/health", timeout=5)
        r.raise_for_status()
    except requests.RequestException:
        print("[ERROR] Cannot reach the AegisNIDS backend.")
        print(f"        Tried: {base_url}/health")
        print("        Start it first:  python run_server.py   (then open http://127.0.0.1:8000)")
        sys.exit(2)

    # Row selection
    t_sel = time.perf_counter()
    if args.blind:
        rows = select_blind_rows(args.count)
        print("[MODE] BLIND — a random attack flow was chosen; its label is hidden until the model answers.")
    else:
        rows = select_rows(args.attack, args.count)
        print(f"[MODE] ATTACK='{args.attack}' — {len(rows)} flow(s) selected from available CSVs.")
    print(f"[CSV ] Source files: {', '.join(sorted({f for _, f, _ in rows}))}"
          f"   (selection took {time.perf_counter() - t_sel:.1f}s)")
    print()

    matches = 0
    for i, (row, fname, true_label) in enumerate(rows):
        payload, tl = row_to_payload(row, fname, i)
        print(f"[SEND] Streaming unlabeled 77-feature flow to AegisNIDS backend...  (flow {i + 1}/{len(rows)})")
        try:
            result = send_flow(args.url, payload)
        except requests.ConnectionError:
            print("    [ERROR] Connection refused — is the FastAPI backend running on "
                  f"{base_url}? (start with: python run_server.py)")
            sys.exit(2)
        except requests.Timeout:
            print("    [ERROR] Backend timed out after "
                  f"{TIMEOUT_SECONDS}s. Check server logs.")
            sys.exit(3)
        except requests.HTTPError as e:
            print(f"    [ERROR] Backend returned HTTP {e.response.status_code}: "
                  f"{e.response.text[:200]}")
            sys.exit(4)

        print_verdict(result, tl)
        pred = result.get("predicted_class", "Unknown")
        if pred.strip().lower() == tl.strip().lower():
            matches += 1
        print()

        if i < len(rows) - 1:
            time.sleep(args.delay)

    print("=" * 76)
    print(f" Replay finished: {matches}/{len(rows)} predictions matched the hidden ground truth.")
    print(" The AegisNIDS dashboard (WebSocket) has updated live — zero clicks required.")
    print("=" * 76)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[ABORT] Interrupted by user.")
        sys.exit(130)
