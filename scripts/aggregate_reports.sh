#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports/repos
python3 scripts/pipeline.py   --mode aggregate   --aggregate-dir reports/repos   --out-json reports/aggregate_report.json   --out-md reports/AGGREGATE_SUMMARY.md
echo "[OK] Xem bao cao tong hop tai: reports/AGGREGATE_SUMMARY.md"
