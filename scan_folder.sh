#!/usr/bin/env bash
# Lê Thanh Hoàng Phúc: Tích hợp đồng bộ Checkov, Gitleaks và lõi pipeline.py (Linux)
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Cach dung: bash scan_folder.sh <duong_dan_thu_muc> [MA_DO_AN] [auto|gemini|none]"
  exit 1
fi

TARGET_DIR="$1"
if [ ! -d "$TARGET_DIR" ]; then
  echo "[LOI] Khong tim thay thu muc: $TARGET_DIR"
  exit 1
fi
TARGET_REALPATH="$(realpath "$TARGET_DIR")"
REPO_ID="${2:-$(basename "$TARGET_REALPATH")}"
LLM_PROVIDER="${3:-auto}"

mkdir -p reports/raw reports/repos

echo "==================================================================="
echo " [1/3] Dang quet Checkov tren: $TARGET_DIR"
echo "==================================================================="
checkov -d "$TARGET_DIR" --skip-download --enable-secret-scan-all-files --skip-path node_modules --skip-path .git --skip-path .venv --skip-path venv --skip-path __pycache__ --skip-path dist --skip-path build --skip-path .terraform --skip-path target --quiet --output json --soft-fail > reports/raw/checkov_before.json

echo "==================================================================="
echo " [2/3] Dang quet Gitleaks tren: $TARGET_DIR"
echo "==================================================================="
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source="$TARGET_DIR" --no-git --report-format=json --report-path=reports/raw/gitleaks_before.json --exit-code=0
else
  echo "[]" > reports/raw/gitleaks_before.json
  echo "[CANH BAO] Chua cai Gitleaks, chi su dung Checkov + ExtendedAppScanner."
fi

echo "==================================================================="
echo " [3/3] Chuan hoa, An danh, Sinh goi y LLM ($LLM_PROVIDER) & Xuat bao cao"
echo "==================================================================="
python3 scripts/pipeline.py   --mode scan   --repo-id "$REPO_ID"   --source-dir "$TARGET_DIR"   --strip-before-prefix "$TARGET_DIR"   --strip-before-prefix "$TARGET_REALPATH"   --checkov-before reports/raw/checkov_before.json   --gitleaks-before reports/raw/gitleaks_before.json   --llm-provider "$LLM_PROVIDER"   --max-llm-calls 20   --out-json "reports/repos/${REPO_ID}.json"   --out-md "reports/SUMMARY_REPORT.md"

cp "reports/repos/${REPO_ID}.json" reports/normalized_remediation_report.json
echo "[OK] Xem bao cao tai: reports/SUMMARY_REPORT.md"
