#!/usr/bin/env bash
set -euo pipefail

VULN_DIR="labs/student-demo-vulnerable"
SEC_DIR="labs/student-demo-secure"
LLM_PROVIDER="${LLM_PROVIDER:-auto}"
LLM_MODEL="${GITHUB_MODELS_MODEL:-openai/gpt-4o-mini}"

mkdir -p reports/raw reports/repos

echo "==================================================================="
echo " DEMO ĐỀ TÀI: Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục"
echo "==================================================================="
if [ -n "${GH_MODELS_TOKEN:-}" ]; then
  echo " - LLM Token : GH_MODELS_TOKEN (GitHub Models API - $LLM_MODEL)"
elif [ -n "${GITHUB_TOKEN:-}" ]; then
  echo " - LLM Token : GITHUB_TOKEN (Luu y: tren Codespaces can PAT quyen models:read)"
else
  echo " - LLM Token : CHUA THIET LAP (se chay che do quet tinh; dat export GH_MODELS_TOKEN=... de goi AI)"
fi
echo ""

echo "=== [1/4] Quet tinh + Sinh goi y khac phuc tren bo lab loi ($VULN_DIR) ==="
checkov -d "$VULN_DIR" --skip-download --enable-secret-scan-all-files --quiet --output json --soft-fail > reports/raw/checkov_before.json
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source="$VULN_DIR" --no-git --report-format=json --report-path=reports/raw/gitleaks_before.json --exit-code=0
else
  echo "[]" > reports/raw/gitleaks_before.json
fi

python3 scripts/pipeline.py   --mode scan   --repo-id "LAB_VULN_01"   --source-dir "$VULN_DIR"   --strip-before-prefix "$VULN_DIR"   --checkov-before reports/raw/checkov_before.json   --gitleaks-before reports/raw/gitleaks_before.json   --llm-provider "$LLM_PROVIDER"   --llm-model "$LLM_MODEL"   --max-llm-calls 12   --out-json reports/repos/LAB_VULN_01.json   --out-md reports/SUMMARY_REPORT.md

echo ""
echo "=== [2/4] Doi chieu kiem chung voi ban tham chieu da gia co ($SEC_DIR) ==="
checkov -d "$SEC_DIR" --skip-download --enable-secret-scan-all-files --quiet --output json --soft-fail > reports/raw/checkov_after.json
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source="$SEC_DIR" --no-git --report-format=json --report-path=reports/raw/gitleaks_after.json --exit-code=0
else
  echo "[]" > reports/raw/gitleaks_after.json
fi

python3 scripts/pipeline.py   --mode verify   --repo-id "LAB_VERIFY_REF"   --source-dir "$VULN_DIR"   --after-dir "$SEC_DIR"   --strip-before-prefix "$VULN_DIR"   --strip-after-prefix "$SEC_DIR"   --checkov-before reports/raw/checkov_before.json   --gitleaks-before reports/raw/gitleaks_before.json   --checkov-after reports/raw/checkov_after.json   --gitleaks-after reports/raw/gitleaks_after.json   --llm-provider none   --out-json reports/lab_verify_ref.json   --out-md reports/LAB_VERIFY_REPORT.md

echo ""
echo "=== [3/4] Tu dong va ban sao co lap bang LLM & Quet lai kiem chung (RQ2/RQ3) ==="
python3 scripts/llm_remediate_and_verify.py   --source "$VULN_DIR"   --out-workspace reports/llm_patched_preview   --repo-id "LAB_LLM_AUTO"   --llm-provider "$LLM_PROVIDER"   --model "$LLM_MODEL"   --out-json reports/llm_verification_report.json   --out-md reports/LLM_VERIFICATION_REPORT.md

echo ""
echo "=== [4/4] Tong hop thong ke nhieu do an (RQ1) ==="
python3 scripts/pipeline.py   --mode aggregate   --aggregate-dir reports/repos   --out-json reports/aggregate_report.json   --out-md reports/AGGREGATE_SUMMARY.md

echo ""
echo "==================================================================="
echo " [HOAN TAT DEMO] Mo cac bao cao sau bang Markdown Preview (Ctrl+Shift+V):"
echo "   1. reports/SUMMARY_REPORT.md           (Quet tinh + Goi y GitHub Models)"
echo "   2. reports/LAB_VERIFY_REPORT.md        (Doi chieu Vulnerable vs Secure)"
echo "   3. reports/LLM_VERIFICATION_REPORT.md  (LLM tu va ban sao & Ty le vuot quet lai)"
echo "   4. reports/AGGREGATE_SUMMARY.md        (Bang tong hop thong ke)"
echo "   5. reports/llm_patched_preview/        (Ma nguon sau khi AI de xuat va)"
echo "==================================================================="
