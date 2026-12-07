#!/usr/bin/env bash
set -euo pipefail

echo "==================================================================="
echo " [Codespaces Setup] Dang cai dat Checkov, PyYAML va Gitleaks..."
echo "==================================================================="

python3 -m pip install --upgrade pip --quiet
python3 -m pip install --quiet checkov pyyaml

if ! command -v gitleaks >/dev/null 2>&1; then
  ARCH="$(uname -m)"
  if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    GL_ARCH="arm64"
  else
    GL_ARCH="x64"
  fi
  GL_VER="8.21.2"
  GL_TAR="gitleaks_${GL_VER}_linux_${GL_ARCH}.tar.gz"
  curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GL_VER}/${GL_TAR}" -o "/tmp/${GL_TAR}"
  tar -xzf "/tmp/${GL_TAR}" -C /tmp gitleaks
  sudo mv /tmp/gitleaks /usr/local/bin/gitleaks
  sudo chmod +x /usr/local/bin/gitleaks
  rm -f "/tmp/${GL_TAR}"
fi

chmod +x scan_folder.sh scripts/aggregate_reports.sh scripts/demo_codespaces.sh 2>/dev/null || true

echo ""
echo "[OK] Hoan tat cai dat moi truong!"
echo " - Checkov : $(checkov --version 2>/dev/null | head -n 1 || echo 'ready')"
echo " - Gitleaks: $(gitleaks version 2>/dev/null || echo 'ready')"
echo ""
echo "De chay demo ngay voi AI (mien phi qua Gemini API hoac Groq):"
echo "  1. Tao API key tai https://aistudio.google.com/apikey -> export GEMINI_API_KEY=\"AIza...\""
echo "  2. Chay lenh: bash scripts/demo_codespaces.sh"
