@echo off
chcp 65001 >nul
setlocal

set "ROOT_DIR=%~dp0.."
cd /d "%ROOT_DIR%"

set "VULN_DIR=labs\student-demo-vulnerable"
set "SEC_DIR=labs\student-demo-secure"
if "%LLM_PROVIDER%"=="" set "LLM_PROVIDER=auto"
if "%LLM_MODEL%"=="" set "LLM_MODEL=auto"

set "PY_CMD=python"
if exist "%ROOT_DIR%\.venv\Scripts\python.exe" set "PY_CMD=%ROOT_DIR%\.venv\Scripts\python.exe"

set "GITLEAKS_CMD="
where gitleaks >nul 2>nul && set "GITLEAKS_CMD=gitleaks"
if "%GITLEAKS_CMD%"=="" if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\gitleaks.exe" set "GITLEAKS_CMD=%LOCALAPPDATA%\Microsoft\WinGet\Links\gitleaks.exe"
if "%GITLEAKS_CMD%"=="" for /f "delims=" %%G in ('dir /b /s "%LOCALAPPDATA%\Microsoft\WinGet\Packages\gitleaks.exe" 2^>nul') do set "GITLEAKS_CMD=%%G"

if not exist "reports\raw" mkdir "reports\raw"
if not exist "reports\repos" mkdir "reports\repos"

echo ===================================================================
echo  DEMO ĐỀ TÀI: Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục
echo ===================================================================
if not "%GEMINI_API_KEY%"=="" (
    echo  - LLM Key   : GEMINI_API_KEY ^(Google Gemini API - %LLM_MODEL%^)
) else if not "%GOOGLE_API_KEY%"=="" (
    echo  - LLM Key   : GOOGLE_API_KEY ^(Google Gemini API - %LLM_MODEL%^)
) else if not "%GROQ_API_KEY%"=="" (
    echo  - LLM Key   : GROQ_API_KEY ^(Groq API - %LLM_MODEL%^)
) else if not "%OPENROUTER_API_KEY%"=="" (
    echo  - LLM Key   : OPENROUTER_API_KEY ^(OpenRouter API - %LLM_MODEL%^)
) else if not "%OPENAI_API_KEY%"=="" (
    echo  - LLM Key   : OPENAI_API_KEY ^(OpenAI API - %LLM_MODEL%^)
) else if not "%GH_MODELS_TOKEN%"=="" (
    echo  - LLM Key   : GH_MODELS_TOKEN ^(Luu y: GitHub Models da ngung; nen dung GEMINI_API_KEY hoac GROQ_API_KEY^)
) else (
    echo  - LLM Key   : CHUA THIET LAP ^(chay che do quet tinh; dat $env:GEMINI_API_KEY=... de goi AI^)
)
echo.

echo === [1/4] Quet tinh + Sinh goi y khac phuc tren bo lab loi ^(%VULN_DIR%^) ===
pushd "%VULN_DIR%"
"%PY_CMD%" -m checkov.main -d . --skip-download --enable-secret-scan-all-files --quiet --output json --soft-fail > "%ROOT_DIR%\reports\raw\checkov_before.json"
popd
if not "%GITLEAKS_CMD%"=="" (
    "%GITLEAKS_CMD%" detect --source="%VULN_DIR%" --no-git --report-format=json --report-path=reports\raw\gitleaks_before.json --exit-code=0
) else (
    echo []> reports\raw\gitleaks_before.json
)

"%PY_CMD%" scripts\pipeline.py --mode scan --repo-id "LAB_VULN_01" --source-dir "%VULN_DIR%" --strip-before-prefix "%VULN_DIR%" --checkov-before reports\raw\checkov_before.json --gitleaks-before reports\raw\gitleaks_before.json --llm-provider "%LLM_PROVIDER%" --llm-model "%LLM_MODEL%" --max-llm-calls 12 --out-json reports\repos\LAB_VULN_01.json --out-md reports\SUMMARY_REPORT.md

echo.
echo === [2/4] Doi chieu kiem chung voi ban tham chieu da gia co ^(%SEC_DIR%^) ===
pushd "%SEC_DIR%"
"%PY_CMD%" -m checkov.main -d . --skip-download --enable-secret-scan-all-files --quiet --output json --soft-fail > "%ROOT_DIR%\reports\raw\checkov_after.json"
popd
if not "%GITLEAKS_CMD%"=="" (
    "%GITLEAKS_CMD%" detect --source="%SEC_DIR%" --no-git --report-format=json --report-path=reports\raw\gitleaks_after.json --exit-code=0
) else (
    echo []> reports\raw\gitleaks_after.json
)

"%PY_CMD%" scripts\pipeline.py --mode verify --repo-id "LAB_VERIFY_REF" --source-dir "%VULN_DIR%" --after-dir "%SEC_DIR%" --strip-before-prefix "%VULN_DIR%" --strip-after-prefix "%SEC_DIR%" --checkov-before reports\raw\checkov_before.json --gitleaks-before reports\raw\gitleaks_before.json --checkov-after reports\raw\checkov_after.json --gitleaks-after reports\raw\gitleaks_after.json --llm-provider none --out-json reports\lab_verify_ref.json --out-md reports\LAB_VERIFY_REPORT.md

echo.
echo === [3/4] Tu dong va ban sao co lap bang LLM ^& Quet lai kiem chung ===
"%PY_CMD%" scripts\llm_remediate_and_verify.py --source "%VULN_DIR%" --out-workspace reports\llm_patched_preview --repo-id "LAB_LLM_AUTO" --llm-provider "%LLM_PROVIDER%" --model "%LLM_MODEL%" --out-json reports\llm_verification_report.json --out-md reports\LLM_VERIFICATION_REPORT.md

echo.
echo === [4/4] Tong hop thong ke nhieu do an ===
"%PY_CMD%" scripts\pipeline.py --mode aggregate --aggregate-dir reports\repos --out-json reports\aggregate_report.json --out-md reports\AGGREGATE_SUMMARY.md

echo.
echo ===================================================================
echo  [HOAN TAT DEMO] Mo cac bao cao sau trong VS Code:
echo    1. reports\SUMMARY_REPORT.md           ^(Quet tinh + Goi y GitHub Models^)
echo    2. reports\LAB_VERIFY_REPORT.md        ^(Doi chieu Vulnerable vs Secure^)
echo    3. reports\LLM_VERIFICATION_REPORT.md  ^(LLM tu va ban sao ^& Ty le vuot quet lai^)
echo    4. reports\AGGREGATE_SUMMARY.md        ^(Bang tong hop thong ke^)
echo    5. reports\llm_patched_preview\        ^(Ma nguon sau khi AI de xuat va^)
echo ===================================================================
if "%NO_PAUSE%"=="" pause
