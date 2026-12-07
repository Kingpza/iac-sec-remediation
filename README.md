# Quét Lỗi Cấu Hình Bảo Mật Trong Mã Hạ Tầng Của Đồ Án Sinh Viên Và Sinh Gợi Ý Khắc Phục

Hệ thống tự động hóa quy trình kiểm tra bảo mật mã hạ tầng (**Infrastructure as Code – IaC**) và phát hiện bí mật ghi cứng trong kho mã đồ án sinh viên theo chuỗi khép kín:

```text
Thu nhận có đồng ý ─► Ẩn danh & Làm sạch bí mật ─► Quét tĩnh (Checkov + Gitleaks)
        │                                                       │
        ▼                                                       ▼
Tổng hợp thống kê ◄─ Quét lại kiểm chứng (Verify) ◄─ Sinh gợi ý sửa (Gemini API)
```

---

## Tính năng nổi bật

- **Quét tĩnh đa tầng:**
  - **Checkov:** Quét lỗi cấu hình bảo mật trên Terraform (`.tf`), Dockerfile, Docker Compose, Kubernetes manifest (`.yaml`/`.yml`), Bicep...
  - **Gitleaks:** Phát hiện khóa truy cập, mật khẩu, token và chuỗi bí mật ghi cứng trong mã.
  - **ExtendedAppScanner:** Quét mở rộng các cấu hình kém an toàn trong mã ứng dụng và tệp cấu hình (`.py`, `.java`, `.js`, `.ts`, `.env`, `.properties`, `.json`...).
  - **Prowler *(tùy chọn)*:** Hỗ trợ đối chiếu cấu hình thực tế trên tài khoản AWS Sandbox và tách riêng khỏi số liệu quét tĩnh.
- **Chuẩn hóa & Phân loại 4 nhóm lỗi:**
  1. *Mở cổng / Quyền truy cập quá rộng*
  2. *Kho lưu trữ công khai*
  3. *Bí mật ghi cứng trong mã*
  4. *Cấu hình bảo mật IaC khác*
- **Ẩn danh hóa & Bảo vệ dữ liệu nhạy cảm:**
  - Chỉ xử lý đồ án có xác nhận đồng ý trong `consent_manifest.csv`.
  - Loại bỏ `.git`, `.env*`, `*.pem`/`*.key` và thay thế bí mật/đường dẫn cá nhân thành `<REDACTED_...>` trước khi gửi tới API mô hình ngôn ngữ lớn.
- **Sinh gợi ý bằng Gemini API (`GEMINI_API_KEY`):**
  - Mặc định dùng **Gemini API** với chuỗi model dự phòng `gemini-2.5-flash-lite` → `gemini-3.5-flash-lite` → `gemini-2.5-flash` → `gemini-3-flash` → `gemini-2.0-flash` → `gemini-flash-latest`.
  - Kiểm tra hợp lệ cú pháp (`JSON`, `YAML`, `Dockerfile`, `Terraform`, `Python`) trước khi áp dụng bản vá lên **bản sao cô lập**; nếu bản vá lỗi cú pháp hoặc xóa tài nguyên sẽ tự hoàn tác và ghi nhận `NOT_APPLIED`.
  - Hỗ trợ chế độ không dùng AI (`--llm-provider none`) để luôn chạy quét tĩnh ổn định kể cả khi không có API key.
- **Sẵn sàng cho GitHub Codespaces & GitHub Actions:**
  - Mở repository bằng **GitHub Codespaces** là có sẵn Python 3.11, Checkov, PyYAML và Gitleaks.
  - Workflow GitHub Actions hỗ trợ dùng secret `GEMINI_API_KEY` trong Repository Secrets.

---

## Cấu trúc thư mục dự án

```text
iac-sec-remediation/
├── .devcontainer/
│   ├── devcontainer.json               # Cấu hình tự động môi trường GitHub Codespaces
│   └── setup.sh                        # Script cài Checkov, PyYAML và Gitleaks v8.21.2
├── .github/
│   ├── actions/iac-sec-scan/
│   │   └── action.yml                  # Composite GitHub Action tái sử dụng cho kho đồ án
│   └── workflows/
│       └── iac-security-scan.yml       # Workflow CI quét IaC và gọi Gemini API bằng GEMINI_API_KEY
├── labs/
│   ├── LAB_GUIDE.md                    # Hướng dẫn thực hành bộ lab 4 bước
│   ├── student-demo-vulnerable/        # Dự án mẫu chứa lỗi cấu hình cố ý (Terraform, K8s, Docker, Node.js)
│   └── student-demo-secure/            # Dự án mẫu tham chiếu đã gia cố bảo toàn đầy đủ tài nguyên
├── scripts/
│   ├── pipeline.py                     # Lõi chuẩn hóa, ẩn danh, gọi Gemini API, verify & aggregate
│   ├── llm_remediate_and_verify.py     # Tự vá bản sao cô lập bằng LLM, kiểm cú pháp & quét lại kiểm chứng
│   ├── prepare_student_repos.py        # Kiểm tra consent_manifest.csv, ẩn danh & quét hàng loạt đồ án
│   ├── demo_codespaces.sh              # Chạy trọn gói demo 4 bước trên Codespaces / Linux
│   ├── demo_windows.bat                # Chạy trọn gói demo 4 bước trên Windows
│   ├── aggregate_reports.sh            # Tổng hợp thống kê đa đồ án (Linux/Codespaces)
│   └── aggregate_reports.bat           # Tổng hợp thống kê đa đồ án (Windows)
├── scan_folder.sh                      # Quét nhanh một thư mục đồ án (Linux/Codespaces)
├── scan_folder.bat                     # Quét nhanh một thư mục đồ án (Windows)
├── .gitleaks.toml
├── .gitignore
└── README.md
```

---

## Chuẩn Bị `GEMINI_API_KEY` Để Chạy Thử Demo (Miễn Phí)

Để bật tính năng **sinh gợi ý khắc phục và tự vá kiểm chứng bằng AI (Gemini API)**, người dùng cần tạo 1 API key miễn phí từ Google AI Studio (chỉ mất khoảng 1 phút):

1. Truy cập **Google AI Studio**: `https://aistudio.google.com/apikey` và đăng nhập bằng tài khoản Google cá nhân.
2. Nhấn **Create API key** → chọn một Google Cloud project có sẵn (hoặc nhấn **Create API key in new project**).
3. Sao chép chuỗi key (dạng `AIza...`) và dùng cho một trong các môi trường bên dưới:
   - **GitHub Codespaces / Linux / macOS / Git Bash:** chạy `export GEMINI_API_KEY="AIza..."` trong terminal trước khi chạy script demo.
   - **VS Code / Windows PowerShell:** chạy `$env:GEMINI_API_KEY="AIza..."` trong terminal trước khi chạy script demo.
   - **GitHub Actions:** vào repo trên GitHub → **Settings → Secrets and variables → Actions → New repository secret**, đặt Name là `GEMINI_API_KEY` và dán key vào mục Secret.

> **Lưu ý bảo mật:** Không commit hoặc ghi cứng `GEMINI_API_KEY` vào mã nguồn hay tệp `.env` đẩy lên Git. Nếu chưa có key, bạn vẫn có thể chạy toàn bộ quy trình quét tĩnh Checkov + Gitleaks bình thường (hệ thống tự chuyển sang chế độ không dùng AI khi không thấy `GEMINI_API_KEY`).

---

## Cách 1: Chạy Demo Nhanh Trên GitHub Codespaces (Khuyến nghị)

1. Tạo repository trên GitHub (khuyến nghị **Public**) và đẩy toàn bộ thư mục `iac-sec-remediation` lên nhánh `main`.
2. Nhấn **Code → Codespaces → Create codespace on main**; chờ 1–2 phút để `.devcontainer/setup.sh` cài đặt tự động **Checkov** và **Gitleaks**.
3. Dán `GEMINI_API_KEY` vừa tạo ở bước trên và chạy trong terminal Codespaces:
   ```bash
   export GEMINI_API_KEY="KEY_CUA_BAN"
   bash scripts/demo_codespaces.sh
   ```
4. Mở các báo cáo đầu ra bằng phím tắt `Ctrl + Shift + V` (Markdown Preview) khi trình bày:
   - `reports/SUMMARY_REPORT.md` — Quét tĩnh & gợi ý khắc phục từ Gemini API
   - `reports/LAB_VERIFY_REPORT.md` — Đối chiếu `student-demo-vulnerable` và `student-demo-secure`
   - `reports/LLM_VERIFICATION_REPORT.md` — LLM tự vá bản sao cô lập & đo tỷ lệ vượt quét lại
   - `reports/AGGREGATE_SUMMARY.md` — Bảng tổng hợp thống kê đa đồ án

---

## Cách 2: Chạy Tự Động Trên GitHub Actions (RQ4)

Thêm secret `GEMINI_API_KEY` vào **Settings → Secrets and variables → Actions** (nếu muốn bật AI; nếu không có, hệ thống vẫn chạy quét tĩnh ổn định ở chế độ không dùng LLM):
- Vào tab **Actions → Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục → Run workflow**.
- Chọn `target_dir` (mặc định `labs/student-demo-vulnerable`), `after_dir` (mặc định `labs/student-demo-secure`), `llm_provider: auto`, `llm_model: gemini-2.5-flash-lite` và nhấn **Run workflow**.
- Xem báo cáo trực tiếp tại mục **Summary** (kèm khối **Nhật ký thực thi GitHub Actions (RQ4)** ghi nhận `Run ID`, cấu hình và thời gian chạy tính bằng giây) hoặc tải bộ báo cáo tại **Artifacts** (`iac-security-audit-reports`).

---

## Cách 3: Chạy Trực Tiếp Trên VS Code (Windows / Linux / macOS)

1. Mở thư mục dự án trong VS Code (**File → Open Folder...** → chọn `iac-sec-remediation`).
2. Mở Terminal tích hợp bằng phím tắt `` Ctrl + ` `` (hoặc **Terminal → New Terminal**).
3. Cài đặt công cụ (khuyến nghị tạo `.venv` vì `scripts\demo_windows.bat` tự động ưu tiên dùng `.venv\Scripts\python.exe` nếu có):
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     pip install checkov pyyaml
     winget install Gitleaks.Gitleaks

     $env:GEMINI_API_KEY="KEY_CUA_BAN"
     # Chạy trọn gói demo 4 bước:
     .\scripts\demo_windows.bat

     # Hoặc chạy từng bước riêng lẻ:
     .\scan_folder.bat "labs\student-demo-vulnerable" LAB_VULN_01
     python scripts\llm_remediate_and_verify.py --source "labs\student-demo-vulnerable" --repo-id LAB_LLM_AUTO --llm-provider gemini
     ```
   - **Linux / macOS / Git Bash:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     pip install checkov pyyaml
     # Cài gitleaks (Linux: tải bản v8.21.2 hoặc brew install gitleaks trên macOS)

     export GEMINI_API_KEY="KEY_CUA_BAN"
     bash scripts/demo_codespaces.sh
     ```
4. *(Tùy chọn — Dev Container trên VS Code)*: Nếu máy đã cài Docker và extension **Dev Containers**, nhấn `Ctrl + Shift + P` → **Dev Containers: Reopen in Container** để VS Code tự dựng sẵn môi trường Python 3.11, Checkov và Gitleaks theo `.devcontainer/devcontainer.json`.
5. Mở các tệp báo cáo trong thư mục `reports/` (`SUMMARY_REPORT.md`, `LAB_VERIFY_REPORT.md`, `LLM_VERIFICATION_REPORT.md`, `AGGREGATE_SUMMARY.md`) và nhấn `Ctrl + Shift + V` để xem bản **Markdown Preview**.

---

## Cách 4: Quét Hàng Loạt Tập Đồ Án Sinh Viên Có Đồng Ý & Ẩn Danh (RQ1, RQ2)

Quy trình chỉ xử lý các đồ án có xác nhận đồng ý rõ ràng trong `consent_manifest.csv`, tự động loại bỏ `.git`, `.env*`, `*.pem`/`*.key` và ẩn danh hóa mã kho trước khi phân tích:

```bash
# 1. Tạo tệp mẫu danh sách đồng ý
python3 scripts/prepare_student_repos.py --init-manifest dataset/consent_manifest.csv

# 2. Đặt các thư mục đồ án vào dataset/raw_student_repos/ và điền cột consented=yes
# 3. Chạy ẩn danh hóa, quét Checkov + Gitleaks + ExtendedAppScanner, sinh gợi ý & tổng hợp
python3 scripts/prepare_student_repos.py \
  --raw-dir dataset/raw_student_repos \
  --manifest dataset/consent_manifest.csv \
  --staged-dir dataset/anonymized_staging \
  --reports-dir reports/repos \
  --llm-provider auto
```

Kết quả từng đồ án lưu tại `reports/repos/<REPO_ID>.json` (và `<REPO_ID>_SUMMARY.md`), bảng tổng hợp toàn tập lưu tại `reports/AGGREGATE_SUMMARY.md` và `reports/aggregate_report.json`. Có thể chạy lại bước tổng hợp độc lập qua:

```bash
python3 scripts/pipeline.py --mode aggregate --aggregate-dir reports/repos --out-json reports/aggregate_report.json --out-md reports/AGGREGATE_SUMMARY.md
```

---

## Tùy Chọn: Đối Chiếu Hạ Tầng Đám Mây Thử Nghiệm Với Prowler

Nếu có tài khoản đám mây thử nghiệm được cấp phép (AWS Sandbox), có thể xuất báo cáo JSON từ **Prowler** (hỗ trợ cả Prowler v3 legacy JSON và v4 OCSF JSON) và truyền qua `--prowler-before` / `--prowler-after` của `scripts/pipeline.py`. Theo phạm vi đề tài, kết quả kiểm tra môi trường đã triển khai **được tách riêng và không gộp vào số liệu quét mã tĩnh chính**:

```bash
python3 scripts/pipeline.py \
  --mode scan \
  --repo-id "AWS_SANDBOX_PROWLER" \
  --prowler-before reports/raw/prowler_before.json \
  --llm-provider none \
  --out-json reports/prowler_report.json \
  --out-md reports/PROWLER_SUMMARY.md
```

---

## Công thức đánh giá, Biểu mẫu kiểm tra thủ công (RQ3) & Đối chiếu RQ1–RQ4

$$
\text{Tỷ lệ vượt quét lại (\%)} = \frac{\text{Số phát hiện vượt quét lại}}{\text{Số phát hiện đã áp dụng sửa và quét lại hợp lệ}} \times 100\%
$$

### Biểu mẫu đánh giá thủ công mẫu gợi ý (RQ3)

| STT | Mã Finding (`finding_id`) | Quy tắc (`rule_id`) | Nhóm lỗi | Đúng bảo mật (0–2) | Khả thi / Giữ chức năng (0–2) | Không tạo lỗi mới (Có/Không) | Vượt quét lại | Nghi ngờ dương tính giả / Ghi chú |
| :-: | :--- | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| 1 | `...` | `CKV_AWS_24` | Mở cổng / Quyền truy cập quá rộng | - | - | - | - | - |
| 2 | `...` | `CKV_AWS_20` | Kho lưu trữ công khai | - | - | - | - | - |
| 3 | `...` | `CKV_SECRET_2` | Bí mật ghi cứng trong mã | - | - | - | - | - |

### Bảng đối chiếu Câu hỏi nghiên cứu (RQ1–RQ4) với sản phẩm đầu ra

| Câu hỏi nghiên cứu | Thành phần / Script thực hiện | Đầu ra phục vụ báo cáo |
| :--- | :--- | :--- |
| **RQ1** (Phân bố nhóm lỗi trong tập khảo sát) | `scripts/prepare_student_repos.py`, `scripts/pipeline.py --mode aggregate` | `reports/AGGREGATE_SUMMARY.md`, `reports/aggregate_report.json` |
| **RQ2** (Tỷ lệ gợi ý LLM vượt quét lại) | `scripts/llm_remediate_and_verify.py`, `scripts/pipeline.py --mode verify` | `reports/LLM_VERIFICATION_REPORT.md`, `reports/LAB_VERIFY_REPORT.md` |
| **RQ3** (Đánh giá thủ công tính đúng & khả thi) | Đối chiếu `reports/SUMMARY_REPORT.md` với `reports/llm_patched_preview/` | Bảng chấm thủ công theo biểu mẫu RQ3 ở trên |
| **RQ4** (Tích hợp & lặp lại trên GitHub Actions) | `.github/actions/iac-sec-scan/action.yml`, `.github/workflows/iac-security-scan.yml` | GitHub Actions **Summary** (kèm thời gian chạy) & **Artifacts** |

---

## Thông tin đề tài

- **Đề tài:** Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục (Nghiên cứu khoa học sinh viên 2026–2027 — Viện Công nghệ số, Trường Đại học Thủ Dầu Một).
- **Nhóm thực hiện:** Nhóm 15 (Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc).
- **Giảng viên hướng dẫn:** ThS. Nguyễn Đình Thọ.
