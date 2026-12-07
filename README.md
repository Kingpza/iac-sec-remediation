# Quét Lỗi Cấu Hình Bảo Mật Trong Mã Hạ Tầng Của Đồ Án Sinh Viên Và Sinh Gợi Ý Khắc Phục

Hệ thống tự động hóa quy trình kiểm tra bảo mật mã hạ tầng (**Infrastructure as Code – IaC**) và phát hiện bí mật ghi cứng trong kho mã đồ án sinh viên theo chuỗi khép kín:

```text
Thu nhận có đồng ý ─► Ẩn danh & Làm sạch bí mật ─► Quét tĩnh (Checkov + Gitleaks)
        │                                                       │
        ▼                                                       ▼
Tổng hợp thống kê ◄─ Quét lại kiểm chứng (Verify) ◄─ Sinh gợi ý sửa (GitHub Models API)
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
- **Sinh gợi ý bằng GitHub Models API:**
  - Mặc định dùng **GitHub Models API** (`https://models.github.ai/inference/chat/completions`) với chuỗi model dự phòng `openai/gpt-4o-mini` → `openai/gpt-4.1-mini` → `meta/meta-llama-3.3-70b-instruct` → `openai/gpt-4o`.
  - Kiểm tra hợp lệ cú pháp (`JSON`, `YAML`, `Dockerfile`, `Terraform`, `Python`) trước khi áp dụng bản vá lên **bản sao cô lập**; nếu bản vá lỗi cú pháp hoặc xóa tài nguyên sẽ tự hoàn tác và ghi nhận `NOT_APPLIED`.
  - Hỗ trợ chế độ không dùng AI (`--llm-provider none`) để luôn chạy quét tĩnh ổn định kể cả khi không có token.
- **Sẵn sàng cho GitHub Codespaces & GitHub Actions:**
  - Mở repository bằng **GitHub Codespaces** là có sẵn Python 3.11, Checkov, PyYAML và Gitleaks.
  - Workflow GitHub Actions khai báo `permissions: models: read` để dùng trực tiếp `GITHUB_TOKEN` sẵn có.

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
│       └── iac-security-scan.yml       # Workflow CI gọi GitHub Models API bằng GITHUB_TOKEN
├── labs/
│   ├── LAB_GUIDE.md                    # Hướng dẫn thực hành bộ lab 4 bước
│   ├── student-demo-vulnerable/        # Dự án mẫu chứa lỗi cấu hình cố ý (Terraform, K8s, Docker, Node.js)
│   └── student-demo-secure/            # Dự án mẫu tham chiếu đã gia cố bảo toàn đầy đủ tài nguyên
├── scripts/
│   ├── pipeline.py                     # Lõi chuẩn hóa, ẩn danh, gọi GitHub Models API, verify & aggregate
│   ├── llm_remediate_and_verify.py     # Tự vá bản sao cô lập bằng LLM, kiểm cú pháp & quét lại kiểm chứng
│   ├── prepare_student_repos.py        # Kiểm tra consent_manifest.csv, ẩn danh & quét hàng loạt đồ án
│   ├── demo_codespaces.sh              # Chạy trọn gói demo 4 bước trên Codespaces / Linux
│   ├── demo_windows.bat                # Chạy trọn gói demo 4 bước trên Windows
│   ├── aggregate_reports.sh            # Tổng hợp thống kê đa đồ án (Linux/Codespaces)
│   ├── aggregate_reports.bat           # Tổng hợp thống kê đa đồ án (Windows)
│   └── run_prowler_cloud_audit.bat     # Script Windows chạy Prowler audit AWS Sandbox
├── scan_folder.sh                      # Quét nhanh một thư mục đồ án (Linux/Codespaces)
├── scan_folder.bat                     # Quét nhanh một thư mục đồ án (Windows)
├── .gitleaks.toml
├── .gitignore
└── README.md
```

---

## Cách 1: Chạy Demo Nhanh Trên GitHub Codespaces (Khuyến nghị)

1. Tạo repository trên GitHub (khuyến nghị **Public**) và đẩy toàn bộ thư mục `iac-sec-remediation` lên nhánh `main`.
2. Nhấn **Code → Codespaces → Create codespace on main**; chờ 1–2 phút để `.devcontainer/setup.sh` cài đặt tự động **Checkov** và **Gitleaks**.
3. Tạo một **Fine-grained Personal Access Token** miễn phí tại **GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens**, bật quyền **Account permissions → Models: Read-only**, sau đó chạy trong terminal Codespaces:
   ```bash
   export GH_MODELS_TOKEN="github_pat_CUA_BAN"
   bash scripts/demo_codespaces.sh
   ```
4. Mở các báo cáo đầu ra bằng phím tắt `Ctrl + Shift + V` (Markdown Preview) khi trình bày:
   - `reports/SUMMARY_REPORT.md` — Quét tĩnh & gợi ý khắc phục từ GitHub Models API
   - `reports/LAB_VERIFY_REPORT.md` — Đối chiếu `student-demo-vulnerable` và `student-demo-secure`
   - `reports/LLM_VERIFICATION_REPORT.md` — LLM tự vá bản sao cô lập & đo tỷ lệ vượt quét lại
   - `reports/AGGREGATE_SUMMARY.md` — Bảng tổng hợp thống kê đa đồ án

---

## Cách 2: Chạy Tự Động Trên GitHub Actions (Không Cần Tạo Token)

Workflow `.github/workflows/iac-security-scan.yml` đã bật sẵn `permissions: models: read`, cho phép GitHub Actions dùng trực tiếp `GITHUB_TOKEN` gọi GitHub Models API miễn phí:
- Vào tab **Actions → Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục → Run workflow**.
- Chọn `target_dir` (mặc định `labs/student-demo-vulnerable`), `after_dir` (mặc định `labs/student-demo-secure`), `llm_provider: github`, `llm_model: openai/gpt-4o-mini` và nhấn **Run workflow**.
- Xem báo cáo trực tiếp tại mục **Summary** hoặc tải bộ báo cáo tại **Artifacts**.

---

## Cách 3: Chạy Trên Máy Cá Nhân (Windows / Linux)

```powershell
pip install checkov pyyaml
winget install Gitleaks.Gitleaks
$env:GH_MODELS_TOKEN="github_pat_CUA_BAN"

.\scan_folder.bat "labs\student-demo-vulnerable" LAB_VULN_01
python scripts\llm_remediate_and_verify.py --source "labs\student-demo-vulnerable" --repo-id LAB_LLM_AUTO --llm-provider github
# Hoặc chạy trọn gói 4 bước giống Codespaces:
.\scripts\demo_windows.bat
```

---

## Công thức đánh giá & Biểu mẫu kiểm tra thủ công (RQ3)

$$
\text{Tỷ lệ vượt quét lại (\%)} = \frac{\text{Số phát hiện vượt quét lại}}{\text{Số phát hiện đã áp dụng sửa và quét lại hợp lệ}} \times 100\%
$$

| STT | Mã Finding (`finding_id`) | Quy tắc (`rule_id`) | Nhóm lỗi | Đúng bảo mật (0–2) | Giữ chức năng (0–2) | Vượt quét lại | Ghi chú |
| :-: | :--- | :--- | :--- | :-: | :-: | :-: | :--- |
| 1 | `...` | `CKV_AWS_24` | Mở cổng / Quyền truy cập quá rộng | - | - | - | - |
| 2 | `...` | `CKV_AWS_20` | Kho lưu trữ công khai | - | - | - | - |
| 3 | `...` | `CKV_SECRET_2` | Bí mật ghi cứng trong mã | - | - | - | - |

---

## Thông tin đề tài

- **Đề tài:** Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục (Nghiên cứu khoa học sinh viên 2026–2027 — Viện Công nghệ số, Trường Đại học Thủ Dầu Một).
- **Nhóm thực hiện:** Nhóm 15 (Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc).
- **Giảng viên hướng dẫn:** ThS. Nguyễn Đình Thọ.
