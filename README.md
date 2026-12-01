# Quét Lỗi Cấu Hình Bảo Mật Trong Mã Hạ Tầng Của Đồ Án Sinh Viên Và Sinh Gợi Ý Khắc Phục

Hệ thống hỗ trợ tự động hóa quy trình kiểm tra bảo mật mã hạ tầng (**Infrastructure as Code – IaC**) và thông tin bí mật trong kho mã đồ án sinh viên theo chuỗi xử lý khép kín:

```text
Thu nhận có đồng ý ─► Ẩn danh & Làm sạch bí mật ─► Quét tĩnh (Checkov + Gitleaks)
        │                                                       │
        ▼                                                       ▼
Tổng hợp thống kê ◄─ Quét lại kiểm chứng (Verify) ◄─ Sinh gợi ý sửa (Gemini API)
```

---

## Tính năng chính

- **Quét tĩnh đa tầng:**
  - **Checkov:** Quét lỗi cấu hình bảo mật trên Terraform (`.tf`), Dockerfile, Docker Compose, Kubernetes manifest (`.yaml`/`.yml`), Bicep...
  - **Gitleaks:** Phát hiện khóa truy cập, mật khẩu, token và chuỗi bí mật ghi cứng trong mã.
  - **ExtendedAppScanner:** Quét mở rộng các cấu hình kém an toàn trong mã nguồn ứng dụng và tệp cấu hình (`.py`, `.java`, `.js`, `.ts`, `.env`, `.properties`, `.json`...).
  - **Prowler / ScoutSuite *(tùy chọn)*:** Hỗ trợ đối chiếu cấu hình trên tài khoản đám mây thử nghiệm (AWS Sandbox) và tách riêng khỏi số liệu quét tĩnh.
- **Chuẩn hóa & Phân loại 4 nhóm lỗi:**
  1. *Mở cổng / Quyền truy cập quá rộng* (ví dụ: mở cổng `0.0.0.0/0`, container chạy quyền `root`/`privileged`...)
  2. *Kho lưu trữ công khai* (ví dụ: S3 bucket bật ACL công khai, thiếu `Public Access Block`...)
  3. *Bí mật ghi cứng trong mã* (ví dụ: AWS Access Key, API Token, mật khẩu DB ghi trực tiếp...)
  4. *Cấu hình bảo mật IaC khác* (mã hóa, sao lưu, ghi nhật ký, giới hạn tài nguyên...)
- **Bảo vệ dữ liệu nhạy cảm & Đạo đức nghiên cứu:**
  - Kiểm tra xác nhận đồng ý qua tệp `consent_manifest.csv` trước khi khảo sát đồ án.
  - Tự động loại bỏ lịch sử `.git`, tệp `.env*`, chứng chỉ `*.pem`/`*.key` và thay thế bí mật/đường dẫn cá nhân thành `<REDACTED_...>` trước khi gửi ngữ cảnh tới API mô hình ngôn ngữ lớn.
- **Sinh gợi ý & Kiểm chứng thực nghiệm:**
  - Gọi **Gemini API** (tự động chọn model khả dụng mới nhất như `gemini-3.8-flash` / `gemini-2.5-flash` và tự chuyển model dự phòng khi gặp `404`/`503`, hoặc chỉ định qua `--model` / `GEMINI_MODEL`) giải thích nguyên nhân và đề xuất cấu hình sửa giữ nguyên chức năng.
  - Áp dụng bản vá lên **bản sao cô lập** (không can thiệp mã gốc hay hạ tầng thật) và quét lại bằng cùng phiên bản công cụ để tính **Tỷ lệ vượt quét lại (Re-scan Pass Rate)**, đồng thời ghi nhận cảnh báo mới phát sinh (nếu có).
- **Tích hợp CI/CD với GitHub Actions:** Đóng gói thành Composite Action dùng lại được cho mọi kho mã đồ án trên GitHub.

---

## Cấu trúc thư mục dự án

```text
iac-sec-remediation/
├── .github/
│   ├── actions/iac-sec-scan/
│   │   └── action.yml                  # Composite GitHub Action gắn vào kho mã đồ án
│   └── workflows/
│       └── iac-security-scan.yml       # Workflow CI mẫu chạy tự động trên GitHub
├── scripts/
│   ├── pipeline.py                     # Lõi chuẩn hóa, ẩn danh, gọi Gemini API, đối chiếu verify & tổng hợp aggregate
│   ├── llm_remediate_and_verify.py     # Tạo bản sao cô lập, gọi LLM vá lỗi theo tệp và quét lại kiểm chứng
│   ├── prepare_student_repos.py        # Kiểm tra đồng ý (consent_manifest.csv), ẩn danh và quét hàng loạt đồ án
│   ├── aggregate_reports.bat           # Script Windows tổng hợp báo cáo nhiều đồ án
│   └── run_prowler_cloud_audit.bat     # Script Windows chạy Prowler audit tài khoản đám mây thử nghiệm
├── reports/                            # Thư mục lưu báo cáo đầu ra (SUMMARY_REPORT.md, JSON...)
├── scan_folder.bat                     # Script chạy nhanh cho một thư mục đồ án trên Windows
├── .gitleaks.toml                      # Cấu hình loại trừ thư mục báo cáo/hệ thống khi chạy Gitleaks
├── .gitignore                          # Chặn đẩy dữ liệu thô, bí mật cục bộ và dataset lên Git
└── README.md
```

---

## Cách 1: Chạy trực tiếp trên máy cá nhân (Windows / Local)

### 1. Cài đặt môi trường (chỉ thực hiện 1 lần)

1. Cài đặt **Python 3.10+** và thư viện **Checkov**:
   ```powershell
   pip install checkov
   ```
2. *(Khuyến nghị)* Cài đặt **Gitleaks** để rà soát bí mật ghi cứng:
   ```powershell
   winget install Gitleaks.Gitleaks
   ```
3. *(Tùy chọn)* Nếu muốn bật tính năng sinh gợi ý sửa bằng **Gemini API**, thiết lập biến môi trường trước khi chạy (bỏ qua nếu chỉ chạy quét tĩnh và thống kê):
   ```powershell
   $env:GEMINI_API_KEY="API_KEY_CUA_BAN"
   ```

### 2. Quét một thư mục đồ án bất kỳ

- **Cách nhanh:** Kéo thả thư mục đồ án vào tệp `scan_folder.bat`.
- **Cách dùng dòng lệnh (PowerShell):**
  ```powershell
  .\scan_folder.bat "D:\duong_dan\ThuMucDoAn" [MA_DO_AN]
  ```
- **Kết quả xuất ra:**
  - Báo cáo trực quan: `reports\SUMMARY_REPORT.md`
  - Dữ liệu chuẩn hóa JSON: `reports\repos\<MA_DO_AN>.json` và `reports\normalized_remediation_report.json`

### 3. Sinh gợi ý khắc phục bằng LLM & Kiểm chứng quét lại

Chạy quy trình tạo bản sao cô lập, gọi Gemini API vá lỗi từng tệp và quét lại để đo tỷ lệ khắc phục:

```powershell
$env:GEMINI_API_KEY="API_KEY_CUA_BAN"
python scripts\llm_remediate_and_verify.py --source "D:\duong_dan\ThuMucDoAn" --repo-id DO_AN_01
```

- *(Tùy chọn)* Thêm cờ `--model <TEN_MODEL>` (mặc định `auto` tự dò model khả dụng) hoặc đặt `$env:GEMINI_MODEL`; thêm cờ `--dry-run` nếu muốn kiểm thử luồng tạo bản sao và đối chiếu mà chưa gọi API thực tế.
- **Kết quả xuất ra:**
  - Báo cáo đối chiếu trước–sau và tỷ lệ vượt quét lại: `reports\LLM_VERIFICATION_REPORT.md`
  - Dữ liệu chi tiết JSON: `reports\llm_verification_report.json`
  - Thư mục mã nguồn sau khi LLM đề xuất vá: `reports\llm_patched_preview\`

### 4. Quét hàng loạt nhiều đồ án (Đã ẩn danh, có đồng ý) & Tổng hợp thống kê

- **Trường hợp A — Tổng hợp các đồ án đã quét bằng `scan_folder.bat`:**
  ```powershell
  .\scripts\aggregate_reports.bat
  ```
- **Trường hợp B — Quét hàng loạt theo danh sách xác nhận đồng ý & ẩn danh:**
  1. Khởi tạo tệp danh sách xác nhận đồng ý (`consented = yes/no`):
     ```powershell
     python scripts\prepare_student_repos.py --init-manifest dataset\consent_manifest.csv
     ```
  2. Đặt các thư mục đồ án thô vào `dataset\raw_student_repos\`, điền tên thư mục, mã ẩn danh (`repo_id`) và đặt `consented = yes` trong `dataset\consent_manifest.csv` cho các đồ án được phép khảo sát.
  3. Chạy quét hàng loạt (script tự loại bỏ `.git`, `.env*`, `*.pem`, `*.key` và bỏ qua đồ án chưa xác nhận đồng ý):
     ```powershell
     python scripts\prepare_student_repos.py --raw-dir dataset\raw_student_repos --manifest dataset\consent_manifest.csv
     ```
- **Kết quả tổng hợp:** `reports\AGGREGATE_SUMMARY.md` và `reports\aggregate_report.json`.

### 5. Quét đối chiếu môi trường đám mây thử nghiệm (Prowler / ScoutSuite) *(Tùy chọn)*

Chỉ áp dụng trên tài khoản AWS Sandbox được cấp quyền đọc (`ReadOnlyAccess` / `SecurityAudit`), kết quả được tách riêng khỏi số liệu quét mã tĩnh:

1. Cấu hình profile AWS Sandbox chỉ có quyền đọc:
   ```powershell
   aws configure --profile student-lab
   ```
2. Chạy **Prowler** (tự ẩn danh Account ID và xuất báo cáo `reports\CLOUD_AUDIT_REPORT.md`):
   ```powershell
   pip install prowler
   .\scripts\run_prowler_cloud_audit.bat student-lab CLOUD_SANDBOX_01
   ```
3. *(Tùy chọn đối chiếu trực quan bằng ScoutSuite)*:
   ```powershell
   pip install scoutsuite
   scout aws --profile student-lab --services ec2 s3 rds iam --report-dir reports\scoutsuite
   ```

---

## Cách 2: Tích hợp GitHub Action vào kho mã đồ án

Quy trình chạy hoàn toàn trên runner của GitHub mỗi khi có `push` hoặc `pull_request` — người dùng không cần cài đặt Python, Checkov hay Gitleaks trên máy cá nhân.

> **Lưu ý:** Kho `Kingpza/iac-sec-remediation` cần ở chế độ **Public** để các kho đồ án khác có thể tham chiếu trực tiếp Action.

### Bước 1. Thêm workflow vào kho đồ án cần kiểm tra

Tạo tệp `.github/workflows/iac-scan.yml` trong kho mã đồ án với nội dung:

```yaml
name: IaC Security Scan

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  iac-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run IaC Security Scan & Remediation
        uses: Kingpza/iac-sec-remediation/.github/actions/iac-sec-scan@main
        with:
          target_dir: "."
          repo_id: ${{ github.repository }}
          # Tùy chọn: xóa dòng dưới nếu chỉ quét tĩnh không dùng Gemini API
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          fail_on_findings: "false"

      - name: Upload Security Reports
        uses: actions/upload-artifact@v4
        with:
          name: iac-security-report
          path: reports/
```

### Bước 2. Cấu hình API Key *(tùy chọn)* & Xem kết quả

1. Nếu muốn bật gợi ý sửa bằng Gemini, vào **Settings → Secrets and variables → Actions** trên kho đồ án và tạo secret tên `GEMINI_API_KEY`.
2. Sau khi đẩy mã lên GitHub, mở tab **Actions** để xem bảng thống kê trực tiếp tại mục **Summary** hoặc tải về bộ báo cáo ở mục **Artifacts**.

### Tham số của Composite Action (`iac-sec-scan`)

| Tham số (`inputs`) | Bắt buộc | Mặc định                  | Mô tả                                                                           |
| :-------------------- | :--------: | :--------------------------- | :-------------------------------------------------------------------------------- |
| `target_dir`        |   Không   | `.`                        | Thư mục mã nguồn cần quét                                                   |
| `after_dir`         |   Không   | `""`                       | Thư mục mã đã sửa để đối chiếu và tính tỷ lệ vượt quét lại     |
| `repo_id`           |   Không   | `${{ github.repository }}` | Mã định danh dự án đã ẩn danh                                             |
| `gemini_api_key`    |   Không   | `""`                       | Gemini API Key để sinh gợi ý khắc phục (để trống nếu chỉ quét tĩnh)  |
| `gitleaks_config`   |   Không   | `""`                       | Đường dẫn tệp cấu hình `.gitleaks.toml` tùy chỉnh                      |
| `out_dir`           |   Không   | `reports`                  | Thư mục xuất báo cáo đầu ra                                                |
| `fail_on_findings`  |   Không   | `false`                    | Trả mã lỗi CI (`exit 1`) nếu còn phát hiện vi phạm (`true`/`false`) |

| Đầu ra (`outputs`) | Mô tả                                                                                     |
| :--------------------- | :------------------------------------------------------------------------------------------ |
| `report_markdown`    | Đường dẫn tới tệp báo cáo tổng hợp Markdown (`SUMMARY_REPORT.md`)               |
| `report_json`        | Đường dẫn tới tệp dữ liệu chuẩn hóa JSON (`normalized_remediation_report.json`) |

---

## Quy ước đánh giá & Biểu mẫu kiểm tra thủ công

### 1. Công thức tính Tỷ lệ vượt quét lại

$$
\text{Tỷ lệ vượt quét lại (\%)} = \frac{\text{Số phát hiện vượt quét lại}}{\text{Số phát hiện đã áp dụng sửa và quét lại hợp lệ}} \times 100\%
$$

- Các trường hợp chưa áp dụng bản vá, lỗi phân tích cú pháp hoặc tệp bị loại khỏi phạm vi quét không được tính là khắc phục thành công.
- **Giới hạn nguyên mẫu:** Công cụ phục vụ mục đích học tập và hỗ trợ rà soát sớm trước khi triển khai. Một lần quét lại không còn cảnh báo chỉ xác nhận cấu hình đã vượt qua bộ quy tắc tĩnh tương ứng, không thay thế kiểm toán bảo mật chuyên sâu; mọi gợi ý từ LLM cần được người thực hiện kiểm tra trước khi áp dụng.

### 2. Biểu mẫu đánh giá thủ công một mẫu gợi ý LLM

Chấm điểm mẫu gợi ý do Gemini API sinh ra theo thang **0–2** mỗi tiêu chí:

- **Đúng bảo mật (0–2):** `2` = triệt để đúng best practice; `1` = giảm thiểu một phần; `0` = sai hướng.
- **Giữ chức năng (0–2):** `2` = hợp lệ cú pháp (`terraform validate` / `docker compose config` đạt); `1` = cần chỉnh nhẹ; `0` = phá vỡ cấu hình.

| STT | Mã Finding (`finding_id`) | Quy tắc (`rule_id`) | Nhóm lỗi                              | Đúng bảo mật (0-2) | Giữ chức năng (0-2) | Vượt quét lại (Pass/Fail) | Ghi chú |
| :-: | :--------------------------- | :--------------------- | :-------------------------------------- | :--------------------: | :--------------------: | :---------------------------: | :------- |
|  1  | `...`                      | `CKV_AWS_24`         | Mở cổng / Quyền truy cập quá rộng |           -           |           -           |               -               | -        |
|  2  | `...`                      | `CKV_AWS_20`         | Kho lưu trữ công khai                |           -           |           -           |               -               | -        |
|  3  | `...`                      | `CKV_SECRET_2`       | Bí mật ghi cứng trong mã            |           -           |           -           |               -               | -        |

---

## Thông tin đề tài

- **Đề tài:** Nghiên cứu khoa học sinh viên năm học 2026–2027 — Viện Công nghệ số, Trường Đại học Thủ Dầu Một.
- **Nhóm thực hiện:** Nhóm 15 (Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc).
- **Giảng viên hướng dẫn:** ThS. Nguyễn Đình Thọ.
