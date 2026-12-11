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
  - Kiểm tra hợp lệ cú pháp (`JSON`, `YAML`, `Dockerfile`, `Terraform`, `Python`) trước khi áp dụng bản vá lên **bản sao cô lập** (không sửa trực tiếp mã nguồn gốc); nếu bản vá lỗi cú pháp hoặc xóa tài nguyên sẽ tự hoàn tác và ghi nhận `NOT_APPLIED`.
  - Hỗ trợ chế độ không dùng AI (`--llm-provider none`) để luôn chạy quét tĩnh ổn định kể cả khi không có API key.
- **Sẵn sàng đa nền tảng (Codespaces, GitHub Actions, Windows, Linux, macOS):**
  - Mở repository bằng **GitHub Codespaces** hoặc **VS Code Dev Containers** là có sẵn Python 3.11, Checkov, PyYAML và Gitleaks.
  - Các script Python lõi sử dụng thư viện chuẩn tích hợp sẵn của Python (không phụ thuộc tệp `requirements.txt` phức tạp).

---

## Yêu cầu

- **Python:** Phiên bản `3.11` hoặc `3.12`.
- **Công cụ & Thư viện:** `git`, `checkov`, `pyyaml`, `pytest`, và `gitleaks` (`v8.21.2`).
- **Tài khoản / Môi trường *(tùy chọn)*:**
  - Khóa **Google AI Studio (`GEMINI_API_KEY`)** miễn phí để bật tính năng sinh gợi ý khắc phục bằng AI (nếu không có khóa, hệ thống vẫn chạy quét tĩnh bình thường).
  - **Docker Desktop** nếu muốn mở dự án bằng **VS Code Dev Containers** (trên **GitHub Codespaces**, môi trường đã được cài sẵn tự động qua `.devcontainer/setup.sh`).

---

## Cấu trúc thư mục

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
│   ├── student-demo-vulnerable/        # Dự án mẫu chứa lỗi cấu hình cố ý (Terraform, K8s, Docker, CI/CD, Secrets)
│   └── student-demo-secure/            # Dự án mẫu tham chiếu đã gia cố bảo toàn đầy đủ tài nguyên
├── scripts/
│   ├── pipeline.py                     # Lõi chuẩn hóa, ẩn danh, gọi Gemini API, verify & aggregate
│   ├── llm_remediate_and_verify.py     # Tự vá bản sao cô lập bằng LLM, kiểm cú pháp & quét lại kiểm chứng
│   ├── prepare_student_repos.py        # Kiểm tra consent_manifest.csv, ẩn danh & quét hàng loạt đồ án
│   ├── demo_codespaces.sh              # Chạy trọn gói demo 4 bước trên Codespaces / Linux
│   ├── demo_windows.bat                # Chạy trọn gói demo 4 bước trên Windows
│   ├── aggregate_reports.sh            # Tổng hợp thống kê đa đồ án (Linux/Codespaces)
│   └── aggregate_reports.bat           # Tổng hợp thống kê đa đồ án (Windows)
├── tests/
│   └── test_pipeline.py                # Bộ kiểm thử đơn vị tự động (pytest) cho pipeline.py
├── scan_folder.sh                      # Quét nhanh một thư mục đồ án (Linux/Codespaces)
├── scan_folder.bat                     # Quét nhanh một thư mục đồ án (Windows)
├── .env.example                        # Tệp mẫu khai báo biến môi trường (không chứa khóa thật)
├── .gitleaks.toml
├── .gitignore
├── AI_USE.md                           # Khai báo mục đích và phạm vi sử dụng công cụ AI
└── README.md
```

---

## Chuẩn Bị Khi Mới Cài VS Code (Tiện Ích Mở Rộng & Công Cụ Nền Tảng)

Nếu bạn mới cài đặt **Visual Studio Code** trên máy tính mới, hãy thiết lập nhanh 2 phần sau để chỉnh sửa, kiểm tra cú pháp mã hạ tầng và chạy script mượt mà nhất:

### 1. Công cụ nền tảng hệ điều hành (bắt buộc trước khi dùng Terminal)

- **Python (3.11 hoặc 3.12):** Tải từ `https://www.python.org/downloads/` *(trên Windows nhớ tick chọn **Add Python to PATH**)* hoặc cài qua lệnh dòng bên dưới.
- **Git:** Tải từ `https://git-scm.com/downloads` (bắt buộc để dùng `git clone`, `git pull` và quản lý mã nguồn trong VS Code).
- **Docker Desktop *(tùy chọn)*:** Tải từ `https://www.docker.com/products/docker-desktop/` nếu muốn mở dự án bằng **VS Code Dev Containers** (môi trường Linux cài sẵn toàn bộ công cụ giống hệt Codespaces).

### 2. Các VS Code Extensions khuyên cài (nhấn `Ctrl + Shift + X` để tìm hoặc cài nhanh 1 dòng lệnh)

- **Python (`ms-python.python`):** Chạy/debug script Python và tự động nhận môi trường ảo `.venv`.
- **YAML (`redhat.vscode-yaml`):** Đọc, tô sáng cú pháp và kiểm tra lỗi cấu trúc cho Kubernetes manifest và GitHub Actions workflow.
- **HashiCorp Terraform (`hashicorp.terraform`):** Tô sáng cú pháp và kiểm tra các tệp hạ tầng `.tf`.
- **Docker / Container Tools (`ms-azuretools.vscode-docker`):** Đọc và kiểm tra cú pháp `Dockerfile`, `docker-compose.yml`.
- **Dev Containers (`ms-vscode-remote.remote-containers`):** *(Tùy chọn)* Mở trực tiếp dự án trong container cài sẵn Checkov & Gitleaks.

**Lệnh cài nhanh toàn bộ VS Code Extensions trong Terminal VS Code (Windows / Linux / macOS):**

```bash
code --install-extension ms-python.python redhat.vscode-yaml hashicorp.terraform ms-azuretools.vscode-docker ms-vscode-remote.remote-containers
```

---

## Biến môi trường

Sao chép `.env.example` thành `.env` ở thư mục gốc và điền giá trị khóa API của bạn:

```bash
cp .env.example .env
```

Để bật tính năng **sinh gợi ý khắc phục và tự vá kiểm chứng bằng AI (Gemini API)**, tạo 1 API key miễn phí từ Google AI Studio (khoảng 1 phút):

1. Truy cập **Google AI Studio**: `https://aistudio.google.com/apikey` và đăng nhập bằng tài khoản Google cá nhân.
2. Nhấn **Create API key** → chọn một Google Cloud project có sẵn (hoặc nhấn **Create API key in new project**).
3. Sao chép chuỗi key và dùng cho một trong các môi trường bên dưới:
   - **GitHub Codespaces / Linux / macOS / WSL:** chạy `export GEMINI_API_KEY="KEY_CUA_BAN"` trong terminal trước khi chạy script.
   - **VS Code / Windows PowerShell:** chạy `$env:GEMINI_API_KEY="KEY_CUA_BAN"` trong terminal trước khi chạy script.
   - **GitHub Actions:** vào repo trên GitHub → **Settings → Secrets and variables → Actions → New repository secret**, đặt Name là `GEMINI_API_KEY` và dán key vào mục Secret.

> **Lưu ý bảo mật & dữ liệu kiểm thử:**
> - Không commit hoặc ghi cứng `GEMINI_API_KEY` vào mã nguồn hay tệp `.env` ở thư mục gốc đẩy lên Git. Nếu chưa có key, hệ thống vẫn chạy toàn bộ quy trình quét tĩnh Checkov + Gitleaks bình thường (tự chuyển sang chế độ không dùng AI).
> - Toàn bộ các tệp `.env` nằm trong thư mục `labs/` đều là **dữ liệu giả** được tạo cố ý để phục vụ kiểm thử phát hiện bí mật ghi cứng, không phải thông tin xác thực thật.

---

## Cài đặt và chạy

> **Lưu ý:** Nếu chạy trên **GitHub Codespaces** hoặc **VS Code Dev Containers (Docker)**, hệ thống đã tự động cài sẵn 100% công cụ qua `.devcontainer/setup.sh` — bạn có thể bỏ qua phần cài đặt này và chuyển thẳng sang **Cách 1**. Các script Python lõi chỉ dùng thư viện chuẩn tích hợp sẵn của Python (không cần `requirements.txt`), chỉ cần cài `checkov`, `pyyaml`, `pytest` và `gitleaks`.

### Trên VS Code Windows (PowerShell)

```powershell
# 1. Cài nền tảng Python 3.12 và Git (bỏ qua nếu máy đã cài sẵn):
winget install Python.Python.3.12
winget install Git.Git

# 2. Tải mã nguồn dự án về máy và mở thư mục:
git clone https://github.com/Kingpza/iac-sec-remediation.git
cd iac-sec-remediation

# 3. Tạo môi trường ảo .venv và cài đặt Checkov, PyYAML, pytest, Gitleaks:
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install checkov pyyaml pytest
winget install Gitleaks.Gitleaks
```

*(Sau khi cài `Gitleaks` lần đầu, tắt tab Terminal cũ và mở tab Terminal mới để Windows nhận biến môi trường `gitleaks`).*

### Trên VS Code Linux / WSL (Ubuntu / Debian — Bash)

```bash
# 1. Cài Python, pip, git, curl:
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git curl

# 2. Tải mã nguồn về máy & tạo môi trường ảo:
git clone https://github.com/Kingpza/iac-sec-remediation.git && cd iac-sec-remediation
python3 -m venv .venv && source .venv/bin/activate

# 3. Cài Checkov, PyYAML, pytest, Gitleaks và cấp quyền chạy script:
pip install checkov pyyaml pytest
curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz | sudo tar -xz -C /usr/local/bin gitleaks
chmod +x scan_folder.sh scripts/*.sh
```

### Trên VS Code macOS (Terminal / Bash)

```bash
# 1. Cài Python, Git, Gitleaks qua Homebrew:
brew install python git gitleaks

# 2. Tải mã nguồn về máy & cài Checkov, PyYAML, pytest:
git clone https://github.com/Kingpza/iac-sec-remediation.git && cd iac-sec-remediation
python3 -m venv .venv && source .venv/bin/activate
pip install checkov pyyaml pytest
chmod +x scan_folder.sh scripts/*.sh
```

---

## Chạy test

Chạy bộ kiểm thử tự động (`pytest`) để kiểm tra các hàm xử lý trong `scripts/pipeline.py`:

```bash
pytest -q
```

---

## Cách 1: Chạy Trên GitHub Codespaces / Linux / macOS / WSL (Khuyên dùng khi Demo)

### 1.1. Chạy trọn bộ Demo 4 bước trên bộ mẫu có sẵn

1. Mở repository trên GitHub → nhấn **Code → Codespaces → Create codespace on main**; chờ 1–2 phút để `.devcontainer/setup.sh` cài đặt tự động **Checkov** và **Gitleaks**.
2. Chạy trọn bộ demo 4 bước (`[1/4]` Quét tĩnh → `[2/4]` Đối chiếu bộ chuẩn → `[3/4]` AI vá trên bản sao cô lập & quét lại kiểm chứng → `[4/4]` Tổng hợp báo cáo):
   ```bash
   rm -rf reports
   export GEMINI_API_KEY="KEY_CUA_BAN"
   bash scripts/demo_codespaces.sh
   ```

### 1.2. Quét & tự động vá một dự án khác bên ngoài (không dùng bộ lab có sẵn)

```bash
# Bước 1: Đưa dự án khác vào Codespaces (clone repo vào /tmp hoặc kéo thả thư mục vào thanh Explorer)
git clone https://github.com/ten-user/ten-du-an.git /tmp/du-an-khac

# Bước 2: Quét lỗi + sinh gợi ý sửa bằng Gemini API
export GEMINI_API_KEY="KEY_CUA_BAN"
bash scan_folder.sh /tmp/du-an-khac DU_AN_MOI

# Bước 3 (Tùy chọn): Cho AI tự động vá trên bản sao cô lập & quét lại kiểm chứng
python3 scripts/llm_remediate_and_verify.py --source /tmp/du-an-khac --out-workspace reports/llm_patched_preview --repo-id DU_AN_MOI

# Bước 4 (Tùy chọn): Nếu quét nhiều dự án liên tiếp, gộp bảng thống kê chung (AGGREGATE_SUMMARY.md)
bash scripts/aggregate_reports.sh
```

---

## Cách 2: Chạy Trên VS Code & Windows (PowerShell / CMD / File Explorer / Dev Container)

> **Lưu ý môi trường:** Chạy trên VS Code cục bộ (ổ cứng máy cá nhân) hoàn toàn độc lập, không ảnh hưởng tới dữ liệu đang mở trên GitHub Codespaces trừ khi bạn kết nối từ xa qua extension *GitHub Codespaces* hoặc đồng bộ bằng `git push`/`git pull`. Các script `.bat` đã bật sẵn `chcp 65001` và `PYTHONUTF8=1` để đọc trọn vẹn chú thích tiếng Việt có dấu.

### 2.1. Chạy trên VS Code Terminal (Windows PowerShell)

1. Mở thư mục dự án trong VS Code (**File → Open Folder...** → chọn `iac-sec-remediation`) và mở Terminal tích hợp bằng phím tắt ``Ctrl + ` `` (đảm bảo đã cài công cụ ở mục **Cài đặt và chạy** phía trên).
2. **Chạy trọn bộ Demo 4 bước trên bộ mẫu:**
   ```powershell
   Remove-Item -Recurse -Force reports -ErrorAction SilentlyContinue
   $env:GEMINI_API_KEY="KEY_CUA_BAN"
   .\scripts\demo_windows.bat
   ```
3. **Quét & tự động vá một dự án khác bất kỳ trên ổ đĩa:**
   ```powershell
   # Bước 1: Quét tĩnh phát hiện lỗi + sinh gợi ý khắc phục bằng Gemini
   $env:GEMINI_API_KEY="KEY_CUA_BAN"
   .\scan_folder.bat "D:\duong\dan\du-an-khac"

   # Bước 2 (Tùy chọn): Cho AI tự động vá trên bản sao cô lập & quét lại kiểm chứng
   python scripts\llm_remediate_and_verify.py --source "D:\duong\dan\du-an-khac" --out-workspace reports/llm_patched_preview --repo-id DU_AN_MOI
   ```

### 2.2. Các cách chạy nhanh khác trên Windows & VS Code

- **Windows File Explorer (Không cần gõ lệnh):** Kéo thả trực tiếp thư mục dự án cần kiểm tra vào biểu tượng tệp `scan_folder.bat`.
- **Windows Command Prompt (`cmd.exe`):**
  ```cmd
  cd /d D:\iac-sec-remediation
  set GEMINI_API_KEY=KEY_CUA_BAN
  scripts\demo_windows.bat
  ```
- **VS Code Dev Containers (Môi trường Docker cài sẵn công cụ y hệt Codespaces):** Cài Docker Desktop + extension **Dev Containers** → mở thư mục dự án → nhấn `Ctrl + Shift + P` → chọn **Dev Containers: Reopen in Container** → mở Terminal và chạy như **Cách 1**.

---

## Quy Tắc Xóa Kết Quả Chạy Thử & Dọn Dẹp Git (Tránh Mất Tệp Mới Chỉnh Sửa)

Chọn đúng lệnh xóa tùy theo tình huống để không vô tình xóa mất bộ dự án mẫu mới thay trong `labs/` hoặc các tệp đang sửa cục bộ:

### Trường hợp A — Chỉ xóa kết quả báo cáo cũ (`reports/`) để chạy lại demo *(Khuyên dùng)*

An toàn tuyệt đối cho mã nguồn: chỉ xóa thư mục `reports/` sinh ra từ lần chạy trước, **giữ nguyên 100%** các thay đổi bạn vừa sửa trong `labs/`, `scripts/` hoặc `README.md` chưa đẩy lên GitHub.

- **Windows PowerShell:**
  ```powershell
  Remove-Item -Recurse -Force reports -ErrorAction SilentlyContinue
  ```
- **GitHub Codespaces / Linux / macOS (Bash):**
  ```bash
  rm -rf reports
  ```

### Trường hợp B — Lưu và đẩy thay đổi mới lên GitHub (trước khi dùng `git reset`)

```powershell
git add .; git commit -m "Update"; git push origin main
//đưa reports lên git
git add -f reports/
git commit -m "Add demo reports"
git push origin main
```

### Trường hợp C — Đưa toàn bộ kho mã về đúng bản gốc trên GitHub

> **Cảnh báo:** Lệnh dưới đây sẽ **xóa vĩnh viễn mọi chỉnh sửa cục bộ chưa commit/push** (bao gồm cả bộ `labs/` mới nếu bạn chưa chạy Trường hợp B). Chỉ dùng khi muốn hủy toàn bộ thay đổi trên máy và tải lại bản chuẩn từ GitHub.

- **Windows PowerShell:**
  ```powershell
  git reset --hard; git clean -fdx; git pull
  ```
- **GitHub Codespaces / Linux / macOS (Bash):**
  ```bash
  git reset --hard && git clean -fdx && git pull
  ```

---

## Cách 3: Chạy Tự Động Trên GitHub Actions (CI/CD — RQ4)

### 3.1. Chạy trực tiếp trên kho mã này

Thêm secret `GEMINI_API_KEY` vào **Settings → Secrets and variables → Actions** (nếu muốn bật AI; nếu không có, hệ thống vẫn chạy quét tĩnh ổn định ở chế độ không dùng LLM):

- Vào tab **Actions → Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục → Run workflow**.
- Chọn `target_dir` (mặc định `labs/student-demo-vulnerable`), `after_dir` (mặc định `labs/student-demo-secure`), `llm_provider: auto`, `llm_model: gemini-2.5-flash-lite` và nhấn **Run workflow**.
- Xem báo cáo trực tiếp tại mục **Summary** (kèm khối **Nhật ký thực thi GitHub Actions (RQ4)** ghi nhận `Run ID`, cấu hình và thời gian chạy tính bằng giây) hoặc tải bộ báo cáo tại **Artifacts** (`iac-security-audit-reports`).

### 3.2. Nhúng Action vào một kho mã đồ án sinh viên khác

Tạo tệp `.github/workflows/check-iac.yml` trong kho mã đồ án bất kỳ để gọi trực tiếp Action của đề tài:

```yaml
name: Kiem tra bao mat ma ha tang IaC
on: [push, pull_request, workflow_dispatch]
jobs:
  iac-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Quet loi IaC va goi y khac phuc
        uses: Kingpza/iac-sec-remediation/.github/actions/iac-sec-scan@main
        with:
          target_path: "."
          repo_id: "DO_AN_SINH_VIEN"
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
```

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

## Danh Mục Báo Cáo Đầu Ra & Thao Tác Trình Chiếu Nhanh

- **Xem bảng biểu trực quan:** Mở các tệp `.md` trong thư mục `reports/` và nhấn tổ hợp phím **`Ctrl + Shift + V`** (Markdown Preview).
- **So sánh mã gốc vs mã AI đã vá:** Chuột phải tệp gốc (ví dụ trong `labs/student-demo-vulnerable/`) → **Select for Compare** → chuột phải tệp tương ứng trong `reports/llm_patched_preview/` → **Compare with Selected**.

| STT | Tệp / Thư mục đầu ra              | Nội dung trình bày khi demo                                                                      |
| :-: | :------------------------------------- | :-------------------------------------------------------------------------------------------------- |
|  1  | `reports/SUMMARY_REPORT.md`          | Danh sách lỗi phát hiện được (Checkov + Gitleaks) và gợi ý sửa chi tiết từ Gemini API. |
|  2  | `reports/LAB_VERIFY_REPORT.md`       | Đối chiếu bộ mẫu lỗi (`student-demo-vulnerable`) vs bộ chuẩn (`student-demo-secure`).   |
|  3  | `reports/LLM_VERIFICATION_REPORT.md` | Kết quả AI tự động vá trên bản sao cô lập & đo tỷ lệ vượt quét lại kiểm chứng.   |
|  4  | `reports/AGGREGATE_SUMMARY.md`       | Bảng tổng hợp thống kê khi quét nhiều kho mã đồ án sinh viên.                           |
|  5  | `reports/llm_patched_preview/`       | Thư mục chứa mã nguồn đã được AI tự động vá (giữ nguyên vẹn mã nguồn gốc).      |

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

| STT | Mã Finding (`finding_id`) | Quy tắc (`rule_id`) | Nhóm lỗi                              | Đúng bảo mật (0–2) | Khả thi / Giữ chức năng (0–2) | Không tạo lỗi mới (Có/Không) | Vượt quét lại | Nghi ngờ dương tính giả / Ghi chú |
| :-: | :--------------------------- | :--------------------- | :-------------------------------------- | :---------------------: | :--------------------------------: | :--------------------------------: | :---------------: | :-------------------------------------- |
|  1  | `...`                      | `CKV_AWS_24`         | Mở cổng / Quyền truy cập quá rộng |            -            |                 -                 |                 -                 |         -         | -                                       |
|  2  | `...`                      | `CKV_AWS_20`         | Kho lưu trữ công khai                |            -            |                 -                 |                 -                 |         -         | -                                       |
|  3  | `...`                      | `CKV_SECRET_2`       | Bí mật ghi cứng trong mã            |            -            |                 -                 |                 -                 |         -         | -                                       |

### Bảng đối chiếu Câu hỏi nghiên cứu (RQ1–RQ4) với sản phẩm đầu ra

| Câu hỏi nghiên cứu                                         | Thành phần / Script thực hiện                                                        | Đầu ra phục vụ báo cáo                                                   |
| :------------------------------------------------------------- | :--------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------- |
| **RQ1** (Phân bố nhóm lỗi trong tập khảo sát)     | `scripts/prepare_student_repos.py`, `scripts/pipeline.py --mode aggregate`           | `reports/AGGREGATE_SUMMARY.md`, `reports/aggregate_report.json`            |
| **RQ2** (Tỷ lệ gợi ý LLM vượt quét lại)          | `scripts/llm_remediate_and_verify.py`, `scripts/pipeline.py --mode verify`           | `reports/LLM_VERIFICATION_REPORT.md`, `reports/LAB_VERIFY_REPORT.md`       |
| **RQ3** (Đánh giá thủ công tính đúng & khả thi) | Đối chiếu `reports/SUMMARY_REPORT.md` với `reports/llm_patched_preview/`         | Bảng chấm thủ công theo biểu mẫu RQ3 ở trên                            |
| **RQ4** (Tích hợp & lặp lại trên GitHub Actions)    | `.github/actions/iac-sec-scan/action.yml`, `.github/workflows/iac-security-scan.yml` | GitHub Actions **Summary** (kèm thời gian chạy) & **Artifacts** |

---

## Thành viên và phần việc

- **Đề tài:** Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục (Nghiên cứu khoa học sinh viên 2026–2027 — Viện Công nghệ số, Trường Đại học Thủ Dầu Một).
- **Nhóm thực hiện:** Nhóm 15 – Lớp `D23CNTT04`
  - **Nguyễn Tấn Sang** – MSSV: `2324802010114`
  - **Lê Thanh Hoàng Phúc** – MSSV: `2324802010321`
- **Giảng viên hướng dẫn:** ThS. Nguyễn Đình Thọ.

| Thành viên | Nội dung công việc |
| :--- | :--- |
| **Nguyễn Tấn Sang** | • Nghiên cứu chuẩn OWASP IaC, phân loại 4 nhóm rủi ro trọng tâm và xây dựng bộ mã nguồn mẫu (`labs/` Vulnerable & Secure, `demo/`).<br>• Phát triển bộ quét mở rộng `ExtendedAppScanner` (Regex) cho các cấu hình bảo mật tầng ứng dụng.<br>• Xây dựng quy tắc chuẩn hóa, khử trùng lặp cảnh báo, phân loại mức độ nghiêm trọng và xuất báo cáo (JSON, Markdown).<br>• Xây dựng bước kiểm tra cú pháp và quét lại xác minh mã nguồn sau khi áp dụng bản vá. |
| **Lê Thanh Hoàng Phúc** | • Xây dựng lõi điều phối `pipeline.py` và tích hợp công cụ quét tĩnh Checkov (cấu hình IaC), Gitleaks (bí mật ghi cứng).<br>• Phát triển cơ chế ẩn danh, loại bỏ thông tin nhạy cảm trước khi gửi dữ liệu tới AI.<br>• Tích hợp Gemini API phân tích lỗi và tự động sinh bản vá trên bản sao mã nguồn.<br>• Xây dựng và cấu hình GitHub Actions, Composite Action để tự động hóa quy trình quét và sửa lỗi. |
| **Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc** | • Thiết kế kiến trúc tổng thể và thống nhất luồng dữ liệu giữa các module quét, xử lý và AI.<br>• Tích hợp đồng bộ các công cụ quét, pipeline xử lý và quy trình tự động hóa trên GitHub.<br>• Chạy kiểm thử toàn trình trên các dự án mẫu, thống kê và đối chiếu kết quả trước – sau khi khắc phục. |
<!-- Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc: Thiết kế kiến trúc tổng thể và bảng phân công Nhóm 15 -->
