# Hướng Dẫn Thực Hành Bộ Lab Bảo Mật Mã Hạ Tầng (IaC Security Lab)

Bộ lab đi kèm đề tài *"Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục"* gồm 2 phiên bản song song của cùng một dự án **Student Book Portal API**:

- `labs/student-demo-vulnerable/`: Phiên bản chứa các lỗi cấu hình bảo mật có chủ đích thường gặp trong đồ án điện toán đám mây.
- `labs/student-demo-secure/`: Phiên bản tham chiếu đã gia cố cấu hình (hardening) nhưng vẫn giữ nguyên đầy đủ tài nguyên và chức năng ứng dụng.

---

## 1. Danh mục lỗi cố ý trong bộ lab

| Thành phần | Tệp tin | Nhóm lỗi bảo mật | Lỗi cố ý trong `vulnerable` | Khắc phục tham chiếu trong `secure` |
| :--- | :--- | :--- | :--- | :--- |
| **Terraform (AWS)** | `terraform/main.tf` | Kho lưu trữ công khai; Mở cổng quá rộng; Cấu hình IaC khác | S3 bật `acl = "public-read"`, thiếu Public Access Block & mã hóa; Security Group mở cổng `22`, `5432`, `80` cho `0.0.0.0/0`; EC2 gắn IP công khai, EBS không mã hóa, bật IMDSv1 (`http_tokens = "optional"`). | Thêm `aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration` (KMS), `versioning`; thu hẹp CIDR về mạng nội bộ VPC; tắt public IP, mã hóa EBS và ép IMDSv2 (`http_tokens = "required"`). |
| **Kubernetes** | `k8s/deployment.yaml` | Mở cổng / Quyền truy cập quá rộng; Bí mật ghi cứng; Cấu hình IaC khác | Chạy trong namespace `default`; bật `hostNetwork`, `hostPID`, `hostIPC`, `privileged: true`, `runAsUser: 0`; ghi cứng `DB_PASSWORD`, `JWT_SECRET`, `STRIPE_API_KEY`; thiếu `resources`, `probes`, `NetworkPolicy`. | Tách `Namespace` riêng, thêm `NetworkPolicy`, chạy `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `drop: ["ALL"]`, thiết lập CPU/RAM limits & probes, tham chiếu bí mật qua `secretKeyRef`. |
| **Docker / Compose** | `Dockerfile`, `docker-compose.yml` | Mở cổng / Quyền truy cập quá rộng; Bí mật ghi cứng | Base image `:latest`, chạy `USER root`, mở cổng SSH `22`; container `privileged: true`, `network_mode: host`, mount `/var/run/docker.sock`, ghi cứng mật khẩu & AWS key. | Ghim phiên bản image (`node:20.18-alpine`), dùng `USER appuser` non-root, bổ sung `HEALTHCHECK`, bật `read_only: true`, `no-new-privileges:true`, truyền bí mật qua biến môi trường `${...}`. |
| **Ứng dụng & Cấu hình** | `.env`, `app/server.js`, `app/config/apiConfig.js` | Bí mật ghi cứng; Mở cổng / Quyền truy cập quá rộng | Lộ khóa AWS/JWT/DB password; lắng nghe `0.0.0.0`, mở CORS `*`, tắt xác thực TLS (`rejectUnauthorized: false`). | Loại bỏ `.env` khỏi mã nguồn, đọc bí mật từ `process.env`, giới hạn `ALLOWED_ORIGIN`, bật `rejectUnauthorized: true`. |

---

## 2. Quy trình thực hành 4 bước

1. **Bước 1 — Quét bản lỗi và đọc gợi ý khắc phục:**
   ```bash
   bash scan_folder.sh labs/student-demo-vulnerable LAB_VULN_01 auto
   ```
   Mở `reports/SUMMARY_REPORT.md` để phân tích phân bố 4 nhóm lỗi và đọc gợi ý do Gemini API đề xuất.
2. **Bước 2 — Chạy tự động vá bản sao cô lập & kiểm chứng quét lại:**
   ```bash
   python3 scripts/llm_remediate_and_verify.py \
     --source labs/student-demo-vulnerable \
     --out-workspace reports/llm_patched_preview \
     --repo-id LAB_LLM_AUTO \
     --llm-provider auto
   ```
   *(Dùng `--llm-provider gemini` nếu muốn ép gọi Gemini API, hoặc `--llm-provider none` khi chạy không có API key.)*
   Mở `reports/LLM_VERIFICATION_REPORT.md` và đối chiếu tệp trong `reports/llm_patched_preview/` với bản gốc.
3. **Bước 3 — Chấm thủ công mẫu gợi ý (RQ3):**
   Chọn tối thiểu 5 phát hiện đại diện từ các nhóm lỗi, chấm điểm theo 3 tiêu chí: *Đúng bảo mật (0–2)*, *Giữ chức năng / Khả thi (0–2)*, *Không tạo lỗi mới* và ghi chú trường hợp nghi ngờ dương tính giả theo biểu mẫu trong `README.md`.
4. **Bước 4 — Chạy Demo tổng thể đối chiếu `vulnerable` vs `secure` (và ghi nhận RQ4):**
   Chạy `bash scripts/demo_codespaces.sh` (hoặc `.\scripts\demo_windows.bat` trên Windows) để sinh đầy đủ 4 báo cáo trình diễn; nếu chạy trên GitHub Actions, lưu lại nhật ký chạy và thời gian thực thi trong mục **Summary** để phục vụ đánh giá RQ4.

<!-- Nguyễn Tấn Sang: Xây dựng bộ mã nguồn mẫu Vulnerable & Secure theo 4 nhóm rủi ro OWASP IaC -->

<!-- Nguyễn Tấn Sang: Bộ quét mở rộng ExtendedAppScanner (Regex) cho cấu hình bảo mật tầng ứng dụng -->
