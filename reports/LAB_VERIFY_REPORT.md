# Báo cáo: Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục

- **Tên sản phẩm / dự án được quét:** **`student-demo-vulnerable`**
- **Kết quả quét:** **`PHÁT HIỆN 64 LỖI BẢO MẬT`**
- **Mã dự án (`repo_id`):** `LAB_VERIFY_REF`
- **Chế độ chạy:** `Kiểm chứng trước/sau`
- **Thời gian:** `2026-12-08T12:54:58.237508+00:00`
- **Phiên bản công cụ & mô hình:** `Checkov 3.4.7` | `Gitleaks 8.30.1` | `LLM: Không dùng (chỉ quét tĩnh)`
- **Phạm vi tệp quét:** `6` tệp IaC (`96` đạt, `54` vi phạm) | `4` tệp mã nguồn/cấu hình mở rộng | `0` tệp khác
- **Tổng phát hiện ban đầu:** `64`
- **Tổng phát hiện sau sửa:** `5`
- **Số lỗi đã áp dụng sửa & quét lại hợp lệ:** `64` (không áp dụng được: `0`)
- **Số lỗi vượt quét lại:** `60`
- **Số lỗi còn tồn tại:** `4`
- **Cảnh báo mới phát sinh sau sửa:** `1`
- **Tỷ lệ vượt quét lại:** **`93.75%`**

## 1. Bảng thống kê lỗi cấu hình theo loại

| Nhóm lỗi | Số lượng ban đầu | Tỷ lệ (%) | Vượt quét lại | Còn tồn tại | Tỷ lệ vượt (%) |
|---|---:|---:|---:|---:|---:|
| Mở cổng / Quyền truy cập quá rộng | 19 | 29.69% | 19 | 0 | 100.0% |
| Kho lưu trữ công khai | 2 | 3.12% | 2 | 0 | 100.0% |
| Bí mật ghi cứng trong mã | 12 | 18.75% | 12 | 0 | 100.0% |
| Cấu hình bảo mật IaC khác | 31 | 48.44% | 27 | 4 | 87.1% |

## 2. Bảng thống kê theo quy tắc kiểm tra

| Công cụ | Mã quy tắc | Nhóm lỗi | Mô tả | Số lượng | Vượt quét lại |
|---|---|---|---|---:|---:|
| Checkov | `CKV_SECRET_6` | Bí mật ghi cứng trong mã | Phát hiện chuỗi bí mật có độ ngẫu nhiên cao (high entropy) trong mã | 5 | 5/5 |
| ExtendedAppScanner | `EXT_BIND_ALL` | Mở cổng / Quyền truy cập quá rộng | Ứng dụng lắng nghe mọi địa chỉ (0.0.0.0) hoặc mở CORS '*' | 4 | 4/4 |
| Checkov | `CKV_K8S_21` | Cấu hình bảo mật IaC khác | Không dùng namespace mặc định (default) trong Kubernetes | 2 | 2/2 |
| Checkov | `CKV_SECRET_2` | Bí mật ghi cứng trong mã | Phát hiện AWS Access Key ghi cứng trong mã | 2 | 2/2 |
| ExtendedAppScanner | `EXT_SSL_DISABLED` | Mở cổng / Quyền truy cập quá rộng | Tắt kiểm tra chứng chỉ bảo mật TLS/SSL (verify=False) | 2 | 2/2 |
| Checkov | `CKV2_AWS_41` | Cấu hình bảo mật IaC khác | Gắn IAM role cho EC2 instance | 1 | 0/1 |
| Checkov | `CKV2_AWS_6` | Kho lưu trữ công khai | S3 bucket phải có cấu hình Public Access Block | 1 | 1/1 |
| Checkov | `CKV2_AWS_61` | Cấu hình bảo mật IaC khác | S3 bucket cần có cấu hình vòng đời (lifecycle) | 1 | 1/1 |
| Checkov | `CKV2_AWS_62` | Cấu hình bảo mật IaC khác | S3 bucket nên bật thông báo sự kiện (event notifications) | 1 | 0/1 |
| Checkov | `CKV2_K8S_6` | Cấu hình bảo mật IaC khác | Pod cần có NetworkPolicy kiểm soát lưu lượng mạng đi kèm | 1 | 1/1 |
| Checkov | `CKV_AWS_126` | Cấu hình bảo mật IaC khác | Bật giám sát chi tiết (detailed monitoring) cho EC2 | 1 | 1/1 |
| Checkov | `CKV_AWS_135` | Cấu hình bảo mật IaC khác | Bật tối ưu EBS cho EC2 instance | 1 | 1/1 |
| Checkov | `CKV_AWS_144` | Cấu hình bảo mật IaC khác | Bật sao lưu liên vùng (cross-region replication) cho S3 bucket | 1 | 0/1 |
| Checkov | `CKV_AWS_145` | Cấu hình bảo mật IaC khác | Mã hóa S3 bucket mặc định bằng KMS | 1 | 1/1 |
| Checkov | `CKV_AWS_18` | Cấu hình bảo mật IaC khác | Bật ghi nhật ký truy cập (access logging) cho S3 bucket | 1 | 0/1 |
| Checkov | `CKV_AWS_20` | Kho lưu trữ công khai | S3 bucket không được dùng ACL cho phép ĐỌC công khai | 1 | 1/1 |
| Checkov | `CKV_AWS_21` | Cấu hình bảo mật IaC khác | Bật lưu phiên bản (versioning) cho S3 bucket | 1 | 1/1 |
| Checkov | `CKV_AWS_23` | Mở cổng / Quyền truy cập quá rộng | Mỗi Security Group và rule cần có mô tả (description) | 1 | 1/1 |
| Checkov | `CKV_AWS_24` | Mở cổng / Quyền truy cập quá rộng | Không mở cổng SSH (22) từ toàn Internet (0.0.0.0/0) | 1 | 1/1 |
| Checkov | `CKV_AWS_260` | Mở cổng / Quyền truy cập quá rộng | Không mở cổng HTTP (80) từ toàn Internet (0.0.0.0/0) | 1 | 1/1 |
| Checkov | `CKV_AWS_382` | Mở cổng / Quyền truy cập quá rộng | Không mở toàn bộ lưu lượng đi ra (egress 0.0.0.0/0 port -1) | 1 | 1/1 |
| Checkov | `CKV_AWS_79` | Cấu hình bảo mật IaC khác | Bắt buộc dùng IMDSv2 (http_tokens = required) cho EC2 | 1 | 1/1 |
| Checkov | `CKV_AWS_8` | Cấu hình bảo mật IaC khác | Đảm bảo all data stored in the Launch configuration or instance Elastic Blocks Store is securely encrypted | 1 | 1/1 |
| Checkov | `CKV_AWS_88` | Mở cổng / Quyền truy cập quá rộng | EC2 instance không nên gán địa chỉ IP công khai | 1 | 1/1 |
| Checkov | `CKV_DOCKER_1` | Mở cổng / Quyền truy cập quá rộng | Không mở cổng SSH (22) trong Dockerfile | 1 | 1/1 |
| Checkov | `CKV_DOCKER_2` | Cấu hình bảo mật IaC khác | Bổ sung HEALTHCHECK cho Dockerfile | 1 | 1/1 |
| Checkov | `CKV_DOCKER_7` | Cấu hình bảo mật IaC khác | Không dùng tag :latest cho base image trong Dockerfile | 1 | 1/1 |
| Checkov | `CKV_DOCKER_8` | Cấu hình bảo mật IaC khác | Đảm bảo the last USER is not root | 1 | 1/1 |
| Checkov | `CKV_K8S_10` | Cấu hình bảo mật IaC khác | Thiết lập giới hạn tối thiểu CPU (CPU requests) cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_11` | Cấu hình bảo mật IaC khác | Thiết lập giới hạn tối đa CPU (CPU limits) cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_12` | Cấu hình bảo mật IaC khác | Thiết lập giới hạn tối thiểu RAM (Memory requests) cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_13` | Cấu hình bảo mật IaC khác | Thiết lập giới hạn tối đa RAM (Memory limits) cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_14` | Cấu hình bảo mật IaC khác | Cố định tag image Kubernetes, không dùng :latest hoặc để trống | 1 | 1/1 |
| Checkov | `CKV_K8S_16` | Mở cổng / Quyền truy cập quá rộng | Không chạy container Kubernetes ở chế độ đặc quyền (privileged) | 1 | 1/1 |
| Checkov | `CKV_K8S_17` | Cấu hình bảo mật IaC khác | Containers should not share the host process ID namespace | 1 | 1/1 |
| Checkov | `CKV_K8S_18` | Cấu hình bảo mật IaC khác | Containers should not share the host IPC namespace | 1 | 1/1 |
| Checkov | `CKV_K8S_19` | Cấu hình bảo mật IaC khác | Containers should not share the host network namespace | 1 | 1/1 |
| Checkov | `CKV_K8S_20` | Mở cổng / Quyền truy cập quá rộng | Không cho phép leo thang đặc quyền (allowPrivilegeEscalation) | 1 | 1/1 |
| Checkov | `CKV_K8S_22` | Cấu hình bảo mật IaC khác | Dùng hệ thống tệp chỉ đọc (readOnlyRootFilesystem) cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_23` | Mở cổng / Quyền truy cập quá rộng | Hạn chế chạy container với quyền root | 1 | 1/1 |
| Checkov | `CKV_K8S_28` | Mở cổng / Quyền truy cập quá rộng | Loại bỏ quyền mạng NET_RAW khỏi container | 1 | 1/1 |
| Checkov | `CKV_K8S_29` | Cấu hình bảo mật IaC khác | Áp dụng securityContext cho Pod và container | 1 | 1/1 |
| Checkov | `CKV_K8S_31` | Cấu hình bảo mật IaC khác | Thiết lập seccomp profile (docker/default hoặc runtime/default) | 1 | 1/1 |
| Checkov | `CKV_K8S_37` | Mở cổng / Quyền truy cập quá rộng | Hạn chế cấp thêm Linux capabilities cho container | 1 | 1/1 |
| Checkov | `CKV_K8S_38` | Mở cổng / Quyền truy cập quá rộng | Chỉ mount Service Account Token khi thực sự cần thiết | 1 | 1/1 |
| Checkov | `CKV_K8S_40` | Mở cổng / Quyền truy cập quá rộng | Chạy container với UID cao để tránh xung đột với máy chủ | 1 | 1/1 |
| Checkov | `CKV_K8S_43` | Cấu hình bảo mật IaC khác | Nên dùng image digest (SHA256) thay cho tag thông thường | 1 | 1/1 |
| Checkov | `CKV_K8S_8` | Cấu hình bảo mật IaC khác | Cấu hình Liveness Probe cho container Kubernetes | 1 | 1/1 |
| Checkov | `CKV_K8S_9` | Cấu hình bảo mật IaC khác | Cấu hình Readiness Probe cho container Kubernetes | 1 | 1/1 |
| Checkov | `CKV_SECRET_4` | Bí mật ghi cứng trong mã | Basic Auth Credentials | 1 | 1/1 |
| ExtendedAppScanner | `EXT_HARDCODED_SECRET` | Bí mật ghi cứng trong mã | Nghi ngờ ghi cứng mật khẩu, secret key hoặc chuỗi kết nối DB chứa mật khẩu | 1 | 1/1 |
| Gitleaks | `gcp-api-key` | Bí mật ghi cứng trong mã | Uncovered a GCP API key, which could lead to unauthorized access to Google Cloud services and data breaches. | 1 | 1/1 |
| Gitleaks | `generic-api-key` | Bí mật ghi cứng trong mã | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. | 1 | 1/1 |
| Gitleaks | `stripe-access-token` | Bí mật ghi cứng trong mã | Found a Stripe Access Token, posing a risk to payment processing services and sensitive financial data. | 1 | 1/1 |

## 3. Chi tiết phát hiện & Gợi ý khắc phục (đã ẩn danh)

| ID | Công cụ | Nhóm lỗi | Quy tắc | Tệp & Dòng | Trạng thái quét lại | Nguồn gợi ý | Tóm tắt gợi ý | Mã đã làm sạch |
|---|---|---|---|---|---|---|---|---|
| `LAB_VERIFY_REF_CKV_AWS_23_L22` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_AWS_23` | `terraform/main.tf:22` | Đạt quét lại | Đã tắt AI | - | `resource "aws_security_group" "api_sg" { name = "student-api-sg" description = "Insecure open security group for stud...` |
| `LAB_VERIFY_REF_CKV_AWS_382_L22` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_AWS_382` | `terraform/main.tf:22` | Đạt quét lại | Đã tắt AI | - | `resource "aws_security_group" "api_sg" { name = "student-api-sg" description = "Insecure open security group for stud...` |
| `LAB_VERIFY_REF_CKV_AWS_24_L22` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_AWS_24` | `terraform/main.tf:22` | Đạt quét lại | Đã tắt AI | - | `resource "aws_security_group" "api_sg" { name = "student-api-sg" description = "Insecure open security group for stud...` |
| `LAB_VERIFY_REF_CKV_AWS_260_L22` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_AWS_260` | `terraform/main.tf:22` | Đạt quét lại | Đã tắt AI | - | `resource "aws_security_group" "api_sg" { name = "student-api-sg" description = "Insecure open security group for stud...` |
| `LAB_VERIFY_REF_CKV_AWS_126_L56` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_126` | `terraform/main.tf:56` | Đạt quét lại | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV_AWS_135_L56` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_135` | `terraform/main.tf:56` | Đạt quét lại | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV_AWS_88_L56` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_AWS_88` | `terraform/main.tf:56` | Đạt quét lại | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV_AWS_79_L56` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_79` | `terraform/main.tf:56` | Đạt quét lại | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV_AWS_8_L56` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_8` | `terraform/main.tf:56` | Đạt quét lại | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV2_AWS_41_L56` | Checkov | Cấu hình bảo mật IaC khác | `CKV2_AWS_41` | `terraform/main.tf:56` | Chưa khắc phục | Đã tắt AI | - | `resource "aws_instance" "api_server" { ami = "ami-0c55b159cbfafe1f0" instance_type = "t3.micro" associate_public_ip_a...` |
| `LAB_VERIFY_REF_CKV2_AWS_62_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV2_AWS_62` | `terraform/main.tf:16` | Chưa khắc phục | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV2_AWS_6_L16` | Checkov | Kho lưu trữ công khai | `CKV2_AWS_6` | `terraform/main.tf:16` | Đạt quét lại | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV2_AWS_61_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV2_AWS_61` | `terraform/main.tf:16` | Đạt quét lại | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_AWS_18_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_18` | `terraform/main.tf:16` | Chưa khắc phục | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_AWS_144_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_144` | `terraform/main.tf:16` | Chưa khắc phục | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_AWS_21_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_21` | `terraform/main.tf:16` | Đạt quét lại | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_AWS_145_L16` | Checkov | Cấu hình bảo mật IaC khác | `CKV_AWS_145` | `terraform/main.tf:16` | Đạt quét lại | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_AWS_20_L16` | Checkov | Kho lưu trữ công khai | `CKV_AWS_20` | `terraform/main.tf:16` | Đạt quét lại | Đã tắt AI | - | `resource "aws_s3_bucket" "student_uploads" { bucket = "student-capstone-api-uploads" acl = "public-read" }` |
| `LAB_VERIFY_REF_CKV_K8S_20_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_20` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_11_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_11` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_10_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_10` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_21_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_21` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_28_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_28` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_43_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_43` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_14_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_14` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_8_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_8` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_13_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_13` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_12_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_12` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_37_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_37` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_29_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_29` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_16_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_16` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_9_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_9` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_22_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_22` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_23_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_23` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_40_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_40` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_31_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_31` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_38_L1` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_K8S_38` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_19_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_19` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_18_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_18` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_17_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_17` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_K8S_21_L40` | Checkov | Cấu hình bảo mật IaC khác | `CKV_K8S_21` | `k8s/deployment.yaml:40` | Đạt quét lại | Đã tắt AI | - | `apiVersion: v1 kind: Service metadata: name: student-portal-api-service spec: type: LoadBalancer selector: app: stude...` |
| `LAB_VERIFY_REF_CKV2_K8S_6_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV2_K8S_6` | `k8s/deployment.yaml:1` | Đạt quét lại | Đã tắt AI | - | `apiVersion: apps/v1 kind: Deployment metadata: name: student-portal-api labels: app: student-portal-api spec: replica...` |
| `LAB_VERIFY_REF_CKV_DOCKER_7_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_DOCKER_7` | `Dockerfile:1` | Đạt quét lại | Đã tắt AI | - | `FROM node:latest` |
| `LAB_VERIFY_REF_CKV_DOCKER_1_L7` | Checkov | Mở cổng / Quyền truy cập quá rộng | `CKV_DOCKER_1` | `Dockerfile:7` | Đạt quét lại | Đã tắt AI | - | `EXPOSE 22 3000` |
| `LAB_VERIFY_REF_CKV_DOCKER_8_L3` | Checkov | Cấu hình bảo mật IaC khác | `CKV_DOCKER_8` | `Dockerfile:3` | Đạt quét lại | Đã tắt AI | - | `USER root` |
| `LAB_VERIFY_REF_CKV_DOCKER_2_L1` | Checkov | Cấu hình bảo mật IaC khác | `CKV_DOCKER_2` | `Dockerfile:1` | Đạt quét lại | Đã tắt AI | - | `FROM node:latest WORKDIR /usr/src/app USER root COPY app/package*.json ./ RUN npm install COPY app/ . EXPOSE 22 3000 ...` |
| `LAB_VERIFY_REF_CKV_SECRET_2_L7` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_2` | `.env:7` | Đạt quét lại | Đã tắt AI | - | `AWS_ACCESS_KEY_ID=AKIAI**********` |
| `LAB_VERIFY_REF_CKV_SECRET_2_L8` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_2` | `.env:8` | Đạt quét lại | Đã tắt AI | - | `AWS_SECRET_ACCESS_KEY=<REDACTED_SECRET>` |
| `LAB_VERIFY_REF_CKV_SECRET_6_L6` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_6` | `app/config/apiConfig.js:6` | Đạt quét lại | Đã tắt AI | - | `jwtSecret: "studen**********",` |
| `LAB_VERIFY_REF_CKV_SECRET_6_L7` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_6` | `app/config/apiConfig.js:7` | Đạt quét lại | Đã tắt AI | - | `geminiApiKey: "AIzaSy**********",` |
| `LAB_VERIFY_REF_CKV_SECRET_6_L8` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_6` | `app/config/apiConfig.js:8` | Đạt quét lại | Đã tắt AI | - | `paymentGatewaySecret: "pay_de**********",` |
| `LAB_VERIFY_REF_CKV_SECRET_6_L9` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_6` | `app/config/apiConfig.js:9` | Đạt quét lại | Đã tắt AI | - | `githubToken: "ghp_12**********",` |
| `LAB_VERIFY_REF_CKV_SECRET_4_L10` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_4` | `app/config/apiConfig.js:10` | Đạt quét lại | Đã tắt AI | - | `databaseUrl: "postgresql://dbadmin:Super**********@db.internal:5432/student_portal",` |
| `LAB_VERIFY_REF_CKV_SECRET_6_L32` | Checkov | Bí mật ghi cứng trong mã | `CKV_SECRET_6` | `docker-compose.yml:32` | Đạt quét lại | Đã tắt AI | - | `POSTGRES_PASSWORD:<REDACTED_SECRET>` |
| `LAB_VERIFY_REF_stripe-access-token_L38` | Gitleaks | Bí mật ghi cứng trong mã | `stripe-access-token` | `k8s/deployment.yaml:38` | Đạt quét lại | Đã tắt AI | - | `<REDACTED_API_KEY>"` |
| `LAB_VERIFY_REF_gcp-api-key_L7` | Gitleaks | Bí mật ghi cứng trong mã | `gcp-api-key` | `app/config/apiConfig.js:7` | Đạt quét lại | Đã tắt AI | - | `AIzaSyDummyLeakedKeyForThesisDemo123456"` |
| `LAB_VERIFY_REF_generic-api-key_L6` | Gitleaks | Bí mật ghi cứng trong mã | `generic-api-key` | `app/config/apiConfig.js:6` | Đạt quét lại | Đã tắt AI | - | `jwtSecret: "student_capstone_jwt_secret_2026"` |
| `LAB_VERIFY_REF_EXT_BIND_ALL_L3` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_BIND_ALL` | `.env:3` | Đạt quét lại | Đã tắt AI | - | `HOST=0.0.0.0` |
| `LAB_VERIFY_REF_EXT_SSL_DISABLED_L44` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_SSL_DISABLED` | `app/server.js:44` | Đạt quét lại | Đã tắt AI | - | `const agent = new https.Agent({ rejectUnauthorized: false });` |
| `LAB_VERIFY_REF_EXT_BIND_ALL_L48` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_BIND_ALL` | `app/server.js:48` | Đạt quét lại | Đã tắt AI | - | `app.listen(apiConfig.port, '0.0.0.0', () => {` |
| `LAB_VERIFY_REF_EXT_BIND_ALL_L49` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_BIND_ALL` | `app/server.js:49` | Đạt quét lại | Đã tắt AI | - | `console.log('Vulnerable API Server running on 0.0.0.0:${apiConfig.port}');` |
| `LAB_VERIFY_REF_EXT_BIND_ALL_L4` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_BIND_ALL` | `app/config/apiConfig.js:4` | Đạt quét lại | Đã tắt AI | - | `host: "0.0.0.0",` |
| `LAB_VERIFY_REF_EXT_HARDCODED_SECRET_L10` | ExtendedAppScanner | Bí mật ghi cứng trong mã | `EXT_HARDCODED_SECRET` | `app/config/apiConfig.js:10` | Đạt quét lại | Đã tắt AI | - | `databaseUrl: "postgresql://dbadmin:SuperSecretPassword123@db.internal:5432/student_portal",` |
| `LAB_VERIFY_REF_EXT_SSL_DISABLED_L12` | ExtendedAppScanner | Mở cổng / Quyền truy cập quá rộng | `EXT_SSL_DISABLED` | `app/config/apiConfig.js:12` | Đạt quét lại | Đã tắt AI | - | `rejectUnauthorized: false` |

## 4. Các lỗi chưa vượt qua lần quét lại

| ID | Quy tắc | Tệp & Dòng | Mô tả |
|---|---|---|---|
| `LAB_VERIFY_REF_CKV2_AWS_41_L56` | `CKV2_AWS_41` | `terraform/main.tf:56` | Gắn IAM role cho EC2 instance |
| `LAB_VERIFY_REF_CKV2_AWS_62_L16` | `CKV2_AWS_62` | `terraform/main.tf:16` | S3 bucket nên bật thông báo sự kiện (event notifications) |
| `LAB_VERIFY_REF_CKV_AWS_18_L16` | `CKV_AWS_18` | `terraform/main.tf:16` | Bật ghi nhật ký truy cập (access logging) cho S3 bucket |
| `LAB_VERIFY_REF_CKV_AWS_144_L16` | `CKV_AWS_144` | `terraform/main.tf:16` | Bật sao lưu liên vùng (cross-region replication) cho S3 bucket |

## 5. Cảnh báo mới phát sinh sau khi sửa

| Quy tắc | Nhóm lỗi | Tệp & Dòng | Mô tả |
|---|---|---|---|
| `CKV_K8S_35` | Cấu hình bảo mật IaC khác | `k8s/deployment.yaml:1` | Ưu tiên mount Secret dạng tệp thay vì biến môi trường |
