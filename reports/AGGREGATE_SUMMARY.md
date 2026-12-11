# Thống kê Tổng hợp Nhiều Đồ án Sinh viên (Đã ẩn danh)

- **Số lượng đồ án đã quét:** `1`
- **Tổng số lỗi phát hiện:** `64`
- **Tỷ lệ vượt quét lại (trên tập có kiểm chứng):** `N/A`

## 1. Thống kê theo loại lỗi trên toàn bộ tập đồ án

| Nhóm lỗi | Số lượng | Tỷ lệ (%) |
|---|---:|---:|
| Mở cổng / Quyền truy cập quá rộng | 19 | 29.69% |
| Kho lưu trữ công khai | 2 | 3.12% |
| Bí mật ghi cứng trong mã | 12 | 18.75% |
| Cấu hình bảo mật IaC khác | 31 | 48.44% |

## 2. Thống kê theo từng đồ án (`repo_id`)

| Repo ID | Chế độ | Số lỗi (Before) | Vượt quét lại | Tỷ lệ vượt |
|---|---|---:|---:|---:|
| `LAB_VULN_01` | `scan` | 64 | - | N/A |

## 3. Top quy tắc vi phạm phổ biến

| Công cụ | Mã quy tắc | Nhóm lỗi | Số lượt vi phạm |
|---|---|---|---:|
| Checkov | `CKV_SECRET_6` | Bí mật ghi cứng trong mã | 5 |
| ExtendedAppScanner | `EXT_BIND_ALL` | Mở cổng / Quyền truy cập quá rộng | 4 |
| Checkov | `CKV_K8S_21` | Cấu hình bảo mật IaC khác | 2 |
| Checkov | `CKV_SECRET_2` | Bí mật ghi cứng trong mã | 2 |
| ExtendedAppScanner | `EXT_SSL_DISABLED` | Mở cổng / Quyền truy cập quá rộng | 2 |
| Checkov | `CKV_AWS_23` | Mở cổng / Quyền truy cập quá rộng | 1 |
| Checkov | `CKV_AWS_382` | Mở cổng / Quyền truy cập quá rộng | 1 |
| Checkov | `CKV_AWS_24` | Mở cổng / Quyền truy cập quá rộng | 1 |
| Checkov | `CKV_AWS_260` | Mở cổng / Quyền truy cập quá rộng | 1 |
| Checkov | `CKV_AWS_126` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV_AWS_135` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV_AWS_88` | Mở cổng / Quyền truy cập quá rộng | 1 |
| Checkov | `CKV_AWS_79` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV_AWS_8` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV2_AWS_41` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV2_AWS_62` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV2_AWS_6` | Kho lưu trữ công khai | 1 |
| Checkov | `CKV2_AWS_61` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV_AWS_18` | Cấu hình bảo mật IaC khác | 1 |
| Checkov | `CKV_AWS_144` | Cấu hình bảo mật IaC khác | 1 |

<!-- Nguyễn Tấn Sang: Quy tắc chuẩn hóa, khử trùng lặp cảnh báo và xuất báo cáo JSON, Markdown -->

<!-- Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc: Thống kê và đối chiếu kết quả trước - sau khi khắc phục -->
