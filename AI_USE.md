# Khai báo sử dụng công cụ AI (AI_USE)

## 1. Công cụ AI tích hợp trong sản phẩm
- **Công cụ:** Google Gemini API.
- **Mục đích:** Phân tích ngữ cảnh lỗi cấu hình IaC và bí mật ghi cứng đã làm sạch dữ liệu nhạy cảm, từ đó sinh gợi ý khắc phục và tạo bản vá trên bản sao cô lập.
- **Người kiểm tra lại:** Lê Thanh Hoàng Phúc (luồng gọi API, ẩn danh dữ liệu, áp dụng bản vá) và Nguyễn Tấn Sang (kiểm tra tính hợp lệ cấu hình và đối chiếu kết quả quét lại).
- **Cách kiểm tra:** Áp dụng bản vá trên bản sao độc lập (`reports/llm_patched_preview/`), kiểm tra cú pháp (`terraform validate`) và quét lại bằng Checkov, Gitleaks, ExtendedAppScanner.

## 2. Công cụ AI hỗ trợ hoàn thiện tài liệu và kiểm thử
- **Công cụ:** Google Gemini.
- **Mục đích:** Hỗ trợ rà soát bố cục `README.md` theo 7 mục chuẩn và xây dựng khung kiểm thử đơn vị `pytest` cho `scripts/pipeline.py`.
- **Người kiểm tra lại:** Nguyễn Tấn Sang và Lê Thanh Hoàng Phúc.
- **Cách kiểm tra:** Đối chiếu trực tiếp với mã nguồn thực tế, chạy `pytest -q` cục bộ và xác nhận trạng thái xanh trên GitHub Actions.

<!-- Nguyễn Tấn Sang: Khai báo minh bạch phạm vi sử dụng AI và kiểm thử xác minh -->
