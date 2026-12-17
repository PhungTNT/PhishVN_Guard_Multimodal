# PhishVN Guard — Tiện ích Chrome (Manifest V3)

Tiện ích mở rộng trình duyệt bảo vệ người dùng khỏi website giả mạo, thu thập tự động URL, nội dung DOM và ảnh chụp vùng hiển thị (`viewport`), gửi về dịch vụ phân tích cục bộ tại `http://127.0.0.1:8000/v1/analyze` kèm token xác thực.

## Hướng dẫn cài đặt và sử dụng
1. Khởi động dịch vụ phân tích cục bộ:
   ```powershell
   $env:PHISHVN_API_TOKEN="phishvn_guard_local_demo_token_2026_v1"
   uvicorn api.main:app --host 127.0.0.1 --port 8000
   ```
2. Mở Chrome tại `chrome://extensions`, bật **Developer mode**, chọn **Load unpacked** và trỏ vào thư mục `extension/`.
