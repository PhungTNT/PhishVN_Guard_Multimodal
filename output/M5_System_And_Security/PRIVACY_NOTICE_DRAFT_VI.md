# Thông báo quyền riêng tư — dự thảo, cần duyệt trước phát hành

PhishVN Guard Extension tự động gửi **origin HTTP(S)** của tab đang mở (scheme + hostname + port, không gồm đường dẫn/query/fragment) đến API HTTPS do nhóm quản lý. Dữ liệu này vẫn có thể tiết lộ tên miền người dùng truy cập. Phiên bản này **không thu cookie, mật khẩu, nội dung DOM, ảnh chụp hoặc OTP**.

Máy chủ nhận request và có thể xử lý địa chỉ IP trong quá trình vận hành, rate limit hoặc nhật ký hạ tầng của nhà cung cấp; nhóm phải xác định thời hạn lưu và xóa log, chính sách quyền truy cập và cơ sở pháp lý trước khi phát hành. Chưa tuyên bố không lưu dữ liệu khi chưa kiểm tra cấu hình Render.

Không gửi dữ liệu trang nhạy cảm sang bên thứ ba ở bản này. Nếu bổ sung mô hình đa phương thức hoặc threat feed ngoài, phải cập nhật thông báo và xin quyền phù hợp. Phishing detection không bảo đảm phát hiện mọi nguy cơ; âm tính không có nghĩa an toàn.

**Cần điền trước khi phát hành:** đơn vị chịu trách nhiệm, email hỗ trợ, thời hạn lưu, quy trình yêu cầu xóa dữ liệu và nhà cung cấp dịch vụ.
