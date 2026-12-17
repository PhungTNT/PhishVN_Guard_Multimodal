# Đo E10 và chất lượng phát hiện (không làm giả kết quả)

1. Chuẩn bị **CSV có nhãn đã kiểm chứng** với cột `url,label`: `label=1` phishing xác nhận, `label=0` website hợp lệ. Không lưu URL chứa token/query bí mật. Không đưa URL phishing thật lên public repository.
2. Lấy HTTPS server đã cài xong và qua kiểm tra `/health`.
3. Trên máy cá nhân với Python 3.11+:

```powershell
cd "$HOME\Desktop\phishvn-guard"
python evaluation/evaluate_server.py --csv "C:\DU_LIEU\test_labels.csv" --server https://TEN-MAY-CHU-THAT.vn --limit 500 --out evaluation/results/e10
```

4. Lệnh tạo hai file `e10.csv` (mỗi URL một dòng) và `e10.json` (confusion matrix, precision/recall/F1/FPR, p50/p95/p99 HTTP latency). Do repo .gitignore bỏ qua CSV, lưu chứng cứ ở drive riêng theo quyền dữ liệu.
5. E10 chuẩn còn phải đo trên **ít nhất 500 trang** theo điều kiện máy CPU thực tế, gồm thời gian thu thập dữ liệu/nhánh AI (nếu có), không được gộp thống kê HTTP-only thành E10 full-stack khi M2/M4 còn thiếu.
6. Chỉ tính đánh giá model thật khi server đã nạp model M4. Với heuristic, báo rõ `heuristic-1.0.0` là baseline, **không ghi là AI đa phương thức**.

Công cụ chỉ gọi endpoint PhishVN server, KHÔNG mở trang phishing bằng trình duyệt, KHÔNG gửi DOM/cookie/ảnh. URL được rút gọn về scheme + hostname.
