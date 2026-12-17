# Kiểm tra dữ liệu đa phương thức M2 → M3 → M4

Chạy sau khi Thịnh/Linh giao dataset đã được phép thu thập. KHÔNG chạy crawler trên các trang lừa đảo ngoài sandbox để tạo file này.

```powershell
cd <THU_MUC_REPO_CUA_BAN>
python -m integration.validate_dataset --manifest data/manifest.csv --data-root data --out evaluation/dataset_validation.json
```

**Cột bắt buộc:** `sample_id,url,label,split,dom_path,screenshot_path,observed_at`.
`label`: `phishing`, `legitimate`, hoặc `uncertain`; `split`: `train`, `val`, `test`; thời gian ISO-8601.
`dom_path`, `screenshot_path` là đường dẫn tương đối bên trong `--data-root`. `feature_path` tùy chọn do Linh tạo.

**Ý nghĩa:** Công cụ báo thiếu ảnh/DOM, nhãn không hợp lệ, sample trùng, hostname nằm trên nhiều tập. Không phải kết quả E5/E6/E7. Phải bổ sung kiểm tra eTLD+1 bằng Public Suffix List, đối chiếu 2 người gán nhãn, kiểm tra thời gian để có phân chia chuẩn nghiên cứu.

**Hợp đồng M4 cho Bảo:** `models/interface.py` định nghĩa `predict(url,dom,image_bytes,infrastructure)`; khi có weights cần trả nhãn, điểm và lý do đã đánh giá. Trước khi Bảo bàn giao mô hình đầy đủ, backend URL-only không được xem là phát hiện đa phương thức.
