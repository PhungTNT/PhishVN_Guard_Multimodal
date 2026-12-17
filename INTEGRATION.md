# Integration Contracts — PhishVN Guard

## Hợp đồng theo vai trò

### Gia Bảo (models/)
- **Đã hoàn thành**: `models.interface.Detector.predict(url, dom, image_bytes, infrastructure) → dict`
- Detector hiện tại: heuristic rule-based (`MODEL_VERSION = "heuristic-1.0.0"`).
- `confidence` là điểm heuristic tổng hợp — **KHÔNG** phải xác suất từ mô hình ML đã huấn luyện.
- `is_mock=false` sau khi detector load thành công. Tiểu Phụng **không** hiển thị điều này như "AI đã chạy".
- **Data pipeline**: `PhishVNLoader` (đọc CSV/JSON/JSONL) + `DatasetSplitter` (train/val/test).
- Khi có dataset thật: cần báo cáo quy trình split và kết quả eval thật trước khi tuyên bố ML.

### Tiểu Phụng (api/)
- `POST /v1/analyze`: nhận `token`, `url`, `dom` (optional), `viewport_image` (optional).
- Schema đầy đủ trong `contracts/api-contract.json` — **không thay đổi** mà không thông báo.
- `build_real_result()` trong `api/main.py` gọi `detector.predict()` và ánh xạ sang `AnalyzeResponse`.
- `infrastructure=None` hiện tại — Thùy Linh sẽ truyền dict DNS/WHOIS/TLS khi sẵn sàng.
- Thay đổi contract cần: (1) đề xuất bằng văn bản, (2) Gia Bảo + Tiểu Phụng duyệt, (3) bump schema_version.

### Thùy Linh (sandbox/)
- Implement `sandbox.interface.InfrastructureProvider.lookup_cached(domain)`.
- Chỉ đọc cache precomputed — **KHÔNG** DNS/RDAP hoặc HTTP fetch trên URL do client gửi.
- Kết quả trả về dict có schema khớp với `infrastructure` trong `AnalyzeResponse`.
- Khi sẵn sàng: truyền vào `build_real_result(payload, infrastructure=infra_dict, started=...)`.

### Extension (Chrome MV3)
- POST JSON với `token`, `url`, optional `dom`, optional `viewport_image` object.
- **KHÔNG** hiển thị `is_mock=false` như là "an toàn" — đây là heuristic, không phải AI.
- Xử lý lỗi: 400 → thông báo lỗi; 429 → chờ; 500 → fail-open (không chặn trang, hiện "chưa kiểm tra").

---

## Schema Detector Output (nội bộ)

```python
{
    "is_phishing": bool,
    "confidence": float,     # 0.0–1.0, heuristic score — không phải ML probability
    "brand": str | None,     # thương hiệu bị mạo danh (chỉ khi is_phishing=True)
    "reasons": [
        {
            "code": str,         # pattern: ^[A-Z][A-Z0-9_]{2,40}$
            "message": str,      # tiếng Việt, tối đa 300 ký tự
            "severity": "low"|"medium"|"high",
            "evidence": dict,    # tuỳ chọn, giá trị phải là string/number/bool
        }
    ],
    "model_version": str,    # "heuristic-1.0.0"
    "kb_version": str,       # "phishvn-2024-q4"
}
```

---

## Dataset — Yêu cầu cần nhóm xác nhận

| Câu hỏi | Trạng thái |
|---|---|
| Dataset PhishVN thật: nguồn, quyền sử dụng? | ⏳ Chờ nhóm xác nhận |
| Schema dataset (tên cột url, label, timestamp)? | ⏳ Chờ nhóm xác nhận |
| Cần chia theo thời gian hay random? | ⏳ Chờ nhóm quyết định |
| Có dùng external dataset (PhiUSIIL, OpenPhish)? | ⏳ Chờ nhóm quyết định |
| Baseline ML target: Logistic Regression hay Random Forest? | ⏳ Chờ nhóm quyết định |

---

## Vấn đề mở (Open Decisions)

- Token provisioning / rotation giữa extension và server.
- Extension Origin allowlist (Chrome Extension ID).
- Rate-limit policy (hiện tại: 60 req/min per process).
- Có bắt buộc ảnh viewport không?
- URL privacy policy: server có log URL không?
- Timeout cục bộ cho extension khi server không phản hồi.
