# TÀI LIỆU TÍCH HỢP HẠ TẦNG MẠNG VÀ BẢO MẬT (MODULE M3)

> **Người thực hiện:** THÙY LINH (TV3 – Security & Infrastructure Engineer)  
> **Dự án:** PhishVN Guard – Hệ thống phát hiện website lừa đảo đa phương thức cho bối cảnh Việt Nam  
> **Phiên bản tài liệu:** 1.0.0  
> **Hợp đồng quy chiếu:** `contracts/api-contract.json` (Draft 2020-12)

---

## 1. PHÂN ĐỊNH TRÁCH NHIỆM TRƯỜNG DỮ LIỆU (FIELD RESPONSIBILITY MATRIX)

Theo hợp đồng giao diện `contracts/api-contract.json`, phản hồi của endpoint `POST /v1/analyze` được phân chia trách nhiệm rõ ràng giữa các thành viên:

| Thành viên phụ trách | Nhánh công việc | Trường dữ liệu trong API Response | Mô tả & Ràng buộc |
| :--- | :--- | :--- | :--- |
| **Tiểu Phụng** (Lead/Backend) | `main` | `request_id`, `version`, `latency_ms`, API Gateway Auth, Rate Limit, Error Envelope | Sinh UUID v4, đo độ trễ `latency_ms`, kiểm tra HMAC token, giới hạn kích thước body (413), giới hạn tần suất (429). |
| **Thùy Linh** (TV3 - Security) | `feature/tv3-security` | **`infrastructure`** | Dữ liệu hạ tầng mạng gồm: `domain`, `dns` (A, AAAA, NS, TTL), `whois`/RDAP (registrar, created_at, domain_age_days), `network` (ASN, AS Org, Country), `tls` (Issuer, not_before, cert_age_days), `source` (`live` / `cache` / `unavailable`). |
| **Gia Bảo** (TV1 - AI) | `feat-ai-detection` | `is_phishing`, `confidence`, `brand`, `reasons` | Nhãn dự đoán, xác suất lừa đảo [0.0 - 1.0], thương hiệu giả mạo bị nhắm tới, danh sách lý do và bằng chứng. |
| **Công Thịnh** (TV2 - Sandbox) | `M2-sandbox-setup` | `sandbox.interface.InfrastructureProvider` | Môi trường sandbox/crawler trích xuất DOM, viewport screenshot; tái sử dụng cache hạ tầng qua `lookup_cached(domain)`. |

---

## 2. GIAO DIỆN KẾT NỐI (BRIDGE INTERFACE)

Module M3 cung cấp 2 phương thức chính thông qua class `InfrastructureService` tại [`security/service.py`](file:///F:/DO%20AN/ViPhish_Guard_Starter/ViPhish_Guard_Starter/security/service.py):

### A. Tra cứu bất đồng bộ cho FastAPI: `get_infrastructure_async(url_or_domain, timeout=3.0)`
- **Mục đích:** Dành cho Tiểu Phụng tích hợp vào endpoint `POST /v1/analyze`.
- **Đặc điểm kỹ thuật:**
  * Sử dụng `asyncio.to_thread` đẩy toàn bộ blocking I/O (DNS/RDAP) vào worker thread riêng biệt, **tuyệt đối không làm nghẽn (block) event loop của FastAPI**.
  * Tích hợp sẵn bộ đếm thời gian `asyncio.wait_for`.
  * **Chống sập (Fault-tolerant):** Mọi sự cố mạng, DNS timeout, RDAP 404/429 hoặc ngoại lệ nội bộ đều được bắt gọn và trả về `{"source": "unavailable"}` hợp lệ theo contract. Không bao giờ quăng ngoại lệ ra ngoài.

### B. Tra cứu bộ nhớ đệm đồng bộ O(1): `lookup_cached(domain)`
- **Mục đích:** Dành cho Công Thịnh (TV2 - Sandbox) tuân thủ giao diện `sandbox.interface.InfrastructureProvider`.
- **Đặc điểm kỹ thuật:** Tra cứu trực tiếp trong RAM cache, độ trễ O(1) < 0.1ms, **không gọi mạng**, không gây chậm trễ cho sandbox.

---

## 3. HƯỚNG DẪN TÍCH HỢP CHO TIỂU PHỤNG (PATCH CHO `api/main.py`)

Để tích hợp dữ liệu hạ tầng vào FastAPI của nhánh `main`, Tiểu Phụng chỉ cần thực hiện 2 bước tối giản:

### Bước 1: Import service bridge
Tại đầu file `api/main.py`:
```python
from security.service import default_infrastructure_service
```

### Bước 2: Gọi tra cứu trong hàm `analyze()`
Tại hàm xử lý `POST /v1/analyze`:
```python
@app.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze(payload: AnalyzeRequest) -> JSONResponse:
    started = time.perf_counter()

    if get_expected_token() is None:
        return error_response(500, "INTERNAL_ERROR", "Máy chủ chưa cấu hình.")
    if not is_token_valid(payload.token):
        return error_response(400, "INVALID_TOKEN", "Token không hợp lệ.")
    if not rate_allowed():
        return error_response(429, "RATE_LIMITED", "Quá nhiều yêu cầu.")

    # [TV3 INTEGRATION]: Tra cứu hạ tầng mạng bất đồng bộ, timeout an toàn 2.5s
    infra_data = await default_infrastructure_service.get_infrastructure_async(
        payload.url,
        timeout=2.5,
        use_cache=True,
    )

    # Truyền infra_data vào AnalyzeResponse (thay thế giá trị cứng cũ):
    result = AnalyzeResponse(
        request_id=uuid.uuid4().hex[:16],
        is_phishing=False,  # Hoặc kết quả từ mô hình AI của Bảo
        confidence=0.0,
        brand=None,
        reasons=[...],
        infrastructure=infra_data,  # <-- Dữ liệu hạ tầng chuẩn hóa tại đây
        version=VersionInfo(
            api=API_VERSION,
            schema_version=SCHEMA_VERSION,
            model=MODEL_VERSION,
            kb=KB_VERSION,
        ),
        latency_ms=int((time.perf_counter() - started) * 1000),
    )
    return JSONResponse(
        content=result.model_dump(by_alias=True),
        headers={"Cache-Control": "no-store"},
    )
```

> [!TIP]
> Do `infra_data` luôn trả về cấu trúc khớp 100% với schema `infrastructure` và có `additionalProperties: false`, Pydantic và FastAPI sẽ serialize mượt mà mà không có bất kỳ xung đột nào.

---

## 4. VÍ DỤ DỮ LIỆU ĐỐI SOÁT THEO HỢP ĐỒNG API

### Request gửi lên từ Chrome Extension:
```json
{
  "token": "phishvn_secure_installation_token_sample_string_64_chars_length_ok",
  "url": "https://vietcombank.com.vn/personal/digital-banking",
  "dom": "<html>...</html>",
  "viewport_image": null
}
```

### Response trả về (Trường hợp tra cứu thành công - `source: "live"` hoặc `"cache"`):
```json
{
  "request_id": "8f3b2d1c9e4a5078",
  "is_phishing": false,
  "confidence": 0.05,
  "brand": "Vietcombank",
  "reasons": [
    {
      "code": "INFRASTRUCTURE_LEGITIMATE",
      "message": "Hạ tầng tên miền lâu năm, nameserver và chứng chỉ số khớp với tổ chức hợp pháp.",
      "severity": "low",
      "evidence": {
        "domain_age_days": 7800,
        "asn": 131429
      }
    }
  ],
  "infrastructure": {
    "domain": "vietcombank.com.vn",
    "dns": {
      "a": ["203.162.0.11"],
      "aaaa": [],
      "ns": ["ns1.vietcombank.com.vn", "ns2.vietcombank.com.vn"],
      "ttl": 300
    },
    "whois": {
      "registrar": "VNPT",
      "created_at": "2003-05-12T00:00:00Z",
      "domain_age_days": 7820
    },
    "network": {
      "asn": 131429,
      "as_org": "VNPT-AS",
      "country": "VN"
    },
    "tls": {
      "issuer": "DigiCert Global Root CA",
      "not_before": "2024-01-15T00:00:00Z",
      "cert_age_days": 120
    },
    "source": "live"
  },
  "version": {
    "api": "1.0.0",
    "schema": "1.0",
    "model": "xgboost-v1",
    "kb": "2026.04"
  },
  "latency_ms": 320
}
```

### Response trả về (Trường hợp lỗi mạng/timeout/không xác định được - Fallback an toàn):
```json
{
  "request_id": "3a7b1c4d9e2f5812",
  "is_phishing": true,
  "confidence": 0.92,
  "brand": "Techcombank",
  "reasons": [
    {
      "code": "SUSPICIOUS_CONTENT",
      "message": "Trang chứa form đánh cắp OTP ngân hàng.",
      "severity": "high",
      "evidence": {}
    }
  ],
  "infrastructure": {
    "source": "unavailable"
  },
  "version": {
    "api": "1.0.0",
    "schema": "1.0",
    "model": "xgboost-v1",
    "kb": "2026.04"
  },
  "latency_ms": 2510
}
```

---

## 5. BẢO MẬT VÀ PHÒNG CHỐNG TẤN CÔNG (SECURITY HARDENING)

1. **Chống SSRF triệt để khi gọi RDAP:**
   - Điểm truy cập RDAP mặc định cố định ở bootstrap chuẩn HTTPS (`https://rdap.org/domain/{domain}`). Tuyệt đối không nhận URL tự do từ request client.
   - Vô hiệu hóa auto redirect (`follow_redirects=False`). Xác thực từng hop chuyển hướng qua `is_safe_redirect_target()`: bắt buộc HTTPS, tối đa 3 lần redirect, chặn toàn bộ IP nội bộ, loopback, private RFC 1918, link-local (AWS metadata `169.254.169.254`).
   - Phân giải IP trước khi theo đuổi redirect để ngăn chặn **DNS Rebinding Attack**.
2. **Chống DoS / Tràn bộ nhớ (Resource Exhaustion):**
   - Đặt giới hạn kích thước response RDAP tối đa 512 KB (`MAX_RDAP_RESPONSE_BYTES`). Nếu response lớn hơn ngưỡng sẽ bị hủy kết nối ngay (HTTP 413).
   - TTL cache trong RAM giới hạn dung lượng (`max_size=1000`) với chính sách tự động dọn dẹp LRU/FIFO, bảo vệ RAM máy chủ.
3. **Bảo mật quyền riêng tư (Privacy & Anti-leak):**
   - Không lưu trữ hoặc xuất các trường nhạy cảm RDAP (họ tên cá nhân người đăng ký, số điện thoại, địa chỉ nhà, email cá nhân) ra log hay API response.
   - Chỉ giữ lại thông tin hạ tầng công cộng: Registrar, Nameservers, Domain Age, Trạng thái tên miền.
