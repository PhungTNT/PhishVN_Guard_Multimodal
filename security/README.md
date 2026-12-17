# Module M3: Tra Cứu Hạ Tầng Tên Miền (DNS & RDAP)

> **Phụ trách:** Thùy Linh (Thành viên 3 — TV3)  
> **Đồ án:** PhishVN Guard — CSR301 Group 2  
> **Thư mục:** `security/`  

---

## 1. Giới thiệu tổng quan

Module `security/domain_info.py` cung cấp giải pháp tra cứu hạ tầng mạng và dữ liệu đăng ký tên miền phục vụ nhận diện website lừa đảo (phishing) trong bối cảnh Việt Nam và quốc tế:
1. **Phân giải DNS (dnspython):**
   - Hỗ trợ tra cứu các bản ghi: **`A`**, **`NS`**, **`MX`**, **`AAAA`** và chỉ số **`TTL`**.
   - Bắt và xử lý an toàn các ngoại lệ: `NXDOMAIN`, `NoAnswer`, `Timeout`.
2. **Tra cứu RDAP (Registration Data Access Protocol - RFC 7483/9083):**
   - Đây là **nguồn dữ liệu đăng ký chính thức** thay thế WHOIS truyền thống.
   - Trích xuất: Nhà đăng ký (`registrar`), ngày tạo (`created_at`), ngày hết hạn (`expires_at`), ngày cập nhật (`updated_at`), tuổi tên miền tính bằng ngày (`domain_age_days`), danh sách nameservers và trạng thái (`domain_status`).
   - WHOIS truyền thống chỉ đóng vai trò nguồn phụ bổ sung tùy chọn (`whois_supplementary`), **không** thay thế RDAP.
3. **Bộ nhớ đệm TTL Cache:**
   - Hỗ trợ cấu hình thời gian sống (TTL) linh hoạt trong RAM (mặc định 300 giây).
   - Ngăn chặn triệt để tình trạng spam truy vấn mạng lặp lại cùng một tên miền.
4. **Cơ chế phòng thủ bảo mật (Security & Hardening):**
   - **Chống SSRF:** Tự động phát hiện và chặn các truy vấn tới `localhost`, IP loopback (`127.0.0.0/8`), IP private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Link-local (`169.254.0.0/16`) hoặc tên miền có cú pháp bất thường.
   - **Cách ly Timeout:** Timeout độc lập cho từng truy vấn (DNS ~2.5s, RDAP ~3.0s, ASN ~2.0s, TLS ~2.5s), không làm treo hệ thống FastAPI chung.
   - **Không truy cập URL:** Chỉ nhận diện và phân tích tên miền/hostname, tuyệt đối không gửi HTTP request tới URL gốc để tải nội dung HTML (ngăn rủi ro web động / mã độc).
   - **Bảo mật nhật ký:** Không ghi log token hay thông tin nhạy cảm.
5. **Khả năng tích hợp nhóm:**
   - Cung cấp Adapter `to_api_contract_format()` chuyển đổi đầu ra khớp 100% với schema `infrastructure` trong `contracts/api-contract.json` (do Tiểu Phụng phụ trách).
   - Cung cấp lớp `CachedInfrastructureProvider` tương thích với interface `sandbox.interface.InfrastructureProvider`.

---

## 2. Cài đặt môi trường

Từ thư mục gốc dự án, kích hoạt môi trường ảo Python 3.11/3.12 và cài đặt phụ thuộc:

```powershell
# Kích hoạt venv
.\.venv\Scripts\Activate.ps1

# Cài đặt các gói phụ thuộc
pip install -r requirements.txt
```

Các thư viện chính được sử dụng:
* `dnspython>=2.6.0` (Phân giải bản ghi DNS)
* `rdap>=1.7.0` (Client RDAP chuẩn RFC 7483)
* `httpx>=0.27.0` (HTTP client cho bootstrap RDAP và IP-API)
* `python-whois>=0.9.4` (Nguồn tra cứu phụ tùy chọn)

---

## 3. Hướng dẫn sử dụng nhanh (Dành cho thành viên nhóm)

Các thành viên khác (Tiểu Phụng, Gia Bảo, Công Thịnh) có thể gọi `domain_info` mà **không cần hiểu chi tiết mã nguồn bên trong**:

### Cách 1: Tra cứu lấy toàn bộ thông tin hạ tầng

```python
from security.domain_info import get_domain_info

# Truyền vào URL hoặc domain bất kỳ:
info = get_domain_info("https://vietcombank.com.vn/personal")

# Lấy các trường thông tin cần thiết:
print("Tuổi tên miền (ngày):", info["domain_age_days"])
print("Nhà đăng ký:", info["registrar"])
print("Trạng thái RDAP:", info["rdap"]["status"])
print("Danh sách IP (A):", info["dns"]["a"])
print("Danh sách NS:", info["dns"]["ns"])
print("Số hiệu ASN:", info["network"]["asn"])
print("Đơn vị cấp SSL/TLS:", info["tls"]["issuer"])
```

### Cách 2: Chuyển đổi dữ liệu tương thích API Contract của Tiểu Phụng

```python
from security.domain_info import get_domain_info, to_api_contract_format

raw_info = get_domain_info("example.com")
# Adapter chuyển đổi sang định dạng chuẩn 'infrastructure' của api-contract.json:
infra_contract = to_api_contract_format(raw_info)

# Output tương thích hoàn toàn với contracts/api-contract.json:
# {
#   "domain": "example.com",
#   "dns": { "a": [...], "ns": [...], "ttl": 130 },
#   "whois": { "registrar": "...", "created_at": "...", "domain_age_days": 11389 },
#   "network": { "asn": 13335, "as_org": "CLOUDFLARENET", "country": "CA" },
#   "tls": { "issuer": "...", "not_before": "...", "cert_age_days": ... }
# }
```

### Cách 3: Tích hợp bất đồng bộ an toàn với FastAPI qua Bridge Service (Khuyến nghị cho Tiểu Phụng)

```python
from security.service import default_infrastructure_service

# Trong endpoint async của FastAPI (POST /v1/analyze):
infra_data = await default_infrastructure_service.get_infrastructure_async(
    url_or_domain="https://example.com/login",
    timeout=2.5,
    use_cache=True,
)
# infra_data luôn trả về dict tuân thủ 100% contracts/api-contract.json.
# Nếu gặp lỗi mạng/timeout, tự động fallback về {"source": "unavailable"} an toàn.
```

### Cách 4: Tích hợp với Sandbox/Crawler thông qua Cache Provider (Công Thịnh)

```python
from security.service import default_infrastructure_service

# Tra cứu bộ nhớ đệm đồng bộ O(1), không gọi mạng, đúng chuẩn sandbox.interface:
cached_data = default_infrastructure_service.lookup_cached(domain="example.com")
```

Xem hướng dẫn chi tiết và mã patch tích hợp cho FastAPI tại [SECURITY_INTEGRATION.md](file:///F:/DO%20AN/ViPhish_Guard_Starter/ViPhish_Guard_Starter/security/SECURITY_INTEGRATION.md).

---

## 4. Chạy kiểm thử tự động (Unit Tests)

Bộ kiểm thử được viết bằng `pytest` với kỹ thuật **Mock** toàn diện, đảm bảo test chạy ổn định, nhanh chóng và không phụ thuộc vào kết nối mạng:

```powershell
# Chạy toàn bộ test suite (domain_info, api_integration, contract)
python -m pytest -v tests
```

Kết quả: **41/41 test cases đạt trạng thái PASSED** (27 tests trong `test_domain_info.py`, 10 tests trong `test_api_integration.py`, 4 tests trong `test_contract.py`).
- Xác thực 100% schema `infrastructure` với `jsonschema.Draft202012Validator`.
- Kiểm thử phòng chống SSRF redirect (HTTP scheme, Loopback, Private IP, DNS Rebinding, Redirect Loop > 3).
- Kiểm thử giới hạn dung lượng phản hồi RDAP (Content-Length và body > 512 KB chống DoS).


---

## 5. Xuất minh chứng 10 tên miền hợp lệ

Để chạy truy vấn mạng thực tế cho 10 tên miền mẫu công khai (`example.com`, `google.com`, `github.com`, `cloudflare.com`, `wikipedia.org`, `python.org`, `microsoft.com`, `apple.com`, `amazon.com`, `ietf.org`) và lưu kết quả:

```powershell
python -m security.domain_info security/output/domain_info_samples.json
```

Kết quả được ghi nhận tại tệp JSON:
`security/output/domain_info_samples.json`
