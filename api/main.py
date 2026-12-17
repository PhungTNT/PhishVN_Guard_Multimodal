"""PhishVN Guard - bộ khung máy chủ FastAPI (bản mock để kiểm thử).

Máy chủ này nhận dữ liệu từ tiện ích Chrome (URL, DOM, ảnh viewport, token)
và trả về kết quả phân tích theo hợp đồng ``contracts/api-contract.json``.

Chạy thử:
    export PHISHVN_API_TOKEN="$(python -c 'import secrets;\
print(secrets.token_urlsafe(32))')"
    python main.py

Lưu ý bảo mật quan trọng:
    * Máy chủ CHỈ lắng nghe ở 127.0.0.1 (loopback), máy khác trong mạng
      không thể kết nối tới.
    * Giới hạn dung lượng request để chống tấn công từ chối dịch vụ (DoS).
    * Thông báo lỗi không bao giờ chép lại nội dung người dùng gửi lên.
"""

import base64
import binascii
import hmac
import json
import logging
import os
import time
from collections import deque
from threading import Lock
import uuid
from typing import Literal, Optional
from urllib.parse import urlsplit
import ipaddress

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.exceptions import HTTPException as StarletteHTTPException

# ---------------------------------------------------------------------------
# 1. CẤU HÌNH
# ---------------------------------------------------------------------------

# Chỉ nghe trên loopback. Cố ý KHÔNG đọc từ biến môi trường để không ai
# vô tình đổi thành "0.0.0.0" (mở ra toàn mạng).
HOST = "127.0.0.1"
PORT = 8765

# Số byte tối đa của toàn bộ body request (~6 MB).
# DOM tối đa 1.000.000 ký tự + ảnh base64 tối đa 4.000.000 ký tự + phần còn
# lại, nên 6 MB là đủ rộng cho request hợp lệ nhưng đủ chặt để chặn DoS.
MAX_BODY_BYTES = 6_000_000

# Giới hạn từng trường (khớp với api-contract.json).
MAX_URL_CHARS = 2048
MAX_DOM_CHARS = 1_000_000
MAX_IMAGE_B64_CHARS = 4_000_000

API_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"

logger = logging.getLogger("phishvn")

# Lấy phiên bản model từ MultimodalPipeline thật (fallback về detector heuristic nếu thiếu)
try:
    from models.trained_pipeline import MultimodalPipeline, PIPELINE_MODEL_VERSION, PIPELINE_KB_VERSION
    _phishing_detector = MultimodalPipeline()
    MODEL_VERSION = PIPELINE_MODEL_VERSION
    KB_VERSION = PIPELINE_KB_VERSION
    _DETECTOR_AVAILABLE = True
except Exception as _load_err:
    try:
        from models.detector import detector as _phishing_detector
        from models.detector import MODEL_VERSION, KB_VERSION
        _DETECTOR_AVAILABLE = True
    except ImportError as _e:  # pragma: no cover
        logger.warning("Không tải được models.detector: %s — dùng mock fallback.", _e)
        _phishing_detector = None  # type: ignore[assignment]
        MODEL_VERSION = "mock-0"
        KB_VERSION = "none"
        _DETECTOR_AVAILABLE = False


def get_expected_token() -> Optional[str]:
    """Đọc token đúng từ biến môi trường ``PHISHVN_API_TOKEN``.

    Token được sinh khi cài đặt tiện ích và không viết thẳng trong mã nguồn
    (tránh vô tình đưa lên GitHub). Trả về ``None`` nếu chưa cấu hình.
    """
    return os.environ.get("PHISHVN_API_TOKEN") or None


# ---------------------------------------------------------------------------
# 2. SCHEMA PYDANTIC (kiểm tra dữ liệu đầu vào / đầu ra)
# ---------------------------------------------------------------------------


class StrictModel(BaseModel):
    """Lớp nền: từ chối mọi trường lạ mà client gửi thêm."""

    model_config = ConfigDict(extra="forbid")


class ViewportImage(StrictModel):
    """Ảnh chụp vùng nhìn thấy (viewport) của trang."""

    mime: Literal["image/png", "image/jpeg"]
    data_base64: str = Field(max_length=MAX_IMAGE_B64_CHARS)
    width: Optional[int] = Field(default=None, ge=1, le=4096)
    height: Optional[int] = Field(default=None, ge=1, le=4096)

    @field_validator("data_base64")
    @classmethod
    def must_be_valid_base64(cls, value: str) -> str:
        """Đảm bảo chuỗi là base64 hợp lệ (không phải dữ liệu rác)."""
        try:
            base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_base64 không phải base64 hợp lệ")
        return value


class AnalyzeRequest(StrictModel):
    """Dữ liệu tiện ích Chrome gửi lên."""

    token: str = Field(min_length=32, max_length=128)
    url: str = Field(min_length=8, max_length=MAX_URL_CHARS)
    dom: Optional[str] = Field(default=None, max_length=MAX_DOM_CHARS)
    viewport_image: Optional[ViewportImage] = None

    @field_validator("url")
    @classmethod
    def url_must_be_http(cls, value: str) -> str:
        """Chỉ nhận URL http/https có tên miền.

        Các dạng như ``file://``, ``javascript:`` hay ``ftp://`` bị loại.
        Lưu ý: máy chủ KHÔNG tự tải URL này (tránh lỗi SSRF), chỉ phân tích
        dữ liệu mà tiện ích đã gửi lên.
        """
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL phải là http(s) và có tên miền")
        return value


class Reason(StrictModel):
    """Một lý do khiến trang bị nghi ngờ."""

    code: str
    message: str
    severity: Literal["low", "medium", "high"]
    evidence: dict = Field(default_factory=dict)


class VersionInfo(StrictModel):
    """Các mã phiên bản, giúp tái lập kết quả thí nghiệm."""

    api: str
    schema_version: str = Field(serialization_alias="schema")
    model: str
    kb: str


class AnalyzeResponse(StrictModel):
    """Kết quả trả về cho tiện ích Chrome."""

    request_id: str
    is_phishing: bool
    confidence: float = Field(ge=0, le=1)
    brand: Optional[str] = None
    reasons: list[Reason]
    infrastructure: dict
    version: VersionInfo
    latency_ms: int = Field(ge=0)
    is_mock: bool = True


# ---------------------------------------------------------------------------
# 3. MIDDLEWARE GIỚI HẠN DUNG LƯỢNG (chống DoS)
# ---------------------------------------------------------------------------


def make_error_body(code: str, message: str, request_id: str) -> bytes:
    """Tạo thân JSON lỗi theo đúng hợp đồng: ``{"error": {...}}``."""
    body = {"error": {"code": code, "message": message,
                      "request_id": request_id}}
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


class BodySizeLimitMiddleware:
    """Chặn request có body lớn hơn ``max_bytes`` bằng HTTP 413.

    Vì sao cần? DOM và ảnh rất lớn. Kẻ xấu (hoặc một trang web độc hại)
    có thể gửi hàng trăm MB để làm đầy RAM và làm sập máy chủ.

    Có hai lớp phòng thủ:
        1. Nếu header ``Content-Length`` đã vượt giới hạn -> từ chối ngay,
           không đọc thêm byte nào.
        2. Nếu client nói dối hoặc gửi kiểu "chunked" (không có
           Content-Length) -> đếm số byte thực nhận, vượt là ngắt.

    Đây là middleware viết thuần ASGI (không dùng ``BaseHTTPMiddleware``)
    vì loại đó đọc cả body vào bộ nhớ trước, mất tác dụng chống DoS.
    """

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        # Chỉ xử lý request HTTP (bỏ qua websocket, lifespan...).
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Lớp 1: kiểm tra Content-Length do client khai báo.
        headers = dict(scope["headers"])
        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.max_bytes:
            await self._send_413(send)
            return

        # Lớp 2: đếm số byte thực tế nhận được.
        state = {"received": 0, "too_large": False, "started": False}

        async def limited_receive():
            message = await receive()
            if message["type"] == "http.request" and not state["too_large"]:
                state["received"] += len(message.get("body", b""))
                if state["received"] > self.max_bytes:
                    # Báo cho ứng dụng biết "client đã ngắt" để nó dừng đọc.
                    state["too_large"] = True
            if state["too_large"]:
                return {"type": "http.disconnect"}
            return message

        async def guarded_send(message) -> None:
            # Khi đã vượt giới hạn, bỏ mọi phản hồi của ứng dụng
            # (thường là lỗi 400 khó hiểu) để thay bằng 413 chuẩn.
            if state["too_large"]:
                return
            if message["type"] == "http.response.start":
                state["started"] = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            # Chỉ nuốt lỗi nếu nguyên nhân là body quá lớn.
            if not state["too_large"]:
                raise

        if state["too_large"] and not state["started"]:
            await self._send_413(send)

    @staticmethod
    async def _send_413(send) -> None:
        """Gửi phản hồi 413 theo phong bì lỗi chung."""
        body = make_error_body(
            "PAYLOAD_TOO_LARGE", "Request quá lớn.", uuid.uuid4().hex[:16]
        )
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),  # đóng kết nối, khỏi đọc tiếp
            ],
        })
        await send({"type": "http.response.body", "body": body})


# ---------------------------------------------------------------------------
# 4. ỨNG DỤNG FASTAPI
# ---------------------------------------------------------------------------

# Tắt trang tài liệu tự động (/docs, /redoc) để giảm bề mặt tấn công.
app = FastAPI(
    title="PhishVN Guard API",
    version=API_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)
_RATE_EVENTS = deque()
_RATE_LOCK = Lock()
RATE_LIMIT = 60

def rate_allowed() -> bool:
    now = time.monotonic()
    with _RATE_LOCK:
        while _RATE_EVENTS and _RATE_EVENTS[0] <= now - 60:
            _RATE_EVENTS.popleft()
        if len(_RATE_EVENTS) >= RATE_LIMIT:
            return False
        _RATE_EVENTS.append(now)
        return True



def error_response(status: int, code: str, message: str) -> JSONResponse:
    """Tạo phản hồi lỗi JSON thống nhất cho mọi loại lỗi."""
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message,
                           "request_id": uuid.uuid4().hex[:16]}},
        headers={"Cache-Control": "no-store"},
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Dữ liệu sai định dạng -> HTTP 400.

    FastAPI mặc định trả 422 và chép lại giá trị người dùng gửi. Ta đổi
    thành 400 theo hợp đồng và KHÔNG chép lại giá trị (DOM/URL có thể độc
    hại hoặc chứa thông tin cá nhân).
    """
    fields = {str(part) for err in exc.errors() for part in err["loc"]}
    if "url" in fields:
        return error_response(400, "INVALID_URL", "URL không hợp lệ.")
    return error_response(400, "INVALID_REQUEST", "Request không hợp lệ.")


@app.exception_handler(StarletteHTTPException)
async def handle_http_error(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Các lỗi HTTP chuẩn (vd: 404 sai đường dẫn, 405 sai phương thức)."""
    return error_response(exc.status_code, "HTTP_ERROR", "Yêu cầu bị từ chối.")


@app.exception_handler(Exception)
async def handle_unexpected_error(
    request: Request, exc: Exception
) -> JSONResponse:
    """Lỗi bất ngờ -> HTTP 500, không lộ chi tiết nội bộ (stack trace)."""
    return error_response(500, "INTERNAL_ERROR", "Lỗi nội bộ.")


# ---------------------------------------------------------------------------
# 5. ENDPOINT
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict:
    """Kiểm tra máy chủ còn sống. Không cần token, không lộ thông tin."""
    return {"status": "ok", "version": {"api": API_VERSION, "schema": SCHEMA_VERSION, "model": MODEL_VERSION, "kb": KB_VERSION}}


def is_token_valid(given: str) -> bool:
    """So sánh token client gửi với token đúng.

    Dùng ``hmac.compare_digest`` (so sánh thời gian không đổi) thay vì
    ``==`` để kẻ tấn công không đoán token từng ký tự qua thời gian phản hồi.
    """
    expected = get_expected_token()
    if expected is None:
        return False
    return hmac.compare_digest(given.encode(), expected.encode())


def _build_mock_fallback(started: float) -> AnalyzeResponse:
    """Kết quả dự phòng khi detector chưa tải được — KHÔNG dùng trong production."""
    return AnalyzeResponse(
        request_id=uuid.uuid4().hex[:16],
        is_phishing=False,
        confidence=0.0,
        brand=None,
        reasons=[Reason(
            code="MOCK_NOT_AI",
            message="Chưa chạy mô hình AI; không dùng kết quả để kết luận trang an toàn.",
            severity="low",
        )],
        infrastructure={"source": "unavailable"},
        version=VersionInfo(
            api=API_VERSION,
            schema_version=SCHEMA_VERSION,
            model=MODEL_VERSION,
            kb=KB_VERSION,
        ),
        latency_ms=int((time.perf_counter() - started) * 1000),
    )


def build_real_result(
    payload: "AnalyzeRequest",
    infrastructure: dict | None,
    started: float,
) -> AnalyzeResponse:
    """Gọi PhishingDetector thật và chuyển kết quả sang AnalyzeResponse.

    Args:
        payload:        Dữ liệu đã được Pydantic validate.
        infrastructure: Dict từ InfrastructureProvider (có thể None).
        started:        Thời điểm bắt đầu xử lý request (time.perf_counter).

    Raises:
        Exception: Được bắt tại endpoint và trả HTTP 500.
    """
    # Giải mã ảnh từ base64 (nếu có)
    image_bytes: bytes | None = None
    if payload.viewport_image is not None:
        try:
            image_bytes = base64.b64decode(payload.viewport_image.data_base64)
        except Exception:
            image_bytes = None  # Pydantic đã validate, lỗi này rất hiếm

    # Gọi detector
    result = _phishing_detector.predict(
        url=payload.url,
        dom=payload.dom,
        image_bytes=image_bytes,
        infrastructure=infrastructure,
    )

    # Chuyển reasons dict → Reason Pydantic model
    reasons = [
        Reason(
            code=r["code"],
            message=r["message"],
            severity=r["severity"],
            evidence=r.get("evidence", {}),
        )
        for r in result.get("reasons", [])
    ]

    # Nếu không có lý do nào nhưng is_phishing=False → trả kết quả sạch
    if not reasons:
        reasons = [Reason(
            code="OK_NO_SIGNALS",
            message="Không phát hiện dấu hiệu đáng ngờ.",
            severity="low",
        )]

    return AnalyzeResponse(
        request_id=uuid.uuid4().hex[:16],
        is_phishing=result["is_phishing"],
        confidence=result["confidence"],
        brand=result.get("brand"),
        reasons=reasons,
        infrastructure=infrastructure or {"source": "unavailable"},
        version=VersionInfo(
            api=API_VERSION,
            schema_version=SCHEMA_VERSION,
            model=result.get("model_version", MODEL_VERSION),
            kb=result.get("kb_version", KB_VERSION),
        ),
        latency_ms=int((time.perf_counter() - started) * 1000),
        is_mock=False,
    )


@app.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze(payload: AnalyzeRequest) -> JSONResponse:
    """Nhận dữ liệu từ tiện ích Chrome và trả kết quả phân tích AI.

    Thứ tự xử lý:
        1. FastAPI + Pydantic tự kiểm tra cấu trúc dữ liệu (sai -> 400).
        2. Kiểm tra token (sai -> 400 INVALID_TOKEN).
        3. Kiểm tra rate limit (vượt -> 429).
        4. Gọi PhishingDetector (URL/DOM/ảnh/hạ tầng) -> trả kết quả thật.
        5. Nếu detector chưa tải được -> trả kết quả mock an toàn.
    """
    started = time.perf_counter()

    # Cloud mode exposes only URL-only endpoint; do not expose token-backed lab endpoint.
    if os.environ.get("PHISHVN_PUBLIC_API") == "1":
        return error_response(404, "HTTP_ERROR", "Yêu cầu bị từ chối.")

    if get_expected_token() is None:
        # Quản trị viên chưa đặt token: từ chối an toàn thay vì cho qua.
        return error_response(500, "INTERNAL_ERROR", "Máy chủ chưa cấu hình.")
    if not is_token_valid(payload.token):
        return error_response(400, "INVALID_TOKEN", "Token không hợp lệ.")

    if not rate_allowed():
        return error_response(429, "RATE_LIMITED", "Quá nhiều yêu cầu.")

    # Nếu detector chưa load được, dùng mock để không crash API
    if not _DETECTOR_AVAILABLE:
        result = _build_mock_fallback(started)
        return JSONResponse(
            content=result.model_dump(by_alias=True),
            headers={"Cache-Control": "no-store"},
        )

    try:
        # Tra cứu hạ tầng mạng từ cache ngoại tuyến hoặc live RDAP/TLS fallback có chống SSRF
        infra = None
        try:
            from sandbox.provider import infrastructure_provider
            host = urlsplit(payload.url).hostname or ""
            infra = infrastructure_provider.lookup_with_live_fallback(domain=host)
        except Exception:
            infra = None

        result = build_real_result(payload, infrastructure=infra, started=started)
    except Exception:
        logger.exception("Lỗi khi chạy PhishingDetector")
        return error_response(500, "INTERNAL_ERROR", "Lỗi nội bộ khi phân tích.")

    return JSONResponse(
        content=result.model_dump(by_alias=True),
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 6. ĐIỂM KHỞI CHẠY
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # host cố định là 127.0.0.1 -> chỉ máy này truy cập được.
    uvicorn.run(app, host=HOST, port=PORT)


# PHISHVN_CLOUD_URL_ONLY_V1 - preview endpoint, NOT a production security guarantee.
# No DOM, screenshot, API token or authenticated account data is accepted here.
from fastapi.middleware.cors import CORSMiddleware

class PublicAnalyzeRequest(StrictModel):
    url: str = Field(min_length=8, max_length=MAX_URL_CHARS)

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        url = AnalyzeRequest.url_must_be_http(value)
        parsed = urlsplit(url)
        if parsed.username or parsed.password or parsed.fragment:
            raise ValueError("URL không được chứa tài khoản, mật khẩu hoặc fragment")
        host = parsed.hostname or ""
        if host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith((".local", ".internal", ".localhost")):
            raise ValueError("Không phân tích địa chỉ mạng nội bộ trên endpoint công khai")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or host.endswith("."):
                raise ValueError("Tên miền không hợp lệ")
        else:
            raise ValueError("Endpoint công khai chỉ nhận tên miền, không nhận IP")
        if len(parsed.query) > 0:
            raise ValueError("Không gửi query string chứa dữ liệu nhạy cảm; bỏ phần sau dấu ?")
        return url

_PUBLIC_RATE_LOCK = Lock()
_PUBLIC_RATE_EVENTS: dict[str, deque] = {}
_PUBLIC_RATE_PER_MIN = 30
_PUBLIC_RATE_MAX_CLIENTS = 10000

def public_rate_allowed(client_key: str) -> bool:
    """Best-effort per-connection-IP limiter for a single process.
    Production scale needs a trusted edge limiter; never trust X-Forwarded-For here.
    """
    now = time.monotonic()
    with _PUBLIC_RATE_LOCK:
        if len(_PUBLIC_RATE_EVENTS) >= _PUBLIC_RATE_MAX_CLIENTS:
            # Bound RAM if many unique source IPs contact the preview.
            for k in list(_PUBLIC_RATE_EVENTS):
                if not _PUBLIC_RATE_EVENTS[k] or _PUBLIC_RATE_EVENTS[k][-1] <= now - 60:
                    del _PUBLIC_RATE_EVENTS[k]
            if len(_PUBLIC_RATE_EVENTS) >= _PUBLIC_RATE_MAX_CLIENTS and client_key not in _PUBLIC_RATE_EVENTS:
                return False
        events = _PUBLIC_RATE_EVENTS.setdefault(client_key, deque())
        while events and events[0] <= now - 60:
            events.popleft()
        if len(events) >= _PUBLIC_RATE_PER_MIN:
            return False
        events.append(now)
        return True

@app.post("/v1/public/analyze", response_model=AnalyzeResponse)
async def public_analyze(payload: PublicAnalyzeRequest, request: Request) -> JSONResponse:
    if os.environ.get("PHISHVN_PUBLIC_API") != "1":
        return error_response(404, "HTTP_ERROR", "Yêu cầu bị từ chối.")
    # In-memory per-client preview limiter. For public scale, add edge/WAF.
    if not public_rate_allowed(request.client.host if request.client else "unknown"):

        return error_response(429, "RATE_LIMITED", "Quá nhiều yêu cầu.")
    if not _DETECTOR_AVAILABLE:
        return error_response(503, "MODEL_UNAVAILABLE", "Chưa tải được bộ phát hiện.")
    started = time.perf_counter()
    validated = AnalyzeRequest.model_validate({"token": "0" * 32, "url": payload.url})
    try:
        infra = None
        try:
            from sandbox.provider import infrastructure_provider
            host = urlsplit(payload.url).hostname or ""
            infra = infrastructure_provider.lookup_with_live_fallback(domain=host)
        except Exception:
            infra = None
        result = build_real_result(validated, infrastructure=infra, started=started)
    except Exception:
        logger.exception("Public URL analysis failed")
        return error_response(500, "INTERNAL_ERROR", "Không thể phân tích.")
    return JSONResponse(content=result.model_dump(by_alias=True),
                        headers={"Cache-Control": "no-store"})

# Public endpoint contains URL-only noncredential data. CORS is NOT authentication.
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type"], max_age=600)


# PHISHVN_PUBLIC_WEBSITE_V1: same-origin web frontend; no separate hosting/CORS needed.
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path as _WebPath

_WEB_DIR = _WebPath(__file__).resolve().parent.parent / "web"
if _WEB_DIR.exists():
    app.mount("/web", StaticFiles(directory=str(_WEB_DIR)), name="phishvn-web-static")

    @app.get("/", include_in_schema=False)
    async def website_home():
        return FileResponse(str(_WEB_DIR / "index.html"), media_type="text/html", headers={
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer"
        })
