"""Nhánh A: Phishpedia — Nhận diện Visual Deep-Learning & Xác thực Thương hiệu Việt Nam.

Tuân thủ kiến trúc Phishpedia (Lin et al., USENIX Security 2021):
1. Candidate Logo Bounding Box Detector từ screenshot trang web thật.
2. Deep Visual Metric Backbone (DeepVisualEmbeddingNet-256) trích xuất learned visual embedding 256 chiều.
3. So khớp Cosine Similarity với Knowledge Base 100 thương hiệu Việt Nam đã xác minh.
4. Đối chiếu tên miền chính thức (Official Domain Verification).
5. Phân tích tín hiệu nghi vấn: Form đăng nhập / mật khẩu / OTP, mã QR / VietQR, liên kết tải file APK độc hại.
"""
from __future__ import annotations

import io
import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import numpy as np

try:
    import cv2
    import joblib
    from PIL import Image
    _CV2_AVAILABLE = True
except ImportError:
    cv2 = None
    joblib = None
    Image = None
    _CV2_AVAILABLE = False

import torch
import torch.nn as nn

from models.detector import _extract_registered_domain, SUSPICIOUS_TLDS

logger = logging.getLogger(__name__)

_VN_REGULATED_SUFFIXES = frozenset({
    "vn", "com.vn", "edu.vn", "gov.vn", "org.vn", "net.vn", "ac.vn", "int.vn",
})
_SSO_PROVIDER_IDS = frozenset({"google", "facebook", "microsoft", "apple", "zalo"})
OAUTH_SDK_RE = re.compile(
    r'(accounts\.google\.com/gsi|apis\.google\.com/js/platform|google-signin-client_id|g_id_signin|g_id_onload|'
    r'connect\.facebook\.net|fb-login-button|login\.microsoftonline\.com|alcdn\.msauth\.net|'
    r'appleid\.cdn-apple\.com|oauth\.zaloapp\.com)',
    re.IGNORECASE,
)
SSO_BUTTON_PHRASE_RE = re.compile(
    r'(?:sign\s*in|log\s*in|continue|login|đăng\s*nhập|tiếp\s*tục)\s*'
    r'(?:with|using|via|bằng|với|qua)\s*(?:@?[a-z0-9._-]+\s*|\b)(?:google|facebook|microsoft|apple|zalo)\b',
    re.IGNORECASE,
)
TITLE_H1_RE = re.compile(r'<(title|h1)\b[^>]*>(.*?)</\1>', re.IGNORECASE | re.DOTALL)


def _extract_vn_regulated_sld(domain: str) -> str | None:
    """Trích xuất nhãn định danh gốc (SLD) nếu tên miền thuộc nhóm hậu tố .vn định danh của VNNIC."""
    clean = (domain or "").lower().strip().rstrip(".")
    if not clean:
        return None
    reg = _extract_registered_domain(clean) or clean
    if "." not in reg:
        return None
    sld, suffix = reg.split(".", 1)
    if suffix in _VN_REGULATED_SUFFIXES and len(sld) >= 3:
        return sld
    return None


def _is_same_official_entity(host: str, reg_domain: str, official_domains: list[str]) -> bool:
    """Kiểm tra tên miền hiện tại có thuộc chủ quản chính thức (bao gồm họ hậu tố .vn định danh cùng SLD)."""
    if not host or not official_domains:
        return False
    host_vn_sld = _extract_vn_regulated_sld(reg_domain or host)
    for off in official_domains:
        off_clean = off.lower().strip().rstrip(".")
        off_reg = _extract_registered_domain(off_clean) or off_clean
        if host == off_clean or host.endswith("." + off_clean) or (reg_domain and reg_domain == off_reg):
            return True
        if host_vn_sld:
            off_vn_sld = _extract_vn_regulated_sld(off_reg)
            if off_vn_sld and host_vn_sld == off_vn_sld:
                return True
    return False


def _is_third_party_sso_context(
    brand: dict[str, Any] | None,
    host: str,
    dom_text: str,
    clean_dom_text: str,
) -> bool:
    """Nhận diện trang web đang nhúng nút đăng nhập OAuth/SSO bên thứ 3 hợp thức (không phải mạo danh IdP)."""
    if not brand or brand.get("id") not in _SSO_PROVIDER_IDS:
        return False
    if not host or any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        return False
    brand_kws = [k.lower() for k in brand.get("keywords", []) if len(k) >= 3]
    if any(k in host for k in brand_kws):
        return False
    headings = " ".join(m[1] for m in TITLE_H1_RE.findall(dom_text or ""))
    headings_clean = re.sub(r'<[^>]+>', ' ', headings)
    if any(re.search(r'\b' + re.escape(k) + r'\b', headings_clean, re.IGNORECASE) for k in brand_kws):
        return False
    has_oauth_sdk = bool(OAUTH_SDK_RE.search(dom_text or ""))
    has_sso_phrase = bool(SSO_BUTTON_PHRASE_RE.search(clean_dom_text or ""))
    return has_oauth_sdk or has_sso_phrase

KB_PATH = Path(__file__).parent / "vn_brands_kb.json"
WEIGHTS_DIR = Path(__file__).parent / "weights"
LOGO_EMBEDDINGS_PATH = WEIGHTS_DIR / "logo_embeddings.joblib"
BACKBONE_WEIGHTS_PATH = WEIGHTS_DIR / "deep_visual_backbone.pt"
MANIFEST_PATH = WEIGHTS_DIR / "logo_embeddings_manifest.json"


class DeepVisualEmbeddingNet(nn.Module):
    """Deep CNN Metric Learning Backbone trích xuất vector đặc trưng thị giác 256 chiều."""

    def __init__(self, embedding_dim: int = 256) -> None:
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv2d(3, 32, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm2d(32),
            nn.LeakyReLU(0.2, inplace=True),
            nn.MaxPool2d(2, 2),
            nn.Conv2d(32, 64, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm2d(64),
            nn.LeakyReLU(0.2, inplace=True),
            nn.MaxPool2d(2, 2),
            nn.Conv2d(64, 128, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm2d(128),
            nn.LeakyReLU(0.2, inplace=True),
            nn.MaxPool2d(2, 2),
            nn.Conv2d(128, 256, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm2d(256),
            nn.LeakyReLU(0.2, inplace=True),
            nn.AdaptiveAvgPool2d((4, 4)),
        )
        self.head = nn.Sequential(
            nn.Flatten(),
            nn.Linear(256 * 4 * 4, embedding_dim),
            nn.LayerNorm(embedding_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        feat = self.features(x)
        emb = self.head(feat)
        norm = emb.norm(p=2, dim=1, keepdim=True).clamp(min=1e-8)
        return emb / norm


# Cung cấp hàm tiện ích extract_visual_embedding cho tương thích ngược
def extract_visual_embedding(img_rgb: np.ndarray, target_dim: int = 256) -> np.ndarray:
    """Trích xuất vector đặc trưng thị giác 256 chiều (L2-normalized) qua Deep CNN."""
    if Image is None or torch is None:
        return np.zeros(target_dim, dtype=np.float32)

    try:
        pil_img = Image.fromarray(img_rgb).resize((128, 128), Image.Resampling.BILINEAR)
        arr = np.array(pil_img, dtype=np.float32) / 255.0
        tensor = torch.from_numpy(arr).permute(2, 0, 1).unsqueeze(0)
        net = DeepVisualEmbeddingNet(embedding_dim=target_dim)
        if BACKBONE_WEIGHTS_PATH.exists():
            net.load_state_dict(torch.load(BACKBONE_WEIGHTS_PATH, map_location="cpu"))
        net.eval()
        with torch.no_grad():
            emb = net(tensor).squeeze(0).cpu().numpy()
        return emb
    except Exception:
        return np.zeros(target_dim, dtype=np.float32)


FORM_SENSITIVE_RE = re.compile(
    r'<input[^>]+type=["\']?(password|tel|number|text)["\']?[^>]*>',
    re.IGNORECASE,
)
PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type=["\']?password["\']?', re.IGNORECASE)

QR_CUES_RE = re.compile(
    r'(vietqr|vnpay-?qr|qr[-_]?code|mã\s*qr|quét\s*mã|scan\s*qr|qr[-_]?pay)',
    re.IGNORECASE,
)

APK_DOWNLOAD_RE = re.compile(
    r'(href=["\'][^"\']+\.apk["\']|download[^>]*\.apk|\.apk\b|tải\s*(?:file\s*)?apk|cài\s*đặt\s*(?:file\s*)?apk|tải\s*vneid\.apk|dvc\.apk)',
    re.IGNORECASE,
)


class PhishpediaBranch:
    """Bộ phân tích thị giác và xác thực thương hiệu dựa trên Deep CNN và 100 Brand KB."""

    def __init__(self, kb_path: Path | str | None = None) -> None:
        self.kb_path = Path(kb_path) if kb_path else KB_PATH
        self.brands: list[dict[str, Any]] = []
        self.brand_lookup: dict[str, dict[str, Any]] = {}
        self.keyword_to_brand: dict[str, dict[str, Any]] = {}
        self.official_domains_all: set[str] = set()
        self.kb_embeddings: np.ndarray | None = None
        self.kb_brand_ids: list[str] = []
        self.similarity_threshold: float = 0.70
        self.deep_backbone: DeepVisualEmbeddingNet | None = None
        self._load_kb()
        self._load_deep_model()
        self._load_logo_embeddings()

    def _load_kb(self) -> None:
        """Đọc danh sách 100 thương hiệu Việt Nam từ file JSON."""
        if not self.kb_path.exists():
            logger.warning("Không tìm thấy file KB tại %s", self.kb_path)
            return

        try:
            data = json.loads(self.kb_path.read_text(encoding="utf-8"))
            self.brands = data.get("brands", [])
            for b in self.brands:
                b_id = b["id"]
                self.brand_lookup[b_id] = b
                for off in b.get("official_domains", []):
                    self.official_domains_all.add(off.lower())
                for kw in b.get("keywords", []):
                    self.keyword_to_brand[kw.lower()] = b
        except Exception as e:
            logger.error("Lỗi khi nạp VN Brands KB: %s", e)

    def _load_deep_model(self) -> None:
        """Khởi tạo và nạp trọng số mô hình Deep Visual Embedding."""
        try:
            self.deep_backbone = DeepVisualEmbeddingNet(embedding_dim=256)
            if BACKBONE_WEIGHTS_PATH.exists():
                state_dict = torch.load(BACKBONE_WEIGHTS_PATH, map_location="cpu")
                self.deep_backbone.load_state_dict(state_dict)
            self.deep_backbone.eval()
        except Exception as e:
            logger.warning(f"Lỗi khi nạp Deep Visual Backbone: {e}")
            self.deep_backbone = None

    def _load_logo_embeddings(self) -> None:
        """Nạp ma trận logo embeddings và metadata từ joblib."""
        if LOGO_EMBEDDINGS_PATH.exists() and joblib is not None:
            try:
                data = joblib.load(LOGO_EMBEDDINGS_PATH)
                self.kb_embeddings = data.get("embeddings")
                self.kb_brand_ids = data.get("brand_ids", [])
                self.similarity_threshold = float(data.get("similarity_threshold", 0.70))
            except Exception as e:
                logger.warning(f"Lỗi khi nạp logo embeddings: {e}")

    def _propose_logo_regions(self, pil_img: Image.Image) -> list[Image.Image]:
        """Tạo các vùng ứng viên logo (Candidate Regions) từ screenshot theo Phishpedia."""
        w, h = pil_img.size
        candidates: list[Image.Image] = []

        # 1. Ứng viên toàn ảnh (trường hợp input là logo trực tiếp hoặc badge)
        candidates.append(pil_img)

        # 2. Vùng header trên cùng (navigation bar/logo thường nằm ở top 25% chiều cao)
        if h > 100:
            header_crop = pil_img.crop((0, 0, w, min(h, int(h * 0.25))))
            candidates.append(header_crop)

            # Vùng góc trên bên trái (nơi đặt logo ngân hàng phổ biến nhất)
            top_left_crop = pil_img.crop((0, 0, min(w, int(w * 0.40)), min(h, int(h * 0.20))))
            candidates.append(top_left_crop)

        # 3. Sử dụng Contour / Saliency proposals nếu có OpenCV
        if cv2 is not None and w > 120 and h > 120:
            try:
                img_cv = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
                gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
                blur = cv2.GaussianBlur(gray, (5, 5), 0)
                edges = cv2.Canny(blur, 50, 150)
                contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

                for cnt in sorted(contours, key=cv2.contourArea, reverse=True)[:5]:
                    x, y, cw, ch = cv2.boundingRect(cnt)
                    # Lọc tỷ lệ khung hình và diện tích phù hợp logo
                    if cw >= 32 and ch >= 32 and 0.25 <= (cw / ch) <= 4.0:
                        crop_box = pil_img.crop((x, y, x + cw, y + ch))
                        candidates.append(crop_box)
            except Exception:
                pass

        return candidates[:8]

    def match_logo_image(self, image_bytes: bytes | None) -> tuple[dict[str, Any] | None, float]:
        """So khớp ảnh đầu vào với kho Logo Embeddings tham chiếu của KB bằng Deep CNN."""
        if not image_bytes or len(image_bytes) < 64 or self.kb_embeddings is None or Image is None:
            return None, 0.0

        try:
            pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        except Exception:
            return None, 0.0

        if self.deep_backbone is None:
            return None, 0.0

        candidate_regions = self._propose_logo_regions(pil_img)
        best_brand: dict[str, Any] | None = None
        best_sim: float = 0.0

        for region in candidate_regions:
            try:
                resized = region.resize((128, 128), Image.Resampling.BILINEAR)
                arr = np.array(resized, dtype=np.float32) / 255.0
                tensor = torch.from_numpy(arr).permute(2, 0, 1).unsqueeze(0)

                with torch.no_grad():
                    query_emb = self.deep_backbone(tensor).squeeze(0).cpu().numpy()

                # Tính Cosine Similarity với 100 thương hiệu
                sims = np.dot(self.kb_embeddings, query_emb)
                max_idx = int(np.argmax(sims))
                max_sim = float(sims[max_idx])

                if max_sim > best_sim:
                    best_sim = max_sim
                    if max_sim >= self.similarity_threshold:
                        b_id = self.kb_brand_ids[max_idx]
                        best_brand = self.brand_lookup.get(b_id)
            except Exception:
                continue

        return best_brand, best_sim

    def analyze(
        self,
        url: str,
        dom: str | None = None,
        image_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        """Phân tích thị giác, xác thực official domain và phát hiện form/QR/APK."""
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower()
        except Exception:
            host = ""

        reg_domain = _extract_registered_domain(host) or host
        dom_text = dom or ""
        clean_dom_text = re.sub(r'<(script|style|svg|noscript)[^>]*>.*?</\1>', ' ', dom_text, flags=re.IGNORECASE | re.DOTALL)
        clean_dom_text = re.sub(r'<[^>]+>', ' ', clean_dom_text)
        missing_modalities: list[str] = []
        is_valid_image = False
        img_w, img_h = 0, 0
        if image_bytes and len(image_bytes) >= 64 and Image is not None:
            try:
                test_im = Image.open(io.BytesIO(image_bytes))
                img_w, img_h = test_im.size
                test_im.verify()
                is_valid_image = True
            except Exception:
                is_valid_image = False

        if not dom:
            missing_modalities.append("dom")
        if not is_valid_image:
            missing_modalities.append("image")

        # 1. Nhận diện thương hiệu xuất hiện trên trang
        detected_brand: dict[str, Any] | None = None
        brand_match_source = "none"
        visual_similarity = 0.0

        # 0. Nếu domain hiện tại là official domain (hoặc cùng gốc .vn định danh) của 1 trong 100 thương hiệu VN -> xác nhận chính thức ngay
        for b in self.brands:
            off_doms = [d.lower() for d in b.get("official_domains", [])]
            if _is_same_official_entity(host, reg_domain, off_doms):
                detected_brand = b
                brand_match_source = f"official_domain:{b['id']}"
                break

        # Ưu tiên nhận diện bằng thị giác trên ảnh (Visual Deep Metric Matching theo Phishpedia)
        if not detected_brand and is_valid_image and image_bytes:
            matched_b, sim = self.match_logo_image(image_bytes)
            if matched_b and not _is_third_party_sso_context(matched_b, host, dom_text, clean_dom_text):
                visual_similarity = sim
                is_full_viewport = (img_w >= 480 and img_h >= 320 and (img_w * img_h) >= 200_000)
                if not is_full_viewport or sim >= 0.96:
                    detected_brand = matched_b
                    brand_match_source = f"visual_phishpedia_logo:{matched_b['id']} (sim={sim:.3f})"
                else:
                    brand_kws = [k.lower() for k in matched_b.get("keywords", []) if len(k) >= 3]
                    if any(re.search(r'\b' + re.escape(k) + r'\b', clean_dom_text, re.IGNORECASE) or k in url.lower() for k in brand_kws):
                        detected_brand = matched_b
                        brand_match_source = f"visual_phishpedia_logo:{matched_b['id']} (sim={sim:.3f})"

        # Nếu ảnh chưa nhận diện được (hoặc thiếu ảnh), kiểm tra trong văn bản hiển thị của DOM/Title
        if not detected_brand and clean_dom_text.strip():
            for kw, brand in self.keyword_to_brand.items():
                if kw in ("meta",) and "facebook" not in clean_dom_text.lower():
                    continue
                if _is_third_party_sso_context(brand, host, dom_text, clean_dom_text):
                    continue
                pattern = r'\b' + re.escape(kw) + r'\b'
                if re.search(pattern, clean_dom_text, re.IGNORECASE):
                    detected_brand = brand
                    brand_match_source = f"dom_keyword:{kw}"
                    break

        # Nếu DOM chưa thấy, kiểm tra trong host/path (bỏ qua query string như ?query=... trên công cụ tìm kiếm)
        url_host_path = f"{host}{(parsed.path if 'parsed' in locals() else '')}".lower()
        if not detected_brand:
            for kw, brand in self.keyword_to_brand.items():
                if len(kw) >= 4 and (kw in host or kw in url_host_path):
                    detected_brand = brand
                    brand_match_source = f"url_keyword:{kw}"
                    break

        # 3. Phát hiện Form / Password Input (DOM-Scope Isolation: tách header/nav/footer/modal khỏi trang nội dung dài)
        has_article_structure = bool(
            re.search(r'<(article|main)\b', dom_text, re.IGNORECASE)
            or len(re.findall(r'<p\b', dom_text, re.IGNORECASE)) >= 3
            or len(clean_dom_text.split()) >= 100
        ) and len(clean_dom_text.split()) >= 80

        scoped_dom_for_form = dom_text
        if has_article_structure:
            scoped_dom_for_form = re.sub(
                r'<(header|nav|footer|aside)\b[^>]*>.*?</\1>',
                ' ',
                dom_text,
                flags=re.IGNORECASE | re.DOTALL,
            )
            scoped_dom_for_form = re.sub(
                r'<div\b[^>]*(?:role=["\']dialog["\']|aria-modal=["\']true["\']|(?:class|id)=["\'][^"\']*(?:modal|popup|login-box|auth-modal)[^"\']*["\'])[^>]*>.*?</div>',
                ' ',
                scoped_dom_for_form,
                flags=re.IGNORECASE | re.DOTALL,
            )

        has_form = bool(re.search(r'<form\b', scoped_dom_for_form, re.IGNORECASE))
        has_password = bool(PASSWORD_INPUT_RE.search(scoped_dom_for_form))
        has_sensitive_inputs = bool(FORM_SENSITIVE_RE.search(scoped_dom_for_form))

        # 4. Phát hiện mã QR / VietQR
        has_qr_cue = bool(QR_CUES_RE.search(dom_text)) or bool(QR_CUES_RE.search(url))

        # 5. Phát hiện liên kết tải file APK
        has_apk_download = bool(APK_DOWNLOAD_RE.search(dom_text)) or bool(APK_DOWNLOAD_RE.search(url))

        # 2. Xác thực tên miền chính thức (Official Domain Verification)
        is_official = False
        is_impersonation = False
        search_or_news_hosts = (
            "coccoc.com", "google.com", "google.com.vn", "bing.com", "duckduckgo.com",
            "yahoo.com", "yandex.com", "wikipedia.org", "vnexpress.net", "tuoitre.vn",
            "thanhnien.vn", "dantri.com.vn", "vietnamnet.vn", "baodautu.vn", "cafef.vn",
        )
        is_trusted_portal = any(reg_domain == h or host.endswith("." + h) for h in search_or_news_hosts)

        if detected_brand:
            official_domains = [d.lower() for d in detected_brand.get("official_domains", [])]
            if _is_same_official_entity(host, reg_domain, official_domains):
                is_official = True

            if not is_official and not _is_third_party_sso_context(detected_brand, host, dom_text, clean_dom_text):
                # Chỉ kết luận mạo danh thương hiệu khi:
                # - Không phải cổng tìm kiếm/báo chí phổ thông, VÀ
                # - Nếu là trang bài báo dài (<article>/nhiều <p>), phải có logo khớp cao (>=0.90) hoặc tên thương hiệu trong host hoặc form nhạy cảm nằm trong thân trang
                brand_kws = [k.lower() for k in detected_brand.get("keywords", []) if len(k) >= 3]
                has_brand_in_host = any(k in host for k in brand_kws)
                has_credential_lure = has_password or has_qr_cue or has_apk_download
                if not is_trusted_portal:
                    if has_article_structure and not has_brand_in_host and visual_similarity < 0.90:
                        # Trang nội dung/diễn đàn dài chỉ coi là giả mạo nếu chính form trong thân bài nhắc tới thương hiệu hoặc có tải APK
                        form_blocks = " ".join(re.findall(r'<form\b[^>]*>.*?</form>', scoped_dom_for_form, flags=re.IGNORECASE | re.DOTALL)).lower()
                        if (any(k in form_blocks for k in brand_kws) and (has_password or has_qr_cue)) or has_apk_download:
                            is_impersonation = True
                    elif visual_similarity >= 0.92 or has_brand_in_host or has_credential_lure:
                        is_impersonation = True
        else:
            # Kiểm tra xem host có thuộc bất kỳ domain chính thức (hoặc cùng gốc .vn định danh) nào trong toàn bộ KB không
            if _is_same_official_entity(host, reg_domain, list(self.official_domains_all)):
                is_official = True

        # 6. Tổng hợp điểm số xác suất Phishing Thị giác (p_visual) & Reasons
        reasons: list[dict[str, Any]] = []
        p_visual = 0.05

        if is_official:
            p_visual = 0.02
        elif is_impersonation:
            # Phát hiện mạo danh thương hiệu trên tên miền không chính thức
            brand_name = detected_brand["name"] if detected_brand else "Thương hiệu lớn"
            p_visual = 0.75
            if has_password or has_form:
                p_visual = max(p_visual, 0.92)
            if has_apk_download:
                p_visual = max(p_visual, 0.95)
            if has_qr_cue:
                p_visual = max(p_visual, 0.88)

            reasons.append({
                "code": "VISUAL_BRAND_IMPERSONATION",
                "message": f"Phát hiện dấu hiệu mạo danh thương hiệu {brand_name} trên tên miền không chính thức: {host}",
                "severity": "high",
                "evidence": {
                    "brand": brand_name,
                    "official_domains": detected_brand.get("official_domains", []) if detected_brand else [],
                    "current_domain": host,
                    "matched_by": brand_match_source,
                    "similarity": round(visual_similarity, 3) if visual_similarity > 0 else None,
                },
            })
        else:
            if has_password:
                p_visual += 0.25
                reasons.append({
                    "code": "FORM_PASSWORD_HARVESTING",
                    "message": "Trang chứa trường nhập mật khẩu trên tên miền chưa xác minh danh tính.",
                    "severity": "medium",
                    "evidence": {"has_password_field": True},
                })
            if has_apk_download:
                p_visual += 0.35
                reasons.append({
                    "code": "APK_DOWNLOAD_OFFER",
                    "message": "Trang cung cấp file cài đặt ứng dụng Android (.apk) ngoài Google Play Store.",
                    "severity": "high",
                    "evidence": {"apk_detected": True},
                })
            if has_qr_cue:
                p_visual += 0.20
                reasons.append({
                    "code": "QR_PAYMENT_CUE",
                    "message": "Trang hiển thị yêu cầu quét mã QR / VietQR thanh toán.",
                    "severity": "medium",
                    "evidence": {"qr_cue": True},
                })

        p_visual = max(0.01, min(0.99, p_visual))

        return {
            "p_visual": round(p_visual, 4),
            "detected_brand": detected_brand["name"] if detected_brand else None,
            "detected_brand_id": detected_brand["id"] if detected_brand else None,
            "is_impersonation": is_impersonation,
            "is_official_domain": is_official,
            "has_login_form": has_form or has_password or has_sensitive_inputs,
            "has_password_field": has_password,
            "has_qr_cue": has_qr_cue,
            "has_apk_download": has_apk_download,
            "visual_similarity": round(visual_similarity, 4),
            "match_source": brand_match_source,
            "missing_modalities": missing_modalities,
            "reasons": reasons,
        }
