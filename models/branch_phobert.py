"""Nhánh B: PhoBERT-base — Phân tích Ngữ nghĩa Tiếng Việt từ DOM bằng Transformer thật (P1.1).

Kiến trúc:
1. Tiền xử lý: Tách từ tiếng Việt chuẩn VinAI (pyvi ViTokenizer) + PhoBERT BPE Tokenizer.
2. Inference thực: Nạp checkpoint Transformer AutoModelForSequenceClassification (model.safetensors).
3. Forward pass qua mạng Deep Transformer sinh logits và xác suất phobert_prob.
4. Trích xuất đặc trưng chuyên biệt bối cảnh lừa đảo trực tuyến tại Việt Nam:
   - Kênh OTT ẩn danh: Zalo, Telegram.
   - Yếu tố chuyển tiền: Số tài khoản, Napas 24/7, VietQR.
   - Kịch bản lừa đảo qua file APK độc hại, quyền Trợ năng (Accessibility).
   - Từ ngữ thao túng tâm lý: Khẩn cấp/đe dọa, mồi nhử tài chính.
5. Phân định rõ ràng nguồn điểm số (Evidence Source Tracking) giữa Transformer logits và heuristic cues.
"""
from __future__ import annotations

import html
import json
import logging
import re
import unicodedata
from pathlib import Path
from typing import Any

from pyvi import ViTokenizer
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

logger = logging.getLogger(__name__)

# Regex làm sạch DOM
SCRIPT_STYLE_RE = re.compile(r'<(script|style|svg|noscript)[^>]*>.*?</\1>', re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r'<[^>]+>')
WHITESPACE_RE = re.compile(r'\s+')

# 1. Regex nhận diện Zalo / Telegram
ZALO_PATTERN = re.compile(
    r'(zalo\.me/\S+|chat\.zalo\.me|kết\s*bạn\s*zalo|liên\s*hệ\s*zalo|nhóm\s*zalo|qua\s*zalo|số\s*zalo\b)',
    re.IGNORECASE,
)
TELEGRAM_PATTERN = re.compile(
    r'(t\.me/\S+|telegram\.me/\S+|nhóm\s*telegram|kênh\s*telegram|hỗ\s*trợ\s*telegram|cskh\s*telegram)',
    re.IGNORECASE,
)

# 2. Regex nhận diện Số tài khoản & VietQR
BANK_ACCOUNT_PATTERN = re.compile(
    r'(số\s*tài\s*khoản|stk|chủ\s*tài\s*khoản|tài\s*khoản\s*thụ\s*hưởng|ngân\s*hàng\s*thụ\s*hưởng)\s*[:\-\s]*([0-9]{8,16})',
    re.IGNORECASE,
)
VIETQR_PATTERN = re.compile(
    r'(vietqr|quét\s*mã\s*vietqr|chuyển\s*khoản\s*vietqr|mã\s*qr\s*napas|napas\s*247)',
    re.IGNORECASE,
)

# 3. Regex nhận diện APK & Yêu cầu cấp quyền nguy hiểm
APK_PATTERN = re.compile(
    r'(tải\s*file\s*apk|tải\s*ứng\s*dụng\s*apk|cài\s*đặt\s*apk|cho\s*phép\s*nguồn\s*không\s*xác\s*định|quyền\s*trợ\s*năng|quyền\s*accessibility|cài\s*đặt\s*vneid\s*mức\s*2|ứng\s*dụng\s*bộ\s*công\s*an)',
    re.IGNORECASE,
)

# 4. Từ ngữ hối thúc / đe dọa / mồi nhử (Scam Urgency Lexicon)
URGENCY_KEYWORDS = [
    ("khóa tài khoản", 0.25),
    ("khoá tài khoản", 0.25),
    ("trong vòng 24h", 0.20),
    ("trong vòng 24 giờ", 0.20),
    ("xác thực sinh trắc học", 0.20),
    ("cập nhật sinh trắc học", 0.20),
    ("lệnh bắt", 0.35),
    ("triệu tập", 0.30),
    ("bộ công an", 0.20),
    ("viện kiểm sát", 0.30),
    ("tạm giam", 0.35),
    ("hoàn thuế", 0.25),
    ("nhận tiền tri ân", 0.25),
    ("trúng thưởng", 0.20),
    ("quà tặng tri ân", 0.20),
    ("giải ngân khoản vay", 0.25),
    ("nâng hạn mức tín dụng", 0.25),
    ("vi phạm an ninh mạng", 0.30),
    ("xác minh danh tính ngay", 0.20),
    ("nhập mã otp", 0.25),
    ("nạp xu", 0.25),
    ("nhập username để nạp", 0.25),
    ("nhận thưởng", 0.20),
    ("mở khóa hoàn tiền", 0.20),
]

# 5. Ngữ cảnh báo chí / khuyến cáo an toàn thông tin (ngôi thứ ba, không phải trang lừa đảo)
JOURNALISTIC_ADVISORY_RE = re.compile(
    r'(cảnh\s*báo\s*lừa\s*đảo|phát\s*hiện\s*[^\n.]{0,40}giả\s*mạo|thủ\s*đoạn\s*lừa\s*đảo|chiêu\s*trò\s*lừa\s*đảo|cơ\s*quan\s*chức\s*năng\s*khuyến\s*cáo|cục\s*an\s*toàn\s*thông\s*tin|bộ\s*công\s*an\s*khuyến\s*cáo|người\s*dân\s*cần\s*cảnh\s*giác|nạn\s*nhân\s*bị\s*lừa|trang\s*web\s*giả\s*mạo|website\s*giả\s*mạo|mạo\s*danh\s*các\s*sàn|phòng\s*chống\s*lừa\s*đảo|triệt\s*phá\s*đường\s*dây|bắt\s*giữ\s*đối\s*tượng)',
    re.IGNORECASE,
)

# 6. Lừa đảo không thương hiệu đặc trưng VN: Cờ bạc / Cá độ, Đầu tư, Việc làm
GAMBLING_URL_BRAND_RE = re.compile(
    r'(five88|fb88|jun88|hi88|kubet|789bet|new88|shbet|okvip|qh88|mb66|f8bet|go88|sunwin|rikvip|hitclub|taixiu|nohu|nhacai|cacuoc|xocdia)',
    re.IGNORECASE,
)
GAMBLING_DOM_RE = re.compile(
    r'(nhà\s*cái|cá\s*độ|cá\s*cược|tài\s*xỉu|nổ\s*hũ|xóc\s*đĩa|lô\s*đề|kèo\s*nhà\s*cái|casino\s*trực\s*tuyến|bắn\s*cá\s*đổi\s*thưởng|đá\s*gà\s*trực\s*tiếp|sảnh\s*game|khuyến\s*mãi\s*nạp\s*đầu|nạp\s*rút\s*24/7|cược\s*thể\s*thao|soi\s*kèo)',
    re.IGNORECASE,
)
INVESTMENT_JOB_SCAM_RE = re.compile(
    r'(sàn\s*giao\s*dịch\s*nhị\s*phân|cam\s*kết\s*lợi\s*nhuận|lãi\s*suất\s*mỗi\s*ngày|việc\s*nhẹ\s*lương\s*cao|cộng\s*tác\s*viên\s*chốt\s*đơn|làm\s*nhiệm\s*vụ\s*nhận\s*hoa\s*hồng|nạp\s*tiền\s*làm\s*nhiệm\s*vụ)',
    re.IGNORECASE,
)

TOKENIZER_DIR = Path(__file__).parent / "weights" / "phobert_tokenizer"
PHOBERT_WEIGHTS_DIR = Path(__file__).parent / "weights" / "phobert_weights"


class PhoBERTBranch:
    """Nhánh phân tích văn bản tiếng Việt từ DOM bằng kiến trúc PhoBERT Transformer thật."""

    def __init__(self, weights_dir: Path | str | None = None) -> None:
        self.weights_dir = Path(weights_dir) if weights_dir else PHOBERT_WEIGHTS_DIR
        self.tokenizer: Any = None
        self.model: Any = None
        self._init_phobert()

    def _init_phobert(self) -> None:
        """Nạp PhoBERT Tokenizer và checkpoint Transformer đã fine-tune từ model.safetensors."""
        # 1. Nạp Tokenizer
        if TOKENIZER_DIR.exists():
            try:
                self.tokenizer = AutoTokenizer.from_pretrained(str(TOKENIZER_DIR), use_fast=False)
            except Exception as e:
                logger.warning(f"Lỗi nạp PhoBERT tokenizer: {e}")

        # 2. Nạp Transformer Checkpoint
        target_dir = self.weights_dir if self.weights_dir.exists() else PHOBERT_WEIGHTS_DIR
        if (target_dir / "config.json").exists():
            try:
                self.model = AutoModelForSequenceClassification.from_pretrained(
                    str(target_dir),
                    num_labels=2,
                )
                self.model.eval()
                logger.info(f"Đã nạp Transformer weights thành công từ {target_dir}")
            except Exception as e:
                logger.warning(f"Lỗi nạp PhoBERT Transformer weights: {e}")

    def extract_clean_text(self, dom: str | None) -> str:
        """Trích xuất và làm sạch văn bản tiếng Việt từ DOM."""
        if not dom:
            return ""
        text = SCRIPT_STYLE_RE.sub(" ", dom)
        text = TAG_RE.sub(" ", text)
        text = html.unescape(text)
        text = unicodedata.normalize("NFC", text)
        text = WHITESPACE_RE.sub(" ", text).strip()
        return text

    def analyze(self, dom: str | None, url: str = "") -> dict[str, Any]:
        """Phân tích văn bản tiếng Việt từ DOM bằng Transformer và trích xuất đặc trưng."""
        clean_text = self.extract_clean_text(dom)
        lower_text = clean_text.lower()
        full_context = f"{url.lower()} {lower_text}"

        reasons: list[dict[str, Any]] = []
        missing_modalities: list[str] = []

        if not clean_text:
            missing_modalities.append("dom")

        # 1. Phát hiện Zalo
        zalo_matches = ZALO_PATTERN.findall(full_context)
        has_zalo = bool(zalo_matches)
        if has_zalo:
            reasons.append({
                "code": "TEXT_ZALO_REDIRECT",
                "message": "Phát hiện thông tin liên hệ / chuyển hướng qua Zalo.",
                "severity": "medium",
                "evidence": {"cues": list(set(zalo_matches))[:3], "score_source": "rule_heuristic"},
            })

        # 2. Phát hiện Telegram
        tele_matches = TELEGRAM_PATTERN.findall(full_context)
        has_telegram = bool(tele_matches)
        if has_telegram:
            reasons.append({
                "code": "TEXT_TELEGRAM_REDIRECT",
                "message": "Phát hiện kênh hỗ trợ / nhóm chat ẩn danh Telegram.",
                "severity": "medium",
                "evidence": {"cues": list(set(tele_matches))[:3], "score_source": "rule_heuristic"},
            })

        # 3. Phát hiện Số tài khoản ngân hàng
        bank_matches = BANK_ACCOUNT_PATTERN.findall(clean_text)
        has_bank_account = bool(bank_matches)
        if has_bank_account:
            reasons.append({
                "code": "TEXT_BANK_ACCOUNT_REQUEST",
                "message": "Trang chứa thông tin yêu cầu chuyển tiền vào số tài khoản cá nhân.",
                "severity": "high",
                "evidence": {"stk_found": len(bank_matches), "score_source": "rule_heuristic"},
            })

        # 4. Phát hiện VietQR
        vietqr_matches = VIETQR_PATTERN.findall(full_context)
        has_vietqr = bool(vietqr_matches)
        if has_vietqr:
            reasons.append({
                "code": "TEXT_VIETQR_PAYMENT_CUE",
                "message": "Trang hiển thị yêu cầu thanh toán / chuyển tiền VietQR.",
                "severity": "medium",
                "evidence": {"cues": list(set(vietqr_matches))[:3], "score_source": "rule_heuristic"},
            })

        # 5. Phát hiện thủ đoạn APK độc hại
        apk_matches = APK_PATTERN.findall(full_context)
        has_apk = bool(apk_matches)
        if has_apk:
            reasons.append({
                "code": "TEXT_MALICIOUS_APK_PROMPT",
                "message": "Trang dẫn dụ tải file APK hoặc cấp quyền Trợ năng/Bảo mật trên điện thoại.",
                "severity": "high",
                "evidence": {"cues": list(set(apk_matches))[:3], "score_source": "rule_heuristic"},
            })

        # 5.5 Nhận diện bài viết báo chí / khuyến cáo an toàn thông tin (ngôi thứ ba)
        word_count = len(clean_text.split()) if clean_text else 0
        advisory_matches = JOURNALISTIC_ADVISORY_RE.findall(lower_text) if word_count >= 80 else []
        is_journalistic_advisory = bool(
            advisory_matches
            and not has_apk
            and not has_bank_account
            and not has_vietqr
        )

        # 6. Tính điểm Urgency / Thao túng tâm lý + Cờ bạc / Đầu tư / Việc làm
        urgency_score = 0.0
        detected_urgency_words: list[str] = []
        gambling_url_hits = GAMBLING_URL_BRAND_RE.findall(url.lower())
        gambling_dom_hits = GAMBLING_DOM_RE.findall(lower_text) if not is_journalistic_advisory else []
        inv_job_hits = INVESTMENT_JOB_SCAM_RE.findall(lower_text) if not is_journalistic_advisory else []

        has_gambling_scam = bool(
            not is_journalistic_advisory
            and (gambling_url_hits or len(set(m.lower() for m in gambling_dom_hits)) >= 1)
        )
        has_investment_job_scam = bool(not is_journalistic_advisory and inv_job_hits)

        if has_gambling_scam:
            cues = list(dict.fromkeys([m.lower() for m in (gambling_url_hits + gambling_dom_hits)]))[:4]
            reasons.append({
                "code": "TEXT_GAMBLING_BETTING_SITE",
                "message": f"Phát hiện dấu hiệu trang cờ bạc, cá độ trực tuyến trái phép ({', '.join(cues)}).",
                "severity": "high",
                "evidence": {"cues": cues, "score_source": "vn_gambling_lexicon"},
            })

        if has_investment_job_scam:
            cues = list(dict.fromkeys([m.lower() for m in inv_job_hits]))[:4]
            reasons.append({
                "code": "TEXT_INVESTMENT_JOB_SCAM",
                "message": f"Phát hiện dấu hiệu dụ dỗ đầu tư lợi nhuận cao hoặc việc làm lừa đảo ({', '.join(cues)}).",
                "severity": "high",
                "evidence": {"cues": cues, "score_source": "vn_scam_lexicon"},
            })

        if not is_journalistic_advisory:
            for kw, weight in URGENCY_KEYWORDS:
                if kw in lower_text:
                    urgency_score += weight
                    detected_urgency_words.append(kw)

        if detected_urgency_words:
            reasons.append({
                "code": "TEXT_PSYCHOLOGICAL_URGENCY",
                "message": f"Văn bản chứa từ ngữ thao túng tâm lý, đe dọa hoặc mồi nhử tài chính: {', '.join(detected_urgency_words[:4])}",
                "severity": "high" if urgency_score > 0.4 else "medium",
                "evidence": {"keywords": detected_urgency_words[:5], "urgency_score": round(urgency_score, 3), "score_source": "lexicon_weighting"},
            })

        # 7. INFERENCE THỰC BẰNG PHOBERT TRANSFORMER
        phobert_prob: float | None = None
        if clean_text and self.tokenizer is not None and self.model is not None:
            try:
                # Word segmentation chuẩn PhoBERT
                seg_text = ViTokenizer.tokenize(clean_text)
                inputs = self.tokenizer(
                    seg_text,
                    truncation=True,
                    padding=True,
                    max_length=128,
                    return_tensors="pt",
                )
                with torch.no_grad():
                    outputs = self.model(**inputs)
                    logits = outputs.logits
                    probs = torch.softmax(logits, dim=-1)
                    phobert_prob = float(probs[0, 1].item())
            except Exception as e:
                logger.debug(f"PhoBERT inference exception: {e}")

        # 8. Tính xác suất phishing văn bản tổng hợp (p_text)
        if not clean_text and not has_gambling_scam:
            p_text = 0.05
        elif is_journalistic_advisory:
            # Bài báo / khuyến cáo tường thuật ở ngôi thứ ba không phải trang lừa đảo trực tiếp
            p_text = 0.08 if phobert_prob is None else min(0.145, phobert_prob * 0.20)
        else:
            p_text = 0.05
            if has_gambling_scam:
                unique_gamble = len(set(m.lower() for m in (gambling_url_hits + gambling_dom_hits)))
                p_text = max(p_text, 0.88 if (gambling_url_hits or unique_gamble >= 2) else 0.74)
            if has_investment_job_scam:
                p_text = max(p_text, 0.78)
            if has_apk:
                p_text += 0.35
            if has_bank_account and (has_zalo or has_telegram):
                p_text += 0.30
            elif has_bank_account:
                p_text += 0.20
            if has_zalo or has_telegram:
                p_text += 0.15
            if has_vietqr and (has_zalo or has_telegram):
                p_text += 0.20

            p_text += min(0.35, urgency_score * 0.5)

            if phobert_prob is not None:
                has_any_cues = (
                    has_apk
                    or has_bank_account
                    or has_zalo
                    or has_telegram
                    or has_vietqr
                    or has_gambling_scam
                    or has_investment_job_scam
                    or urgency_score > 0
                )
                if has_any_cues:
                    p_text = max(p_text, phobert_prob)
                else:
                    p_text = min(0.145, phobert_prob * 0.22)

        p_text = max(0.01, min(0.99, p_text))

        if phobert_prob is not None and phobert_prob >= 0.50 and p_text >= 0.50 and not is_journalistic_advisory:
            reasons.append({
                "code": "TEXT_PHOBERT_MALICIOUS_SEMANTICS",
                "message": f"Mô hình PhoBERT Transformer phát hiện ngữ nghĩa văn bản tiếng Việt có dấu hiệu lừa đảo (Xác suất={phobert_prob:.2%}).",
                "severity": "high" if phobert_prob >= 0.70 else "medium",
                "evidence": {
                    "phobert_prob": round(phobert_prob, 4),
                    "score_source": "phobert_transformer_logits",
                    "model_checkpoint": "vinai/phobert-base-v2",
                },
            })

        return {
            "p_text": round(p_text, 4),
            "phobert_prob": round(phobert_prob, 4) if phobert_prob is not None else None,
            "clean_text_length": len(clean_text),
            "is_journalistic_advisory": is_journalistic_advisory,
            "has_gambling_scam": has_gambling_scam,
            "has_investment_job_scam": has_investment_job_scam,
            "has_zalo": has_zalo,
            "has_telegram": has_telegram,
            "has_bank_account": has_bank_account,
            "has_vietqr": has_vietqr,
            "has_apk": has_apk,
            "urgency_score": round(urgency_score, 4),
            "missing_modalities": missing_modalities,
            "reasons": reasons,
        }
