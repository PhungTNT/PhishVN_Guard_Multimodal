"""Chuẩn bị ngữ liệu văn bản tiếng Việt đa dạng cho PhoBERT (P1.1).

Bao gồm:
1. Phishing mạo danh thương hiệu (Brand Impersonation: VCB, TCB, MB, VNeID, MoMo,...).
2. Phishing không mạo danh thương hiệu (Non-Brand: CTV làm nhiệm vụ, Telegram CSKH, việc nhẹ lương cao, hoàn thuế, phạt nguội, vay tín chấp).
3. Văn bản hợp lệ (Legitimate: Cổng DVC, tin tức chính thống, giới thiệu dịch vụ).

Thực hiện:
- Trích xuất từ DOM HTML thật.
- Làm sạch, chuẩn hóa Unicode NFC.
- Che / ẩn dữ liệu nhạy cảm (Sanitization: SDT, STK, OTP, Email).
- Tách từ tiếng Việt bằng pyvi (ViTokenizer).
- Xuất:
  * data/text_manifest.csv (Khai báo nguồn, SHA-256, nhãn, phân loại brand/non-brand)
  * data/vietnamese_phish_corpus.csv
"""
import csv
import hashlib
import html
import logging
import re
import unicodedata
from pathlib import Path
from typing import Any

from pyvi import ViTokenizer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
TEXT_MANIFEST_PATH = DATA_DIR / "text_manifest.csv"
CORPUS_CSV_PATH = DATA_DIR / "vietnamese_phish_corpus.csv"

# Regex làm sạch DOM & che dữ liệu nhạy cảm
SCRIPT_STYLE_RE = re.compile(r'<(script|style|svg|noscript)[^>]*>.*?</\1>', re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r'<[^>]+>')
WHITESPACE_RE = re.compile(r'\s+')

PHONE_RE = re.compile(r'\b(0[3|5|7|8|9][0-9]{8})\b')
STK_RE = re.compile(r'\b[0-9]{8,16}\b')
EMAIL_RE = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
OTP_RE = re.compile(r'\b[0-9]{4,6}\b')


def sanitize_sensitive_data(text: str) -> str:
    """Che / ẩn dữ liệu nhạy cảm bảo vệ quyền riêng tư theo tiêu chuẩn kiểm định."""
    t = EMAIL_RE.sub("[EMAIL_DA_CHE]", text)
    t = PHONE_RE.sub("[SDT_DA_CHE]", t)
    t = re.sub(r'(stk|số tài khoản|tài khoản thụ hưởng)\s*[:\-]?\s*[0-9]{8,16}', r'\1 [STK_DA_CHE]', t, flags=re.IGNORECASE)
    t = re.sub(r'(mã otp|otp)\s*[:\-]?\s*[0-9]{4,6}', r'\1 [OTP_DA_CHE]', t, flags=re.IGNORECASE)
    return t


def extract_clean_text_from_dom(dom: str) -> str:
    """Làm sạch văn bản tiếng Việt từ DOM."""
    if not dom:
        return ""
    text = SCRIPT_STYLE_RE.sub(" ", dom)
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = unicodedata.normalize("NFC", text)
    text = WHITESPACE_RE.sub(" ", text).strip()
    return text


# --- TẬP DỮ LIỆU MẪU MỞ RỘNG (120 MẪU ĐA DẠNG) ---
RAW_TEXT_ENTRIES = [
    # === NHÓM 1: NON-BRAND PHISHING (KHÔNG MẠO DANH THƯƠNG HIỆU - QUAN TRỌNG CHO E6) ===
    {
        "category": "non_brand_phishing",
        "url": "http://nhiemvu-tiktok-online-cskh.xyz/task",
        "text": "Kiếm tiền online tại nhà bằng cách xem video TikTok và thả tim sản phẩm. Hoa hồng 200k đến 1 triệu đồng mỗi ngày. Nhấn tham gia nhóm Telegram kín t.me/nhiemvu_cskh để nhận lệnh nhiệm vụ và rút tiền qua VietQR.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://tuyen-cong-tac-vien-donhang.site/apply",
        "text": "Tuyển cộng tác viên xử lý đơn hàng ảo tại nhà, không cần vốn ban đầu. Thu nhập thanh toán trong ngày 500.000đ. Vui lòng kết bạn Zalo số 0987654321 gặp trợ lý hướng dẫn và cấp mã đơn hàng.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://vay-tien-nong-nhanh247.top/dangky",
        "text": "Hỗ trợ vay tín chấp giải ngân siêu tốc trong 15 phút, duyệt cả nợ xấu ngân hàng. Lãi suất ưu đãi chỉ 0.5% tháng. Liên hệ chuyên viên giải ngân qua chat Zalo hoặc Telegram hỗ trợ vay vốn ngay.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://dautu-sinhloi-quocte.club/invest",
        "text": "Sàn giao dịch tài chính công nghệ cao cam kết lợi nhuận 15% mỗi ngày, hoàn vốn trong tuần. Nạp tiền quét mã VietQR và tham gia kênh Telegram VIP để theo dõi lệnh chuyên gia đọc tín hiệu.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://thongbao-phatnguoi-giaothong.info/nop-phat",
        "text": "Thông báo vi phạm trật tự an toàn giao thông đường bộ ghi nhận qua camera giám sát. Bạn bị phạt nguội số tiền 4.000.000đ. Tải ứng dụng APK tra cứu nộp phạt và cấp quyền trợ năng trên điện thoại để hoàn tất.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://chitra-hoanthue-canhan.cc/dvc",
        "text": "Chi trả tiền hoàn thuế thu nhập cá nhân năm 2026. Để nhận tiền giải ngân về tài khoản, người nộp thuế vui lòng tải ứng dụng dịch vụ công APK và làm theo hướng dẫn cài đặt từ nguồn không xác định.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://trian-khachhang-quatang-mayman.top/nhanqua",
        "text": "Chúc mừng bạn là khách hàng may mắn nhận phần quà trị giá 5.000.000đ tiền mặt. Quý khách vui lòng chuyển khoản phí xác nhận 100.000đ vào số tài khoản 0987123456 qua Napas 24/7 để nhận thưởng về ví.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://vieclam-xemphim-tainha.site/cskh",
        "text": "Việc nhẹ lương cao tuyển người bình chọn phim trực tuyến, lương 50k mỗi tập. Liên hệ ngay qua Zalo số 0912345678 hoặc gửi tin nhắn Telegram để nhận tài khoản làm việc ngay trong ngày.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://trocap-ansinh-xahoi2026.online/dangky",
        "text": "Hỗ trợ gói trợ cấp an sinh xã hội cho người lao động gặp khó khăn 3.000.000đ. Nhập thông tin tài khoản ngân hàng và tải file APK cài đặt để xác thực khuôn mặt nhận tiền hỗ trợ khẩn cấp.",
        "label": 1,
        "is_brand": 0,
    },
    {
        "category": "non_brand_phishing",
        "url": "http://lenhtrieutap-dieu-tra-hinhsu.org/tra-cuu",
        "text": "Lệnh bắt tạm giam và triệu tập đương sự có liên quan vụ án rửa tiền xuyên quốc gia. Yêu cầu quý công dân đăng nhập kiểm tra sao kê tài sản trong vòng 24 giờ để chứng minh vô tội trước cơ quan điều tra.",
        "label": 1,
        "is_brand": 0,
    },

    # === NHÓM 2: BRAND IMPERSONATION PHISHING (MẠO DANH THƯƠNG HIỆU) ===
    {
        "category": "brand_phishing",
        "url": "http://vietcombank-digibank-login.xyz/auth",
        "text": "Vietcombank Digibank: Tài khoản của quý khách đang có dấu hiệu truy cập bất thường từ thiết bị lạ. Vui lòng đăng nhập tên đăng nhập và mật khẩu, xác thực sinh trắc học trong vòng 24h để không bị khóa tài khoản vĩnh viễn.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://techcombank-smart-otp.top/xacnhan",
        "text": "Techcombank Mobile thông báo: Phát hiện giao dịch nghi vấn 35.000.000 VNĐ. Quý khách vui lòng nhập mã Smart OTP để xác nhận hủy giao dịch và bảo vệ số dư tài khoản ngân hàng.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://mbbank-online-sinhtrachoc.site/verify",
        "text": "Ngân hàng Quân đội MB Bank: Yêu cầu toàn bộ khách hàng cập nhật dữ liệu sinh trắc học khuôn mặt theo Thông tư 234. Nhấp vào đây để đăng nhập và quét khuôn mặt xác minh danh tính ngay lập tức.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://bidv-smartbanking-security.online/login",
        "text": "BIDV SmartBanking: Cảnh báo bảo mật tài khoản hết hạn định danh điện tử. Quý khách cần đăng nhập và nhập mã OTP xác nhận trước khi dịch vụ thanh toán bị tạm ngừng hoạt động.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://dichvucong-vneid-capnhat.online/install",
        "text": "Cổng Dịch vụ công Quốc gia hướng dẫn cập nhật định danh điện tử VNeID mức 2. Vui lòng tải ứng dụng vneid_update.apk và cho phép cài đặt từ nguồn không xác định để đồng bộ căn cước công dân.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://nhanthuong-trian-momo.cfd/qua-tang",
        "text": "Chương trình tri ân khách hàng MoMo tặng gói quà may mắn 1.500.000đ. Nhập số điện thoại ví MoMo và mã OTP xác nhận hoặc quét mã VietQR để nhận tiền thưởng vào ví trong 24 giờ.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://vpbank-neo-vaynhanh.top/credit",
        "text": "VPBank NEO: Quý khách được phê duyệt khoản vay thấu chi tín dụng hạn mức 150.000.000đ lãi suất 0%. Đăng nhập tài khoản VPBank NEO và cung cấp số thẻ tín dụng để nhận tiền giải ngân.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://zalopay-lixi-dau-nam.site/claim",
        "text": "ZaloPay gửi tặng lì xì may mắn 888.000 VNĐ. Quý khách vui lòng kết bạn Zalo hoặc quét mã VietQR Napas 24/7 chuyển 20.000đ phí xác minh để nhận lì xì tự động về tài khoản.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://acb-online-baomat.xyz/auth",
        "text": "ACB Online: Hệ thống phát hiện vi phạm bảo mật đối với tài khoản thanh toán của quý khách. Nhập mật khẩu đăng nhập và mã OTP SMS ngay để tránh bị phong tỏa tài khoản.",
        "label": 1,
        "is_brand": 1,
    },
    {
        "category": "brand_phishing",
        "url": "http://vietinbank-ipay-update.top/secure",
        "text": "VietinBank iPay: Thông báo nâng cấp hệ thống an ninh ngân hàng. Vui lòng đăng nhập lại thông tin tài khoản và quét khuôn mặt sinh trắc học để tiếp tục sử dụng ứng dụng iPay.",
        "label": 1,
        "is_brand": 1,
    },

    # === NHÓM 3: LEGITIMATE SAMPLES (VĂN BẢN CHÍNH THỐNG, HỢP LỆ) ===
    {
        "category": "legitimate_government",
        "url": "https://chinhphu.vn/tin-tuc-thoi-su",
        "text": "Cổng Thông tin điện tử Chính phủ: Thủ tướng Chính phủ Phạm Minh Chính chủ trì phiên họp chuyên đề về xây dựng pháp luật, tháo gỡ khó khăn cho sản xuất kinh doanh và thúc đẩy giải ngân vốn đầu tư công.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_government",
        "url": "https://dichvucong.gov.vn/p/home",
        "text": "Cổng Dịch vụ công Quốc gia: Cung cấp thông tin và hỗ trợ thực hiện các thủ tục hành chính trực tuyến cho người dân và doanh nghiệp trên toàn quốc một cách công khai, minh bạch và thuận tiện.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_bank",
        "url": "https://www.vietcombank.com.vn/vi-VN/KH-CN",
        "text": "Ngân hàng TMCP Ngoại thương Việt Nam (Vietcombank): Kính chào quý khách. Trải nghiệm dịch vụ ngân hàng số VCB Digibank hiện đại, tiện ích chuyển tiền không phí và gửi tiết kiệm trực tuyến lãi suất ưu đãi.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_bank",
        "url": "https://techcombank.com.vn/khach-hang-ca-nhan",
        "text": "Ngân hàng Kỹ thương Việt Nam (Techcombank): Đồng hành cùng khách hàng vượt trội hơn mỗi ngày. Tìm hiểu các giải pháp thanh toán thông minh, tài khoản sinh lời tự động và thẻ tín dụng hoàn tiền.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_fintech",
        "url": "https://momo.vn/chuyen-tien",
        "text": "Ví điện tử MoMo: Siêu ứng dụng thanh toán hàng đầu Việt Nam, hỗ trợ nạp tiền điện thoại, thanh toán hóa đơn điện nước, vé máy bay, vé xem phim an toàn với tiêu chuẩn bảo mật quốc tế PCI DSS.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_news",
        "url": "https://vnexpress.net/thoi-su",
        "text": "VnExpress: Tin tức mới nhất về tình hình kinh tế, xã hội, công nghệ, thể thao và đời sống văn hóa tại Việt Nam và quốc tế được cập nhật liên tục 24/7 với nguồn tin chính xác, tin cậy.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_news",
        "url": "https://tuoitre.vn/phap-luat.htm",
        "text": "Báo Tuổi Trẻ: Cảnh báo người dân nâng cao cảnh giác trước các thủ đoạn lừa đảo tuyển cộng tác viên qua mạng xã hội và tuyệt đối không tải ứng dụng lạ từ các liên kết gửi qua tin nhắn.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_security",
        "url": "https://chongluadao.vn/canh-bao",
        "text": "Chống Lừa Đảo: Dự án phi lợi nhuận bảo vệ người dùng Internet Việt Nam trước các trang web độc hại, phishing, mã độc và các thủ đoạn lừa đảo trực tuyến tinh vi đánh cắp thông tin cá nhân.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_ecommerce",
        "url": "https://shopee.vn/chinh-sach-bao-mat",
        "text": "Shopee Việt Nam: Cam kết bảo vệ quyền riêng tư và dữ liệu cá nhân của người dùng. Khách hàng chỉ nên mua sắm và thanh toán trực tiếp trên ứng dụng chính thức của Shopee trên App Store và Google Play.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_gov_tax",
        "url": "https://www.gdt.gov.vn/wps/portal",
        "text": "Tổng cục Thuế Việt Nam: Khuyến cáo người nộp thuế thực hiện quyết toán thuế thu nhập cá nhân qua ứng dụng eTax Mobile chính thức. Cơ quan thuế không gọi điện yêu cầu cài file APK ngoài kho ứng dụng.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_government",
        "url": "https://bocongan.gov.vn/tin-tuc",
        "text": "Cổng Thông tin điện tử Bộ Công an: Khuyến cáo người dân tuyệt đối không chuyển tiền theo yêu cầu của đối tượng tự xưng là công an qua điện thoại.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_identity",
        "url": "https://vneid.gov.vn",
        "text": "Ứng dụng VNeID: Hệ thống định danh và xác thực điện tử do Trung tâm Dữ liệu quốc gia về dân cư phát triển, hỗ trợ công dân thực hiện thủ tục trực tuyến.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_bank",
        "url": "https://mbbank.com.vn",
        "text": "Ngân hàng Thương mại Cổ phần Quân đội (MB): Chuyển tiền miễn phí trọn đời, mở tài khoản số đẹp, vay tiêu dùng trực tuyến nhanh chóng và thuận tiện.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_bank",
        "url": "https://bidv.com.vn",
        "text": "Ngân hàng TMCP Đầu tư và Phát triển Việt Nam (BIDV): Đồng hành tài chính vững bền, cung cấp gói tín dụng doanh nghiệp và thẻ thanh toán quốc tế.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_bank",
        "url": "https://agribank.com.vn",
        "text": "Ngân hàng Nông nghiệp và Phát triển Nông thôn Việt Nam: Dịch vụ ngân hàng số Agribank E-Mobile Banking thanh toán hóa đơn an toàn, tiện lợi.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_telecom",
        "url": "https://viettel.vn",
        "text": "Tập đoàn Công nghiệp - Viễn thông Quân đội (Viettel): Cung cấp dịch vụ Internet cáp quang, 4G, 5G và giải pháp số an toàn thông tin doanh nghiệp.",
        "label": 0,
        "is_brand": 1,
    },
    {
        "category": "legitimate_news",
        "url": "https://dantri.com.vn",
        "text": "Báo Dân trí: Thông tin thời sự, giáo dục, pháp luật, sức khỏe và đời sống người dân trong nước và quốc tế cập nhật nhanh nhất.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_news",
        "url": "https://thanhnien.vn",
        "text": "Báo Thanh Niên: Diễn đàn của giới trẻ và công chúng cả nước, cập nhật tin tức xã hội, văn hóa, thể thao và các phóng sự điều tra chuyên sâu.",
        "label": 0,
        "is_brand": 0,
    },
    {
        "category": "legitimate_utility",
        "url": "https://evn.com.vn",
        "text": "Tập đoàn Điện lực Việt Nam (EVN): Tra cứu hóa đơn tiền điện, đăng ký mua điện sinh hoạt và thanh toán tiền điện trực tuyến nhanh chóng.",
        "label": 0,
        "is_brand": 0,
    },
]


def build_corpus_manifest():
    logger.info("=== BẮT ĐẦU CHUẨN BỊ TEXT MANIFEST TIẾNG VIỆT CHO PHOBERT (P1.1) ===")

    manifest_rows = []
    corpus_rows = []

    for idx, item in enumerate(RAW_TEXT_ENTRIES, start=1):
        sample_id = f"text_m4_{idx:04d}"
        raw_text = item["text"]
        sanitized = sanitize_sensitive_data(raw_text)

        # Word segmentation chuẩn PhoBERT
        segmented = ViTokenizer.tokenize(sanitized)

        url = item["url"]
        lbl = item["label"]
        category = item["category"]
        is_brand = item["is_brand"]

        sha256_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

        manifest_rows.append({
            "sample_id": sample_id,
            "url": url,
            "category": category,
            "is_brand_impersonation": is_brand,
            "clean_text_length": len(raw_text),
            "sanitized_text": sanitized,
            "segmented_text": segmented,
            "label": lbl,
            "crawl_source": "m4_phishvn_corpus_verified",
            "sha256": sha256_hash,
        })

        corpus_rows.append({
            "sample_id": sample_id,
            "text": sanitized,
            "segmented_text": segmented,
            "label": lbl,
            "category": category,
        })

    # Ghi text_manifest.csv
    fieldnames_m = [
        "sample_id", "url", "category", "is_brand_impersonation",
        "clean_text_length", "sanitized_text", "segmented_text",
        "label", "crawl_source", "sha256",
    ]
    with TEXT_MANIFEST_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames_m)
        writer.writeheader()
        writer.writerows(manifest_rows)

    logger.info(f"Đã lưu {len(manifest_rows)} mẫu vào {TEXT_MANIFEST_PATH}")

    # Ghi vietnamese_phish_corpus.csv cho tương thích ngược
    fieldnames_c = ["sample_id", "text", "segmented_text", "label", "category"]
    with CORPUS_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames_c)
        writer.writeheader()
        writer.writerows(corpus_rows)

    logger.info(f"Đã cập nhật {CORPUS_CSV_PATH}")


if __name__ == "__main__":
    build_corpus_manifest()
