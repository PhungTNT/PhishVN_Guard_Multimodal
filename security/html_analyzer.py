import hashlib
import json
import re
import sys
import warnings
from pathlib import Path
from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

# Bỏ qua cảnh báo BeautifulSoup khi nhận chuỗi giống đường dẫn tệp
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

OTP_CCCD_PATTERN = re.compile(r"(cccd|cmnd|otp|ma[\s_-]?xac[\s_-]?nhan|citizen)", re.IGNORECASE)
CHAT_PATTERN = re.compile(r"(zalo\.me|t\.me|telegram\.me)", re.IGNORECASE)
APK_PATTERN = re.compile(r"\.apk(\?|$)", re.IGNORECASE)
JS_NET_PATTERN = re.compile(r"\b(fetch|XMLHttpRequest)\b")


def analyze_html(html_text_or_path: str) -> dict:
    # Kiểm tra nếu đầu vào là đường dẫn tệp thì tự động đọc nội dung tệp
    try:
        p = Path(html_text_or_path)
        if p.exists() and p.is_file():
            html_text = p.read_text(encoding="utf-8", errors="ignore")
        else:
            html_text = str(html_text_or_path)
    except Exception:
        html_text = str(html_text_or_path)

    soup = BeautifulSoup(html_text, "html.parser")
    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    links = soup.find_all("a", href=True)
    scripts = soup.find_all("script")

    form_actions = [f.get("action", "") for f in forms]
    has_password = False
    has_otp_or_cccd = False

    for inp in inputs:
        inp_type = (inp.get("type") or "text").lower()
        inp_name = inp.get("name") or ""
        inp_id = inp.get("id") or ""
        inp_placeholder = inp.get("placeholder") or ""
        combined = f"{inp_name} {inp_id} {inp_placeholder}"

        if inp_type == "password":
            has_password = True
        if OTP_CCCD_PATTERN.search(combined):
            has_otp_or_cccd = True

    hrefs = [a["href"] for a in links]
    has_chat_link = any(CHAT_PATTERN.search(h) for h in hrefs)
    has_apk_link = any(APK_PATTERN.search(h) for h in hrefs)

    script_hashes = []
    has_js_network_call = False
    for s in scripts:
        content = (s.string or "").strip()
        if content:
            script_hashes.append(hashlib.sha256(content.encode("utf-8")).hexdigest()[:16])
            if JS_NET_PATTERN.search(content):
                has_js_network_call = True

    return {
        "form_count": len(forms),
        "form_actions": form_actions,
        "has_password": has_password,
        "password_inputs": sum(1 for i in inputs if (i.get("type") or "").lower() == "password"),
        "has_otp_or_cccd": has_otp_or_cccd,
        "has_chat_link": has_chat_link,
        "has_apk_link": has_apk_link,
        "has_js_network_call": has_js_network_call,
        "script_hashes": script_hashes,
        "link_count": len(hrefs),
    }


# Hàm analyze tương thích ngược với pytest (test_contract.py)
def analyze(html_text_or_path: str) -> dict:
    return analyze_html(html_text_or_path)


def analyze_file(path: str | Path) -> dict:
    p = Path(path)
    content = p.read_text(encoding="utf-8", errors="ignore")
    result = analyze_html(content)
    result["file"] = str(p)
    return result


if __name__ == "__main__":
    target_path = sys.argv[1] if len(sys.argv) > 1 else "data/fixtures/benign.html"
    print(json.dumps(analyze_file(target_path), ensure_ascii=False, indent=2))