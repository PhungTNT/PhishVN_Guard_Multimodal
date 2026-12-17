import hashlib
import json
import re
import sys
import warnings
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

# Bỏ qua cảnh báo BeautifulSoup khi nhận chuỗi giống đường dẫn tệp
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

OTP_CCCD_PATTERN = re.compile(r"(cccd|cmnd|otp|ma[\s_-]?xac[\s_-]?nhan|citizen)", re.IGNORECASE)
CHAT_PATTERN = re.compile(r"(zalo\.me|t\.me|telegram\.me)", re.IGNORECASE)
APK_PATTERN = re.compile(r"\.apk(\?|$)", re.IGNORECASE)
JS_NET_PATTERN = re.compile(r"\b(fetch|XMLHttpRequest)\b")


MAX_HTML_BYTES = 2 * 1024 * 1024
# Only literal URL arguments; no evaluation and no network requests.
_FETCH_LITERAL = re.compile(r"\bfetch\s*\(\s*([\"'])(.{1,1024}?)\1", re.I | re.S)
_XHR_LITERAL = re.compile(r"\.open\s*\(\s*([\"'])(?:GET|POST|PUT)\1\s*,\s*([\"'])(.{1,1024}?)\2", re.I | re.S)


def _classify_destination(target: str, page_url: str | None) -> dict:
    """Offline classification; preserve only hostname and relation, not tokens/paths."""
    base = urlsplit(page_url) if page_url else None
    absolute = urljoin(page_url, target) if page_url else target
    parsed = urlsplit(absolute)
    host = (parsed.hostname or "").lower()
    basehost = ((base.hostname or "").lower() if base else "")
    messaging = host in {"t.me", "telegram.me", "zalo.me"} or host.endswith((".telegram.me", ".zalo.me"))
    relation = ("messaging_api" if messaging else "same_host" if host and host == basehost else
                "external_host" if host else "relative_or_unknown")
    return {"host": host or None, "relation": relation, "scheme":parsed.scheme or None}


def analyze_html(html_text_or_path: str, page_url: str | None = None) -> dict:
    """Analyze *already saved* HTML without visiting or executing anything."""
    value = str(html_text_or_path)
    html_text = value
    if len(value) <= 4096 and not value.lstrip().startswith('<'):
        try:
            p = Path(value)
            if p.is_file():
                if p.stat().st_size > MAX_HTML_BYTES: raise ValueError('HTML exceeds 2 MiB')
                html_text = p.read_text(encoding='utf-8', errors='replace')
        except (OSError, ValueError) as exc:
            if isinstance(exc, ValueError) and '2 MiB' in str(exc): raise
    if len(html_text.encode('utf-8')) > MAX_HTML_BYTES:
        raise ValueError('HTML exceeds 2 MiB')
    soup = BeautifulSoup(html_text, "html.parser")
    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    links = soup.find_all("a", href=True)
    scripts = soup.find_all("script")
    styles = soup.find_all("style")
    form_actions = [f.get("action", "") for f in forms]
    destinations = [_classify_destination(f.get("action", ""), page_url) for f in forms if f.get("action")]
    has_password = any((i.get('type') or '').lower() == 'password' for i in inputs)
    has_otp_or_cccd = any(OTP_CCCD_PATTERN.search(' '.join(str(i.get(k) or '') for k in ('name','id','placeholder'))) for i in inputs)
    hrefs = [a['href'] for a in links]
    has_chat_link = any(CHAT_PATTERN.search(h) for h in hrefs)
    has_apk_link = any(APK_PATTERN.search(h) for h in hrefs)
    script_hashes = []
    css_hashes = []
    endpoints = []
    has_js_network_call = False
    for script in scripts:
        content = (script.string or '').strip()
        if script.get('src'):
            # Hash a reference only; a remote asset has not been downloaded/hashed.
            endpoints.append({**_classify_destination(script['src'], page_url), 'type':'script_src'})
        if not content: continue
        script_hashes.append(hashlib.sha256(content.encode()).hexdigest())
        if JS_NET_PATTERN.search(content): has_js_network_call = True
        for match in _FETCH_LITERAL.finditer(content):
            endpoints.append({**_classify_destination(match.group(2), page_url), 'type':'fetch'})
        for match in _XHR_LITERAL.finditer(content):
            endpoints.append({**_classify_destination(match.group(3), page_url), 'type':'xhr'})
    for style in styles:
        if style.string: css_hashes.append(hashlib.sha256(style.string.strip().encode()).hexdigest())
    for link in soup.find_all('link',href=True):
        if 'stylesheet' in (link.get('rel') or []):
            endpoints.append({**_classify_destination(link['href'], page_url),'type':'css_ref'})
    return {
        'form_count':len(forms), 'form_actions':form_actions,
        'form_destinations':destinations, 'network_endpoints':endpoints,
        'has_password':has_password,'password_inputs':sum((i.get('type') or '').lower()=='password' for i in inputs),
        'has_otp_or_cccd':bool(has_otp_or_cccd),'has_chat_link':has_chat_link,
        'has_apk_link':has_apk_link,'has_js_network_call':has_js_network_call,
        'script_hashes':script_hashes,'css_hashes':css_hashes,'link_count':len(hrefs),
        'kit_fingerprint':hashlib.sha256('|'.join(sorted(script_hashes+css_hashes)).encode()).hexdigest() if (script_hashes or css_hashes) else None,
        'method':'static_html_only',
    }


def analyze(html_text_or_path: str) -> dict:
    return analyze_html(html_text_or_path)


def analyze_file(path: str | Path, page_url: str | None = None) -> dict:
    p=Path(path)
    if p.stat().st_size > MAX_HTML_BYTES: raise ValueError('HTML exceeds 2 MiB')
    result=analyze_html(p.read_text(encoding='utf-8', errors='replace'),page_url=page_url)
    result['file']=str(p)
    return result


if __name__ == '__main__':
    target_path = sys.argv[1] if len(sys.argv)>1 else 'data/fixtures/benign.html'
    print(json.dumps(analyze_file(target_path),ensure_ascii=False,indent=2))
