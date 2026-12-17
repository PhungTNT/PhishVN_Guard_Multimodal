"""
M2_localtest/crawl_m2_local.py
Hardened, safe, async, multi-worker, resumable Playwright crawler for PhishVN Guard (M2 -> M4).
Targets Full Proposal Spec: >= 1,000 live Phishing + >= 2,000 live Benign = 3,000 URLs.

Security & Safety Controls:
  1. Pure ephemeral incognito browser contexts (no cookies/history/profile reuse).
  2. Strict SSRF & LAN protection: blocks localhost, RFC1918 private IPs, link-local,
     metadata endpoints (169.254.169.254), .local/.internal, and non-http(s) schemes.
  3. Zero downloads (`accept_downloads=False`), blocks executables/archives/scripts/macros,
     blocks Service Workers, WebSockets, media, fonts, popups, and JS dialogs.
  4. Passive read-only capture (`interaction=False`): never fills forms or clicks untrusted links.
  5. DOM-bomb cap (max 5 MB HTML) + Parked/Suspended/Soft-404 page filtering.

All outputs are stored strictly inside M2_localtest/.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from playwright.async_api import async_playwright

M2_ROOT = Path(__file__).resolve().parent
SEEDS_CSV = M2_ROOT / "seeds" / "seed_urls.csv"
CAPTURES_DIR = M2_ROOT / "captures_v2"
STATE_JSONL = M2_ROOT / "crawl_state.jsonl"

MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MB DOM-bomb guard

BLOCKED_EXTENSIONS = (
    ".exe", ".dll", ".msi", ".apk", ".ipa", ".dmg", ".iso", ".bin", ".sh",
    ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".scr", ".jar", ".jnlp", ".lnk",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".cab",
    ".docm", ".xlsm", ".pptm", ".pdf",
    ".mp4", ".webm", ".avi", ".mov", ".mkv", ".mp3", ".wav",
)

BLOCKED_RESOURCE_TYPES = {"media", "font", "websocket", "eventsource"}

# Known parked / suspended / soft-404 phrases that often still return HTTP 200
PARKED_OR_DEAD_PATTERNS = [
    "this domain is for sale",
    "buy this domain",
    "domain is parked",
    "parked free, courtesy of",
    "godaddy.com/domainsearch",
    "sedoparking.com",
    "afternic.com",
    "dan.com/buy-domain",
    "hugedomains.com",
    "account suspended",
    "this account has been suspended",
    "website has been suspended",
    "deployment_not_found",
    "this deployment cannot be found",
    "404: not found",
    "404 not found",
    "error 1016",
    "error 522",
    "error 521",
    "origin dns error",
    "access denied |",
    "attention required! | cloudflare",
    "sorry, you have been blocked",
    "this site has been reported as unsafe",
    "deceptive site ahead",
    "suspected phishing",
    "phishing warning",
    "tên miền này đã hết hạn",
    "tên miền đang được rao bán",
    "tài khoản đã bị tạm khóa",
]

PROFILES = {
    "P2": {
        "name": "P2_vn_residential_desktop",
        "viewport": {"width": 1280, "height": 800},
        "locale": "vi-VN",
        "timezone_id": "Asia/Ho_Chi_Minh",
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "is_mobile": False,
        "has_touch": False,
        "extra_headers": {"Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7"},
    },
    "P1": {
        "name": "P1_bot",
        "viewport": {"width": 1280, "height": 800},
        "locale": "en-US",
        "timezone_id": "UTC",
        "user_agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36 PhishVNBot/1.0"
        ),
        "is_mobile": False,
        "has_touch": False,
        "extra_headers": {"Accept-Language": "en-US,en;q=0.5"},
    },
    "P3": {
        "name": "P3_vn_mobile",
        "viewport": {"width": 390, "height": 844},
        "locale": "vi-VN",
        "timezone_id": "Asia/Ho_Chi_Minh",
        "user_agent": (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        ),
        "is_mobile": True,
        "has_touch": True,
        "extra_headers": {"Accept-Language": "vi-VN,vi;q=0.9,en;q=0.7"},
    },
    "P4": {
        "name": "P4_foreign_ip",
        "viewport": {"width": 1280, "height": 800},
        "locale": "en-US",
        "timezone_id": "America/New_York",
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "is_mobile": False,
        "has_touch": False,
        "extra_headers": {"Accept-Language": "en-US,en;q=0.9"},
    },
}


def is_safe_public_url(url: str) -> tuple[bool, str]:
    """Blocks non-http(s) schemes and any localhost/private/LAN/metadata targets (SSRF guard)."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "invalid_url"

    if parsed.scheme not in ("http", "https"):
        return False, f"blocked_scheme:{parsed.scheme}"

    host = (parsed.hostname or "").lower().strip(".")
    if not host or host in {"localhost", "localhost.localdomain", "0.0.0.0"}:
        return False, f"blocked_local_host:{host}"
    if host.endswith((".local", ".internal", ".lan", ".home", ".arpa")):
        return False, f"blocked_internal_tld:{host}"

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False, f"blocked_private_ip:{host}"
    except ValueError:
        pass

    return True, "ok"


def is_parked_or_dead_page(title: str, visible_text: str, final_url: str) -> tuple[bool, str]:
    """Detects parked domains, suspended hosting pages, and soft-404s that return HTTP 200."""
    haystack = f"{title} {visible_text[:1500]} {final_url}".lower()
    for pat in PARKED_OR_DEAD_PATTERNS:
        if pat in haystack:
            return True, f"parked_or_dead:{pat}"
    # Reject nearly-blank pages with almost no visible content
    if len(visible_text.strip()) < 20:
        return True, "blank_visible_text"
    return False, ""


def detect_egress_ip() -> dict:
    info = {
        "ip": "unknown",
        "country_code": "VN",
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        with httpx.Client(timeout=6.0) as client:
            r = client.get("https://ipwho.is/")
            if r.status_code == 200:
                d = r.json()
                info["ip"] = d.get("ip", "unknown")
                info["country_code"] = d.get("country_code", "VN")
                info["isp"] = d.get("connection", {}).get("isp", "")
    except Exception:
        pass
    return info


def extract_text_features(html: str) -> dict:
    try:
        soup = BeautifulSoup(html, "html.parser")
        title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        visible_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
        forms = soup.find_all("form")
        has_password = bool(soup.find("input", {"type": re.compile(r"password", re.I)}))
        inputs = soup.find_all("input")
        has_login_form = has_password or (
            len(forms) > 0 and any(
                kw in visible_text.lower()
                for kw in ("đăng nhập", "mật khẩu", "otp", "login", "password", "sign in", "xác nhận", "số điện thoại")
            )
        )
        form_meta = " ".join(
            filter(None, [
                (inp.get("placeholder") or "") + " " + (inp.get("name") or "")
                for inp in inputs[:15]
            ])
        )
        form_meta = re.sub(r"\s+", " ", form_meta).strip()[:300]
        return {
            "title_text": title[:200],
            "visible_text": visible_text[:4000],
            "form_meta_text": form_meta,
            "num_forms": len(forms),
            "has_password_input": has_password,
            "has_login_form": has_login_form,
            "text_len": len(visible_text),
        }
    except Exception:
        return {
            "title_text": "",
            "visible_text": "",
            "form_meta_text": "",
            "num_forms": 0,
            "has_password_input": False,
            "has_login_form": False,
            "text_len": 0,
        }


async def capture_single_profile(
    browser,
    sample_id: str,
    url: str,
    profile_code: str,
    timeout_ms: int,
    egress: dict,
    proxy_server: str | None = None,
) -> dict:
    cfg = PROFILES[profile_code]
    shard = sample_id[:2]
    rel_base = f"captures_v2/{shard}/{sample_id}/{profile_code}"
    out_dir = CAPTURES_DIR / shard / sample_id / profile_code

    dom_file = out_dir / "DOM.html"
    png_file = out_dir / "screenshot.png"
    meta_file = out_dir / "metadata.json"

    t0 = time.perf_counter()
    observed_at = datetime.now(timezone.utc).isoformat()
    context = None
    result = {
        "sample_id": sample_id,
        "profile": profile_code,
        "profile_name": cfg["name"],
        "requested_url": url,
        "final_url": url,
        "http_status": None,
        "status": "failed",
        "error": None,
        "observed_at": observed_at,
        "egress": egress if profile_code != "P4" else {"proxy": bool(proxy_server), "country_code": "FOREIGN"},
        "viewport": cfg["viewport"],
        "user_agent": cfg["user_agent"],
        "dom_bytes": 0,
        "text_features": {},
        "dom_path": f"{rel_base}/DOM.html",
        "screenshot_path": f"{rel_base}/screenshot.png",
        "metadata_path": f"{rel_base}/metadata.json",
        "elapsed_ms": 0,
    }

    safe_ok, safe_reason = is_safe_public_url(url)
    if not safe_ok:
        result["error"] = f"safety_blocked:{safe_reason}"
        return result

    try:
        ctx_kwargs = {
            "viewport": cfg["viewport"],
            "locale": cfg["locale"],
            "timezone_id": cfg["timezone_id"],
            "user_agent": cfg["user_agent"],
            "is_mobile": cfg["is_mobile"],
            "has_touch": cfg["has_touch"],
            "ignore_https_errors": True,
            "accept_downloads": False,
            "permissions": [],
            "service_workers": "block",
            "extra_http_headers": cfg["extra_headers"],
        }
        if proxy_server and profile_code == "P4":
            ctx_kwargs["proxy"] = {"server": proxy_server}

        context = await browser.new_context(**ctx_kwargs)

        async def safe_route(route):
            req = route.request
            req_url = req.url
            ok_req, _ = is_safe_public_url(req_url)
            if not ok_req:
                await route.abort()
                return
            path_low = req_url.lower().split("?")[0]
            if req.resource_type in BLOCKED_RESOURCE_TYPES or path_low.endswith(BLOCKED_EXTENSIONS):
                await route.abort()
                return
            await route.continue_()

        await context.route("**/*", safe_route)
        page = await context.new_page()
        page.set_default_timeout(timeout_ms)
        page.on("dialog", lambda d: asyncio.create_task(d.dismiss()))

        # Auto-close any unexpected popup windows spawned AFTER our main page
        async def close_popup(popup_page):
            if popup_page != page:
                try:
                    await popup_page.close()
                except Exception:
                    pass

        context.on("page", lambda p: asyncio.create_task(close_popup(p)))

        resp = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        try:
            await page.wait_for_load_state("networkidle", timeout=3500)
        except Exception:
            await page.wait_for_timeout(1200)

        final_url = page.url or url
        http_status = resp.status if resp else None
        result["final_url"] = final_url
        result["http_status"] = http_status

        ok_final, reason_final = is_safe_public_url(final_url)
        if not ok_final:
            raise RuntimeError(f"Unsafe redirect blocked: {reason_final}")

        if http_status is not None and http_status >= 400:
            raise RuntimeError(f"HTTP {http_status}")

        html = await page.content()
        raw_bytes = html.encode("utf-8", errors="ignore")
        if len(raw_bytes) > MAX_HTML_BYTES:
            html = raw_bytes[:MAX_HTML_BYTES].decode("utf-8", errors="ignore")
            raw_bytes = html.encode("utf-8", errors="ignore")

        dom_bytes = len(raw_bytes)
        result["dom_bytes"] = dom_bytes
        if dom_bytes < 250:
            raise RuntimeError(f"DOM too small ({dom_bytes} bytes)")

        tf = extract_text_features(html)
        is_dead, dead_reason = is_parked_or_dead_page(tf["title_text"], tf["visible_text"], final_url)
        if is_dead:
            raise RuntimeError(dead_reason)

        out_dir.mkdir(parents=True, exist_ok=True)
        dom_file.write_text(html, encoding="utf-8", errors="replace")
        await page.screenshot(path=str(png_file), full_page=False, timeout=8000)

        result["text_features"] = tf
        result["status"] = "success"
    except Exception as e:
        result["status"] = "failed"
        result["error"] = str(e)[:240]
        for f in (dom_file, png_file):
            if f.exists():
                try:
                    f.unlink()
                except Exception:
                    pass
    finally:
        result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        if context is not None:
            try:
                await context.close()
            except Exception:
                pass
        if result["status"] == "success":
            try:
                meta_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            except OSError:
                pass

    return result


def load_existing_state() -> tuple[set[str], int, int, int, int]:
    done_ids: set[str] = set()
    ok_phish = 0
    ok_benign = 0
    cloak_phish = 0
    cloak_benign = 0
    if not STATE_JSONL.exists():
        return done_ids, ok_phish, ok_benign, cloak_phish, cloak_benign

    latest_by_id: dict[str, dict] = {}
    with open(STATE_JSONL, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                sid = rec.get("sample_id")
                if sid:
                    latest_by_id[sid] = rec
            except Exception:
                continue

    for sid, rec in latest_by_id.items():
        done_ids.add(sid)
        if rec.get("p2_status") == "success":
            lbl = int(rec.get("label", 0))
            profs = set(rec.get("profiles_captured") or [])
            has_extra = bool(profs & {"P1", "P3", "P4"})
            if lbl == 1:
                ok_phish += 1
                if has_extra:
                    cloak_phish += 1
            else:
                ok_benign += 1
                if has_extra:
                    cloak_benign += 1

    return done_ids, ok_phish, ok_benign, cloak_phish, cloak_benign


async def launch_browser(p):
    hardened_args = [
        "--disable-blink-features=AutomationControlled",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-default-apps",
        "--no-first-run",
        "--mute-audio",
        "--disable-gpu",
    ]
    for channel in ("chrome", "msedge", None):
        try:
            kwargs = {"headless": True, "args": hardened_args}
            if channel:
                kwargs["channel"] = channel
            browser = await p.chromium.launch(**kwargs)
            print(f"[INFO] Launched hardened Playwright Chromium via channel={channel or 'bundled'}")
            return browser
        except Exception as e:
            print(f"[WARN] Could not launch channel={channel}: {e}")
    raise RuntimeError("No Playwright browser available. Run `playwright install chromium`.")


async def run_crawler(args) -> None:
    if not SEEDS_CSV.exists():
        raise FileNotFoundError(f"Seed file not found: {SEEDS_CSV}. Run `python M2_localtest/collect_seeds.py` first.")

    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    with open(SEEDS_CSV, encoding="utf-8-sig") as f:
        seeds = list(csv.DictReader(f))

    done_ids, ok_phish, ok_benign, cloak_phish, cloak_benign = load_existing_state()
    print(
        f"[INFO] Loaded {len(seeds)} seeds | Resuming with done={len(done_ids)}, "
        f"ok_phish={ok_phish}/{args.target_phishing}, ok_benign={ok_benign}/{args.target_benign}, "
        f"cloaking(P/B)={cloak_phish}/{cloak_benign}"
    )

    egress = detect_egress_ip()
    print(f"[INFO] Local egress IP: {egress.get('ip')} ({egress.get('country_code')})")

    extra_profiles = [x.strip().upper() for x in args.extra_profiles.split(",") if x.strip() and x.strip().upper() in ("P1", "P3", "P4")]
    if "P4" in extra_profiles and not args.p4_proxy:
        print("[WARN] P4 requested without --p4-proxy; removing P4 from extra_profiles.")
        extra_profiles = [x for x in extra_profiles if x != "P4"]

    state_lock = asyncio.Lock()
    counters = {
        "phish": ok_phish,
        "benign": ok_benign,
        "cloaking_phish": cloak_phish,
        "cloaking_benign": cloak_benign,
        "attempted": 0,
    }
    sem = asyncio.Semaphore(args.concurrency)

    async with async_playwright() as p:
        browser = await launch_browser(p)

        async def process_one(row: dict):
            sid = row["sample_id"]
            lbl = int(row["label"])
            url = row["url"]

            if lbl == 1 and counters["phish"] >= args.target_phishing:
                return
            if lbl == 0 and counters["benign"] >= args.target_benign:
                return

            async with sem:
                if lbl == 1 and counters["phish"] >= args.target_phishing:
                    return
                if lbl == 0 and counters["benign"] >= args.target_benign:
                    return

                p2_res = await capture_single_profile(browser, sid, url, "P2", args.timeout_ms, egress)
                profile_results = {"P2": p2_res}

                run_extra = False
                if p2_res["status"] == "success" and extra_profiles:
                    async with state_lock:
                        if lbl == 1 and counters["cloaking_phish"] < args.cloaking_phishing:
                            run_extra = True
                            counters["cloaking_phish"] += 1
                        elif lbl == 0 and counters["cloaking_benign"] < args.cloaking_benign:
                            run_extra = True
                            counters["cloaking_benign"] += 1

                if run_extra:
                    for ep in extra_profiles:
                        ep_res = await capture_single_profile(
                            browser, sid, url, ep, args.timeout_ms, egress, proxy_server=args.p4_proxy
                        )
                        profile_results[ep] = ep_res

                state_rec = {
                    "sample_id": sid,
                    "url": url,
                    "domain": row["domain"],
                    "registered_domain": row["registered_domain"],
                    "label": lbl,
                    "label_str": row["label_str"],
                    "source": row["source"],
                    "target_brand_hint": row.get("target_brand_hint", ""),
                    "is_vn_context": row.get("is_vn_context", "False"),
                    "is_novel_vs_m4_train": row.get("is_novel_vs_m4_train", "True"),
                    "p2_status": p2_res["status"],
                    "p2_error": p2_res["error"],
                    "p2_final_url": p2_res["final_url"],
                    "p2_http_status": p2_res["http_status"],
                    "observed_at": p2_res["observed_at"],
                    "profiles_captured": [k for k, v in profile_results.items() if v["status"] == "success"],
                }

                async with state_lock:
                    with open(STATE_JSONL, "a", encoding="utf-8") as sf:
                        sf.write(json.dumps(state_rec, ensure_ascii=False) + "\n")
                    counters["attempted"] += 1
                    if p2_res["status"] == "success":
                        if lbl == 1:
                            counters["phish"] += 1
                        else:
                            counters["benign"] += 1
                    if counters["attempted"] % 10 == 0 or (
                        counters["phish"] >= args.target_phishing and counters["benign"] >= args.target_benign
                    ):
                        print(
                            f"[PROGRESS] attempted={counters['attempted']} | "
                            f"LIVE phish={counters['phish']}/{args.target_phishing} | "
                            f"LIVE benign={counters['benign']}/{args.target_benign} | "
                            f"cloaking(P/B)={counters['cloaking_phish']}/{counters['cloaking_benign']}"
                        )

        pending = [r for r in seeds if r["sample_id"] not in done_ids]
        batch_size = max(args.concurrency * 4, 24)
        for i in range(0, len(pending), batch_size):
            if counters["phish"] >= args.target_phishing and counters["benign"] >= args.target_benign:
                print("[DONE] Reached both target_phishing and target_benign!")
                break
            chunk = pending[i : i + batch_size]
            await asyncio.gather(*(process_one(r) for r in chunk))

        await browser.close()

    print(
        f"[FINISHED] Final LIVE counts: phishing={counters['phish']}/{args.target_phishing}, "
        f"benign={counters['benign']}/{args.target_benign}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Hardened resumable Playwright crawler for M2_localtest")
    parser.add_argument("--target-phishing", type=int, default=1000, help="Target live phishing captures (default: 1000)")
    parser.add_argument("--target-benign", type=int, default=2000, help="Target live benign captures (default: 2000)")
    parser.add_argument("--cloaking-phishing", type=int, default=200, help="Number of live phishing URLs to also crawl with P1/P3 for E4")
    parser.add_argument("--cloaking-benign", type=int, default=100, help="Number of live benign URLs to also crawl with P1/P3 for E4")
    parser.add_argument("--extra-profiles", type=str, default="P1,P3", help="Comma-separated extra profiles (P1,P3,P4)")
    parser.add_argument("--p4-proxy", type=str, default=None, help="Optional foreign proxy URL for P4 (e.g. http://user:pass@host:port)")
    parser.add_argument("--concurrency", type=int, default=8, help="Parallel browser contexts (default: 8)")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Navigation timeout in ms (default: 15000)")
    args = parser.parse_args()
    asyncio.run(run_crawler(args))


if __name__ == "__main__":
    main()
