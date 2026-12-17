"use strict";
// PhishVN Guard Service Worker: Sends URL + DOM + Viewport Screenshot + Local Token to 127.0.0.1:8000/v1/analyze.
const API_ORIGIN = "http://127.0.0.1:8000";
const DEFAULT_LOCAL_TOKEN = "phishvn_guard_local_demo_token_2026_v1";
const MAX_DOM_CHARS = 400_000;
const CACHE_MS = 10 * 60 * 1000;

const cache = new Map();
const pending = new Map();

function normalizeCacheUrl(raw) {
  try {
    const p = new URL(raw);
    p.hash = "";
    return p.toString();
  } catch {
    return String(raw || "");
  }
}

async function getCachedResult(tabId, rawUrl) {
  const keyUrl = normalizeCacheUrl(rawUrl);
  const mem = cache.get(tabId);
  if (mem && mem.url === keyUrl && Date.now() - mem.at < CACHE_MS) return mem.result;
  try {
    const key = `tab_cache_v2_${tabId}`;
    const stored = await chrome.storage.session.get([key]);
    const item = stored[key];
    if (item && item.url === keyUrl && Date.now() - item.at < CACHE_MS) {
      cache.set(tabId, item);
      return item.result;
    }
  } catch {}
  return null;
}

async function setCachedResult(tabId, rawUrl, result) {
  const item = { url: normalizeCacheUrl(rawUrl), at: Date.now(), result };
  cache.set(tabId, item);
  try {
    await chrome.storage.session.set({ [`tab_cache_v2_${tabId}`]: item });
  } catch {}
}

async function clearCachedResult(tabId) {
  cache.delete(tabId);
  try {
    await chrome.storage.session.remove([`tab_cache_v2_${tabId}`]);
  } catch {}
}

function isSupportedHttpUrl(raw) {
  try {
    const p = new URL(raw);
    return (p.protocol === "http:" || p.protocol === "https:") && Boolean(p.hostname);
  } catch {
    return false;
  }
}

async function getAllowlist() {
  try {
    const stored = await chrome.storage.local.get(["phishvn_allowlist"]);
    return Array.isArray(stored.phishvn_allowlist) ? stored.phishvn_allowlist : [];
  } catch {
    return [];
  }
}

function isAllowlistedHost(hostname, list) {
  const clean = String(hostname || "").toLowerCase().trim().replace(/\.$/, "");
  if (!clean) return false;
  return list.some((d) => {
    const item = String(d || "").toLowerCase().trim().replace(/\.$/, "");
    return item && (clean === item || clean.endsWith("." + item));
  });
}

async function addAllowlistHost(hostname) {
  const clean = String(hostname || "").toLowerCase().trim().replace(/\.$/, "").replace(/^www\./, "");
  if (!clean) return [];
  const list = await getAllowlist();
  if (!list.includes(clean)) {
    list.push(clean);
    await chrome.storage.local.set({ phishvn_allowlist: list }).catch(() => {});
  }
  return list;
}

async function removeAllowlistHost(hostname) {
  const clean = String(hostname || "").toLowerCase().trim().replace(/\.$/, "").replace(/^www\./, "");
  if (!clean) return [];
  const list = await getAllowlist();
  const next = list.filter((d) => {
    const item = String(d || "").toLowerCase().trim().replace(/\.$/, "");
    return item && !(clean === item || clean.endsWith("." + item));
  });
  await chrome.storage.local.set({ phishvn_allowlist: next }).catch(() => {});
  return next;
}

async function getApiToken() {
  try {
    const stored = await chrome.storage.local.get(["phishvn_api_token"]);
    if (typeof stored.phishvn_api_token === "string" && stored.phishvn_api_token.length >= 32) {
      return stored.phishvn_api_token;
    }
  } catch {}
  return DEFAULT_LOCAL_TOKEN;
}

async function captureDom(tabId) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: (maxChars) => {
        try {
          const html = document.documentElement ? document.documentElement.outerHTML : "";
          return html.slice(0, maxChars);
        } catch {
          return "";
        }
      },
      args: [MAX_DOM_CHARS],
    });
    const dom = results?.[0]?.result;
    return typeof dom === "string" && dom.length > 0 ? dom : null;
  } catch {
    return null;
  }
}

async function captureViewportImage(windowId) {
  try {
    const dataUrl = await chrome.tabs.captureVisibleTab(windowId, { format: "jpeg", quality: 75 });
    if (typeof dataUrl !== "string") return null;
    const prefix = "data:image/jpeg;base64,";
    if (!dataUrl.startsWith(prefix)) return null;
    const b64 = dataUrl.slice(prefix.length);
    if (!b64 || b64.length > 3_800_000) return null;
    return { mime: "image/jpeg", data_base64: b64 };
  } catch {
    return null;
  }
}

function broadcast(tabId, state) {
  chrome.runtime.sendMessage({ source: "phishvn-auto", tabId, state }).catch(() => {});
}

async function setBadge(tabId, result) {
  let config;
  if (result.error) {
    config = { text: "?", color: "#64748b" };
  } else if (result.is_phishing === true) {
    config = { text: "!", color: "#dc2626" };
  } else if (Number(result.confidence || 0) >= 0.4) {
    config = { text: "?", color: "#c18a16" };
  } else {
    config = { text: "✓", color: "#16a34a" };
  }
  await chrome.action.setBadgeBackgroundColor({ tabId, color: config.color }).catch(() => {});
  await chrome.action.setBadgeText({ tabId, text: config.text }).catch(() => {});
}

async function syncScreenWarningOverlay(tabId, result) {
  const conf = Number(result?.confidence || 0);
  const isPhish = result?.is_phishing === true;
  const isSuspicious = !isPhish && conf >= 0.4;

  if (!isPhish && !isSuspicious) {
    // Safe or error: ensure no warning overlay remains on screen
    await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const old = document.getElementById("phishvn-guard-warning-host");
        if (old) old.remove();
      },
    }).catch(() => {});
    return;
  }

  const mascotPath = isPhish ? "assets/mascots/mascot_phishing.png" : "assets/mascots/mascot_suspicious.png";
  const mascotUrl = chrome.runtime.getURL(mascotPath);
  const score = Math.max(0, Math.min(100, Math.round(conf * 100)));
  const titleText = isPhish ? "CẢNH BÁO LỪA ĐẢO!" : "CẢNH BÁO NGHI NGỜ!";
  const subText = result.brand
    ? `Nghi giả mạo thương hiệu ${result.brand}. Không nhập mật khẩu hoặc OTP!`
    : isPhish
      ? "Phát hiện dấu hiệu đánh cắp thông tin. Không nhập mật khẩu hoặc OTP!"
      : "Trang web có dấu hiệu bất thường. Hãy kiểm tra kỹ tên miền trước khi tiếp tục.";

  await chrome.scripting.executeScript({
    target: { tabId },
    func: (opts) => {
      if (!opts.force && window.__phishvnDismissedUrl === location.href) return;
      if (opts.force) window.__phishvnDismissedUrl = null;
      const existing = document.getElementById("phishvn-guard-warning-host");
      if (existing) existing.remove();

      const host = document.createElement("div");
      host.id = "phishvn-guard-warning-host";
      host.style.cssText = "all:initial;position:fixed;top:18px;right:18px;z-index:2147483647;";
      const shadow = host.attachShadow({ mode: "open" });

      const accent = opts.isPhish ? "#dc2626" : "#d97706";
      const bg = opts.isPhish ? "#fff1f2" : "#fffbeb";
      const glow = opts.isPhish ? "rgba(220,38,38,0.55)" : "rgba(217,119,6,0.5)";

      shadow.innerHTML = `
        <style>
          @keyframes phishvnFlash {
            0%, 100% { transform: scale(1); box-shadow: 0 10px 30px ${glow}; border-color: ${accent}; }
            50% { transform: scale(1.03); box-shadow: 0 0 42px ${accent}; border-color: #ffffff; }
          }
          @keyframes phishvnChickenBlink {
            0%, 100% { opacity: 1; transform: scale(1) rotate(0deg); }
            25% { opacity: 0.45; transform: scale(1.08) rotate(-4deg); }
            50% { opacity: 1; transform: scale(1.1) rotate(4deg); }
            75% { opacity: 0.5; transform: scale(1.06) rotate(-2deg); }
          }
          .card {
            font-family: "Be Vietnam Pro", Inter, "Segoe UI", Arial, sans-serif;
            width: 340px;
            background: ${bg};
            border: 3px solid ${accent};
            border-radius: 18px;
            padding: 14px 16px;
            display: flex;
            align-items: center;
            gap: 12px;
            color: #1f2937;
            animation: phishvnFlash 0.9s ease-in-out infinite;
          }
          .chicken {
            width: 78px;
            height: 78px;
            object-fit: contain;
            flex: none;
            animation: phishvnChickenBlink 0.85s ease-in-out infinite;
          }
          .body { flex: 1; min-width: 0; }
          .badge {
            display: inline-block;
            background: ${accent};
            color: #fff;
            font-size: 10px;
            font-weight: 800;
            padding: 2px 8px;
            border-radius: 99px;
            margin-bottom: 4px;
            letter-spacing: 0.4px;
          }
          .title {
            margin: 0 0 4px;
            font-size: 15px;
            font-weight: 900;
            color: ${accent};
            line-height: 1.2;
          }
          .desc {
            margin: 0;
            font-size: 12px;
            line-height: 1.4;
            color: #374151;
          }
          .close {
            align-self: flex-start;
            border: 0;
            background: rgba(0,0,0,0.08);
            color: #374151;
            width: 24px;
            height: 24px;
            border-radius: 50%;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
            flex: none;
          }
          .close:hover { background: rgba(0,0,0,0.18); }
        </style>
        <div class="card" role="alert">
          <img class="chicken" src="${opts.mascotUrl}" alt="Cảnh báo PhishVN Guard">
          <div class="body">
            <span class="badge">PHISHVN GUARD · RỦI RO ${opts.score}/100</span>
            <div class="title">${opts.titleText}</div>
            <p class="desc">${opts.subText}</p>
          </div>
          <button class="close" title="Đóng cảnh báo" aria-label="Đóng">✕</button>
        </div>
      `;
      shadow.querySelector(".close").addEventListener("click", () => {
        window.__phishvnDismissedUrl = location.href;
        host.remove();
      });
      (document.body || document.documentElement).appendChild(host);
    },
    args: [{ mascotUrl, score, titleText, subText, isPhish, force: Boolean(result._forceOverlay) }],
  }).catch(() => {});
}

async function checkTab(tabId, rawUrl, { force = false } = {}) {
  if (!isSupportedHttpUrl(rawUrl)) {
    return { error: "Chỉ hỗ trợ quét các trang HTTP(S)." };
  }

  const host = (() => {
    try { return new URL(rawUrl).hostname; } catch { return ""; }
  })();
  const allowlist = await getAllowlist();
  if (isAllowlistedHost(host, allowlist)) {
    const allowRes = {
      is_phishing: false,
      confidence: 0.02,
      verdict: "safe",
      brand: null,
      allowlisted: true,
      scanned_url: rawUrl,
      modalities_sent: ["Allowlist"],
      reasons: [{
        code: "USER_ALLOWLISTED",
        message: "Tên miền này đã được bạn đánh dấu là trang hợp lệ (Allowlist).",
        severity: "low",
      }],
      latency_ms: 0,
    };
    await setCachedResult(tabId, rawUrl, allowRes);
    await setBadge(tabId, allowRes);
    await syncScreenWarningOverlay(tabId, allowRes);
    broadcast(tabId, allowRes);
    return allowRes;
  }

  if (!force) {
    const cached = await getCachedResult(tabId, rawUrl);
    if (cached) {
      await setBadge(tabId, cached);
      return cached;
    }
    if (pending.has(tabId) && pending.get(tabId).url === rawUrl) {
      return pending.get(tabId).promise;
    }
  }

  await chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" }).catch(() => {});
  await chrome.action.setBadgeText({ tabId, text: "…" }).catch(() => {});
  broadcast(tabId, { loading: true });

  const task = (async () => {
    let result;
    const ctrl = new AbortController();
    const timeout = setTimeout(() => ctrl.abort(), 15000);
    try {
      const tab = await chrome.tabs.get(tabId).catch(() => null);
      const token = await getApiToken();
      const dom = await captureDom(tabId);
      const viewportImage = tab?.active ? await captureViewportImage(tab.windowId) : null;

      const payload = { token, url: rawUrl };
      if (dom) payload.dom = dom;
      if (viewportImage) payload.viewport_image = viewportImage;

      const res = await fetch(`${API_ORIGIN}/v1/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: ctrl.signal,
        cache: "no-store",
      });

      if (res.status === 401 || res.status === 403) {
        throw new Error("Token xác thực không khớp với PHISHVN_API_TOKEN trên server 127.0.0.1:8000.");
      }
      if (!res.ok) {
        throw new Error(`API 127.0.0.1:8000 trả lỗi HTTP ${res.status}`);
      }

      const data = await res.json();
      if (typeof data.is_phishing !== "boolean") {
        throw new Error("Dữ liệu phản hồi từ API không hợp lệ.");
      }

      result = {
        ...data,
        scanned_url: rawUrl,
        modalities_sent: [
          "URL",
          ...(dom ? ["DOM"] : []),
          ...(viewportImage ? ["Ảnh Viewport"] : []),
        ],
      };
    } catch (e) {
      const msg = e.name === "AbortError"
        ? "API 127.0.0.1:8000 quá thời gian chờ (15s)."
        : String(e.message || e).includes("Failed to fetch")
          ? "Chưa kết nối được API cục bộ http://127.0.0.1:8000 (hãy bật uvicorn api.main:app)."
          : String(e.message || e);
      result = { error: msg };
    } finally {
      clearTimeout(timeout);
    }

    const current = await chrome.tabs.get(tabId).catch(() => null);
    if (current && current.url === rawUrl) {
      await setCachedResult(tabId, rawUrl, result);
      await setBadge(tabId, result);
      await syncScreenWarningOverlay(tabId, { ...result, _forceOverlay: force });
      broadcast(tabId, result);

      if (result.is_phishing === true) {
        chrome.notifications.create(`phishvn-${tabId}-${Date.now()}`, {
          type: "basic",
          iconUrl: "assets/icons/icon_phishing_128.png",
          title: "PhishVN Guard: Cảnh báo lừa đảo!",
          message: result.brand
            ? `Phát hiện dấu hiệu giả mạo thương hiệu ${result.brand}. Không nhập mật khẩu hoặc OTP!`
            : "Website đang mở có dấu hiệu lừa đảo. Không cung cấp mật khẩu hoặc OTP!",
        }).catch(() => {});
      }
    }
    return result;
  })();

  pending.set(tabId, { url: rawUrl, promise: task });
  try {
    return await task;
  } finally {
    if (pending.get(tabId)?.promise === task) pending.delete(tabId);
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    const prev = cache.get(tabId)?.url;
    if (prev && prev !== normalizeCacheUrl(changeInfo.url)) {
      void clearCachedResult(tabId);
      chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    }
  }
  if (changeInfo.status === "complete" && tab.url && isSupportedHttpUrl(tab.url)) {
    void checkTab(tabId, tab.url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (tab?.url && isSupportedHttpUrl(tab.url)) {
    void checkTab(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void clearCachedResult(tabId);
  pending.delete(tabId);
});

chrome.runtime.onMessage.addListener((m, _sender, reply) => {
  if ((m?.type === "phishvn-allow-domain" || m?.type === "phishvn-unallow-domain") && Number.isInteger(m.tabId)) {
    (async () => {
      const tab = await chrome.tabs.get(m.tabId).catch(() => null);
      const targetUrl = m.url || tab?.url || "";
      const host = (() => {
        try { return new URL(targetUrl).hostname; } catch { return ""; }
      })();
      if (!host) return { error: "Không xác định được tên miền hợp lệ." };
      if (m.type === "phishvn-allow-domain") {
        await addAllowlistHost(host);
      } else {
        await removeAllowlistHost(host);
      }
      await clearCachedResult(m.tabId);
      return checkTab(m.tabId, targetUrl, { force: true });
    })()
      .then(reply)
      .catch((e) => reply({ error: String(e) }));
    return true;
  }
  if (m?.type !== "phishvn-get-status" || !Number.isInteger(m.tabId)) return false;
  (async () => {
    const tab = await chrome.tabs.get(m.tabId).catch(() => null);
    if (!tab?.url) return { error: "Không đọc được URL của tab hiện tại." };
    return checkTab(m.tabId, tab.url, { force: Boolean(m.force) });
  })()
    .then(reply)
    .catch((e) => reply({ error: String(e) }));
  return true;
});
