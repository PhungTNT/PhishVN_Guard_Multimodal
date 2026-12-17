"use strict";
const $ = (id) => document.getElementById(id);
let tabId = null;
let currentUrl = "";

const TITLE_MAP = {
  welcome: ["Chưa phân tích", "Đang chuẩn bị phân tích trang web hiện tại…", "?"],
  loading: ["Đang phân tích", "Đang kiểm tra URL, nội dung trang và hình ảnh…", "…"],
  safe: ["Website an toàn", "Không phát hiện dấu hiệu giả mạo hay lừa đảo.", "✓"],
  suspicious: ["Cảnh báo nghi ngờ", "Phát hiện một số tín hiệu bất thường. Hãy kiểm tra kỹ tên miền.", "!"],
  phishing: ["Cảnh báo lừa đảo", "Phát hiện dấu hiệu giả mạo hoặc đánh cắp thông tin. Không nhập mật khẩu hay OTP!", "✕"],
  unsupported: ["Trang không hỗ trợ", "Hãy mở một trang web (HTTP/HTTPS) để PhishVN Guard kiểm tra.", "—"],
  error: ["Chưa kết nối dịch vụ", "Không nhận được phản hồi từ dịch vụ phân tích cục bộ.", "!"],
};

const INTERNAL_REASON_CODES = new Set(["M3_INFRASTRUCTURE_PENDING"]);

function renderState(mode, reasons = [], riskScore = null, detailText = "", allowlisted = false) {
  document.body.dataset.mode = mode;
  $("statusTitle").textContent = TITLE_MAP[mode][0];
  $("statusDescription").textContent = TITLE_MAP[mode][1];
  $("statusSymbol").textContent = TITLE_MAP[mode][2];

  const imageMode = ["safe", "suspicious", "phishing"].includes(mode) ? mode : "welcome";
  $("mascot").src = `assets/mascots/mascot_${imageMode}.png`;
  $("mascot").alt = `PhishVN Guard - ${imageMode}`;

  const hasScore = Number.isFinite(riskScore);
  const clamped = hasScore ? Math.max(0, Math.min(100, Math.round(riskScore))) : 0;
  $("score").replaceChildren(document.createTextNode(hasScore ? String(clamped) : "—"));
  const small = document.createElement("small");
  small.textContent = "/100";
  $("score").appendChild(small);
  $("progress").style.width = hasScore ? `${clamped}%` : "0";

  const items = reasons.length ? reasons : ["Đang chờ dữ liệu phân tích."];
  $("reasons").replaceChildren(
    ...items.map((t) => {
      const li = document.createElement("li");
      li.textContent = String(t);
      return li;
    })
  );

  $("detailBtn").hidden = !detailText;
  $("details").hidden = true;
  $("details").textContent = detailText;
  if ($("allowBtn")) {
    const canAllow = mode === "suspicious" || mode === "phishing";
    const canUnallow = Boolean(allowlisted);
    $("allowBtn").hidden = !(canAllow || canUnallow);
    $("allowBtn").dataset.action = canUnallow ? "unallow" : "allow";
    $("allowBtn").textContent = canUnallow
      ? "Gỡ khỏi danh sách hợp lệ (Quét lại)"
      : "Báo cáo trang hợp lệ (Cho phép tên miền)";
    $("allowBtn").disabled = false;
  }
  $("scanBtn").disabled = mode === "loading";
  $("scanBtn").innerHTML = mode === "loading" ? "Đang phân tích…" : "Quét lại trang này <span>→</span>";
}

function renderRealResult(data) {
  if (data?.loading) {
    return renderState("loading", ["Đang phân tích đa phương thức (URL, nội dung DOM và hình ảnh)…"]);
  }
  if (data?.error) {
    return renderState("error", [String(data.error)]);
  }
  if (!data || typeof data.is_phishing !== "boolean") {
    return renderState("error", ["Dịch vụ phân tích trả về dữ liệu không hợp lệ."]);
  }

  const conf = Number.isFinite(Number(data.confidence)) ? Number(data.confidence) : 0;
  const riskScore = Math.round(conf * 100);
  const mode = data.is_phishing ? "phishing" : conf >= 0.4 ? "suspicious" : "safe";

  const reasons = (Array.isArray(data.reasons) ? data.reasons : [])
    .filter((x) => typeof x === "string" || !INTERNAL_REASON_CODES.has(x?.code))
    .slice(0, 6)
    .map((x) => (typeof x === "string" ? x : [x?.message || x?.code].filter(Boolean).join(": ")))
    .filter(Boolean);

  if (data.brand && mode !== "safe") {
    reasons.unshift(`Thương hiệu nghi bị giả mạo: ${data.brand}`);
  }
  if (!reasons.length && mode === "safe") {
    reasons.push("Tên miền, cấu trúc trang và hình ảnh đều hợp lệ.");
  }

  const mods = Array.isArray(data.modalities_sent) ? data.modalities_sent.join(" + ") : "URL";
  const lat = Number.isFinite(Number(data.latency_ms)) ? `${data.latency_ms} ms` : "—";
  const detailText = `Phân tích: ${mods} · Thời gian xử lý: ${lat} · Đích: 127.0.0.1:8000 · URL: ${currentUrl}`;

  return renderState(mode, reasons, riskScore, detailText, Boolean(data.allowlisted));
}

async function refresh(force = false) {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tab?.id ?? null;
    currentUrl = tab?.url || "";
    $("url").textContent = currentUrl || "Không có URL";
    $("url").title = currentUrl;
    try {
      const parsed = new URL(currentUrl);
      $("hostname").textContent = parsed.hostname || "Không hỗ trợ";
      if (!["http:", "https:"].includes(parsed.protocol)) throw Error("Unsupported");
    } catch {
      $("hostname").textContent = "Trang hệ thống";
      return renderState("unsupported", ["Tiện ích chỉ hỗ trợ các trang web HTTP hoặc HTTPS."]);
    }
    renderState("loading");
    if (tabId === null) return renderState("error", ["Không đọc được tab hiện tại."]);
    renderRealResult(await chrome.runtime.sendMessage({ type: "phishvn-get-status", tabId, force }));
  } catch (e) {
    renderState("error", ["Không thể đọc kết quả từ trình nền.", String(e.message || e)]);
  }
}

chrome.runtime.onMessage.addListener((m) => {
  if (m?.source === "phishvn-auto" && m.tabId === tabId) renderRealResult(m.state);
});

$("scanBtn").addEventListener("click", () => refresh(true));
$("reload").addEventListener("click", () => refresh(true));
$("detailBtn").addEventListener("click", () => {
  const opening = $("details").hidden;
  $("details").hidden = !opening;
  $("detailBtn").textContent = opening ? "Ẩn thông số ⌃" : "Thông số kỹ thuật ›";
});
if ($("allowBtn")) {
  $("allowBtn").addEventListener("click", async () => {
    if (tabId === null) return;
    $("allowBtn").disabled = true;
    const msgType = $("allowBtn").dataset.action === "unallow"
      ? "phishvn-unallow-domain"
      : "phishvn-allow-domain";
    try {
      const res = await chrome.runtime.sendMessage({ type: msgType, tabId, url: currentUrl });
      if (res) renderRealResult(res);
    } finally {
      $("allowBtn").disabled = false;
    }
  });
}

refresh(false);
