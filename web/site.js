"use strict";
const form = document.getElementById("check-form");
const field = document.getElementById("website-url");
const button = document.getElementById("check-button");
const card = document.getElementById("result");
const title = document.getElementById("result-title");
const explanation = document.getElementById("result-explanation");
const list = document.getElementById("reasons");
const meta = document.getElementById("result-meta");
const icon = document.getElementById("result-icon");
function show(state, heading, details, reasons = [], metadata = "") {
  card.hidden = false;
  card.dataset.state = state;
  icon.textContent = state === "phishing" ? "!" : state === "checking" ? "…" : "?";
  title.textContent = heading;
  explanation.textContent = details;
  list.replaceChildren();
  for (const reason of reasons) {
    const item = document.createElement("li");
    item.textContent = String(reason);
    list.appendChild(item);
  }
  meta.textContent = metadata;
}
form.addEventListener("submit", async event => {
  event.preventDefault();
  let url;
  try {
    url = new URL(field.value.trim());
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw Error();
  } catch {
    show("unknown", "URL không hợp lệ", "Nhập địa chỉ bắt đầu bằng https:// hoặc http://, không chứa thông tin đăng nhập.");
    return;
  }
  button.disabled = true;
  show("checking", "Đang kiểm tra…", "Máy chủ đang phân tích URL. Không mở đường dẫn đáng ngờ trong lúc chờ.");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 65000);
  try {
    const response = await fetch("/v1/public/analyze", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url: url.href}), signal: controller.signal
    });
    if (!response.ok) {
      const errorCode = response.status === 429 ? "Quá nhiều yêu cầu; vui lòng thử lại sau." : `Máy chủ trả HTTP ${response.status}.`;
      throw new Error(errorCode);
    }
    const data = await response.json();
    if (typeof data.is_phishing !== "boolean" || data.is_mock === true) throw new Error("Máy chủ chưa trả kết quả phân tích hợp lệ.");
    const reasons = Array.isArray(data.reasons) ? data.reasons.slice(0, 8).map(r =>
      typeof r === "string" ? r : [r?.code, r?.message].filter(Boolean).join(": ")
    ) : [];
    if (data.is_phishing) {
      show("phishing", "Phát hiện dấu hiệu lừa đảo", "Bộ phát hiện đã đánh dấu URL này. Không nhập dữ liệu cá nhân trước khi xác minh.", reasons, `Model: ${data.version?.model || "unknown"} · URL: ${url.href}`);
    } else {
      show("unknown", "Chưa phát hiện dấu hiệu theo mô hình hiện tại", "Kết quả âm tính không chứng minh website an toàn. Bộ phát hiện đang trong giai đoạn nghiên cứu.", reasons, `Model: ${data.version?.model || "unknown"} · URL: ${url.href}`);
    }
  } catch (err) {
    show("unknown", "Chưa thể kiểm tra", err.name === "AbortError" ? "Máy chủ phản hồi quá lâu. Thử lại sau." : String(err.message || err));
  } finally { clearTimeout(timer); button.disabled = false; }
});
