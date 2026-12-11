const toggleEl = document.getElementById("protection-toggle");
const verdictBadge = document.getElementById("verdict-badge");
const latencyBadge = document.getElementById("latency-badge");
const tabUrlEl = document.getElementById("tab-url");
const probValueEl = document.getElementById("prob-value");
const probFillEl = document.getElementById("prob-fill");
const engineNameEl = document.getElementById("engine-name");
const riskLabelEl = document.getElementById("risk-label");
const signalsContainer = document.getElementById("signals-container");

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function renderResult(res) {
  if (!res) {
    verdictBadge.textContent = "UNSUPPORTED";
    verdictBadge.className = "badge neutral";
    tabUrlEl.textContent = "Open an HTTP/HTTPS page to inspect.";
    signalsContainer.innerHTML = "";
    return;
  }

  const isPhish = res.verdict === "PHISHING";
  verdictBadge.textContent = res.verdict;
  verdictBadge.className = `badge ${isPhish ? "phishing" : "safe"}`;
  latencyBadge.textContent = `${Number(res.latency_ms).toFixed(1)} ms`;
  tabUrlEl.textContent = res.url;

  const pct = (res.phishing_probability * 100).toFixed(1);
  probValueEl.textContent = `${pct}%`;
  probFillEl.style.width = `${Math.max(3, res.phishing_probability * 100)}%`;
  probFillEl.style.background = isPhish ? "#ef4444" : "#10b981";

  engineNameEl.textContent = `Engine: ${res.model_name}`;
  riskLabelEl.textContent = `Risk: ${res.risk_level}`;

  signalsContainer.innerHTML = (res.signals || [])
    .map(
      (s) => `
      <div class="sig ${escapeHtml(s.severity)}">
        <div class="sig-head">
          <span>${escapeHtml(s.title)}</span>
          <span>${escapeHtml(s.group)}</span>
        </div>
        <div class="sig-detail">${escapeHtml(s.detail)}</div>
      </div>`
    )
    .join("");
}

async function loadActiveTab() {
  const { protectionEnabled } = await chrome.storage.local.get({
    protectionEnabled: true,
  });
  toggleEl.checked = Boolean(protectionEnabled);

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;

  const stored = await chrome.storage.session.get(`tab_${tab.id}`);
  const cached = stored[`tab_${tab.id}`];
  if (cached) {
    renderResult(cached);
  } else if (tab.url && (tab.url.startsWith("http://") || tab.url.startsWith("https://"))) {
    chrome.runtime.sendMessage({ type: "RESCAN_ACTIVE_TAB" }, (resp) => {
      renderResult(resp?.result || null);
    });
  } else {
    renderResult(null);
  }
}

toggleEl.addEventListener("change", async () => {
  await chrome.storage.local.set({ protectionEnabled: toggleEl.checked });
  chrome.runtime.sendMessage({ type: "RESCAN_ACTIVE_TAB" }, (resp) => {
    renderResult(resp?.result || null);
  });
});

document.getElementById("rescan-btn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "RESCAN_ACTIVE_TAB" }, (resp) => {
    renderResult(resp?.result || null);
  });
});

loadActiveTab();
