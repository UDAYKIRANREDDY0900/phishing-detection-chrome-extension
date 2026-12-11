const BACKEND_URL = "http://127.0.0.1:8085/api/analyze";

async function isProtectionEnabled() {
  const data = await chrome.storage.local.get({ protectionEnabled: true });
  return Boolean(data.protectionEnabled);
}

/**
 * Lightweight offline fallback scorer when the local Python FastAPI ML server
 * is not running. Computes lexical + DOM heuristic risk in <5 ms.
 */
function offlineFallbackScore(url, domSignals = {}) {
  const t0 = performance.now();
  let parsed;
  try {
    parsed = new URL(url);
  } catch (_) {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const isHttps = parsed.protocol === "https:";
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const hasAt = url.includes("@");
  const hasPunycode = host.includes("xn--");
  const subParts = host.split(".").filter(Boolean);
  const subdomainCount = Math.max(0, subParts.length - 2);
  const baitRegex = /(login|signin|verify|secure|update|account|confirm|password|bank|pay)/i;
  const lookalikeRegex = /(paypa[1l]|g[0o]{2}g[1l]e|m[1i]cr[0o]s[0o]ft|[4a]pp[1l]e|[4a]m[4a]z[0o]n)/i;

  let score = 0.08;
  const signals = [];

  if (!isHttps) {
    score += 0.28;
    signals.push({
      group: "Domain & SSL",
      severity: "high",
      title: "Unencrypted HTTP connection",
      detail: "Page is not served over HTTPS/TLS.",
    });
  } else {
    signals.push({
      group: "Domain & SSL",
      severity: "safe",
      title: "HTTPS transport active",
      detail: "Connection uses encrypted HTTPS.",
    });
  }

  if (lookalikeRegex.test(host)) {
    score += 0.42;
    signals.push({
      group: "Lexical URL",
      severity: "high",
      title: "Look-alike brand impersonation",
      detail: `Hostname '${host}' mimics a targeted brand.`,
    });
  }

  if (isIp || hasAt || hasPunycode) {
    score += 0.35;
    signals.push({
      group: "Lexical URL",
      severity: "high",
      title: "Suspicious host or obfuscation",
      detail: "Detected raw IP address, '@' symbol, or punycode label.",
    });
  }

  if (baitRegex.test(url)) {
    score += 0.14;
    signals.push({
      group: "Lexical URL",
      severity: "medium",
      title: "Credential/auth bait keywords",
      detail: "URL contains login/security/payment terms.",
    });
  }

  if (subdomainCount >= 2 || url.length > 75) {
    score += 0.12;
    signals.push({
      group: "Lexical URL",
      severity: "medium",
      title: "Long URL or deep subdomains",
      detail: `Length ${url.length} chars, ${subdomainCount} subdomain(s).`,
    });
  }

  if (domSignals.has_external_form_submit) {
    score += 0.30;
    signals.push({
      group: "DOM Inspection",
      severity: "high",
      title: "Cross-domain form action",
      detail: "Form submits to a different external origin.",
    });
  }

  const prob = Math.min(0.99, Math.max(0.01, score));
  const verdict = prob >= 0.5 ? "PHISHING" : "SAFE";
  return {
    url,
    verdict,
    phishing_probability: Number(prob.toFixed(4)),
    safe_probability: Number((1 - prob).toFixed(4)),
    risk_level: prob >= 0.75 ? "High" : prob >= 0.4 ? "Moderate" : "Low",
    model_name: "Offline JS Heuristic Fallback",
    feature_count: 15,
    latency_ms: Number((performance.now() - t0).toFixed(2)),
    signals,
  };
}

async function analyzeTab(tabId, url, domSignals = null) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    return null;
  }
  const enabled = await isProtectionEnabled();
  if (!enabled) {
    await chrome.action.setBadgeText({ tabId, text: "OFF" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" });
    return null;
  }

  let result = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1200);
    const resp = await fetch(BACKEND_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, dom_signals: domSignals }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (resp.ok) {
      result = await resp.json();
    }
  } catch (_) {
    // Backend unavailable; fall back to offline JS scorer
  }

  if (!result) {
    result = offlineFallbackScore(url, domSignals || {});
  }
  if (!result) return null;

  // Privacy-first: store only current active tab verdict in session storage
  await chrome.storage.session.set({ [`tab_${tabId}`]: result });

  if (result.verdict === "PHISHING") {
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#dc2626" });
    chrome.tabs.sendMessage(
      tabId,
      { type: "SHOW_WARNING_OVERLAY", result },
      () => void chrome.runtime.lastError
    );
  } else {
    await chrome.action.setBadgeText({ tabId, text: "OK" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#0f766e" });
  }
  return result;
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) {
    analyzeTab(details.tabId, details.url, null);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "PAGE_DOM_TELEMETRY" && sender.tab?.id) {
    analyzeTab(sender.tab.id, msg.url, msg.dom_signals).then((res) =>
      sendResponse({ ok: true, result: res })
    );
    return true;
  }

  if (msg?.type === "RESCAN_ACTIVE_TAB") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (!tab?.id || !tab.url) {
        sendResponse({ error: "No active HTTP/HTTPS tab." });
        return;
      }
      chrome.tabs.sendMessage(tab.id, { type: "COLLECT_DOM_NOW" }, async (domResp) => {
        void chrome.runtime.lastError;
        const result = await analyzeTab(
          tab.id,
          tab.url,
          domResp?.dom_signals || null
        );
        sendResponse({ result });
      });
    });
    return true;
  }

  return false;
});
