(() => {
  const OVERLAY_ID = "phish-guard-warning-banner";
  let allowBypass = false;

  function collectDomSignals() {
    const pageHost = window.location.hostname.toLowerCase();
    const title = (document.title || "").trim();
    const hasTitle = title.length > 0 ? 1 : 0;

    // Approximate DomainTitleMatchScore (0-100)
    const domainLabel = pageHost.replace(/^www\./, "").split(".")[0] || "";
    const titleLower = title.toLowerCase();
    const domainTitleMatchScore =
      domainLabel && titleLower.includes(domainLabel) ? 100 : 0;

    const faviconEl = document.querySelector(
      'link[rel~="icon"], link[rel="shortcut icon"]'
    );
    const hasFavicon = faviconEl ? 1 : 0;
    let faviconOriginMismatch = false;
    if (faviconEl && faviconEl.href) {
      try {
        const favHost = new URL(faviconEl.href, window.location.href).hostname.toLowerCase();
        if (favHost && favHost !== pageHost) {
          faviconOriginMismatch = true;
        }
      } catch (_) {}
    }

    const iframes = Array.from(document.querySelectorAll("iframe"));
    let hiddenIframeCount = 0;
    for (const frame of iframes) {
      const style = window.getComputedStyle(frame);
      const rect = frame.getBoundingClientRect();
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        rect.width <= 2 ||
        rect.height <= 2
      ) {
        hiddenIframeCount += 1;
      }
    }

    const forms = Array.from(document.querySelectorAll("form"));
    let hasExternalFormSubmit = 0;
    for (const form of forms) {
      const actionAttr = form.getAttribute("action");
      if (!actionAttr) continue;
      try {
        const targetHost = new URL(actionAttr, window.location.href).hostname.toLowerCase();
        if (targetHost && targetHost !== pageHost) {
          hasExternalFormSubmit = 1;
          break;
        }
      } catch (_) {}
    }

    const hasSubmitButton = document.querySelector(
      'button[type="submit"], input[type="submit"]'
    )
      ? 1
      : 0;
    const hasHiddenFields = document.querySelector('input[type="hidden"]') ? 1 : 0;
    const hasPasswordField = document.querySelector('input[type="password"]') ? 1 : 0;
    const bodyText = (document.body?.innerText || "").slice(0, 10000);
    const hasCopyrightInfo = /©|copyright|\(c\)/i.test(bodyText) ? 1 : 0;

    const noOfJs = document.querySelectorAll("script").length;

    let selfRefs = 0;
    let externalRefs = 0;
    const anchors = document.querySelectorAll("a[href]");
    for (const a of anchors) {
      const href = a.getAttribute("href");
      if (!href || href.startsWith("#") || href.startsWith("javascript:")) continue;
      try {
        const refHost = new URL(href, window.location.href).hostname.toLowerCase();
        if (refHost === pageHost) selfRefs += 1;
        else if (refHost) externalRefs += 1;
      } catch (_) {}
    }

    return {
      has_title: hasTitle,
      domain_title_match_score: domainTitleMatchScore,
      has_favicon: hasFavicon,
      favicon_origin_mismatch: faviconOriginMismatch,
      no_of_iframe: iframes.length,
      hidden_iframe_count: hiddenIframeCount,
      has_external_form_submit: hasExternalFormSubmit,
      has_submit_button: hasSubmitButton,
      has_hidden_fields: hasHiddenFields,
      has_password_field: hasPasswordField,
      has_copyright_info: hasCopyrightInfo,
      no_of_js: noOfJs,
      no_of_external_ref: externalRefs,
      no_of_self_ref: selfRefs,
    };
  }

  function injectWarningBanner(result) {
    if (allowBypass || document.getElementById(OVERLAY_ID)) return;

    const banner = document.createElement("div");
    banner.id = OVERLAY_ID;
    banner.setAttribute("role", "alert");

    const pct = ((result.phishing_probability || 0) * 100).toFixed(1);
    const reasons = (result.signals || [])
      .filter((s) => s.severity === "high" || s.severity === "medium")
      .slice(0, 3)
      .map((s) => s.title)
      .join(" • ");

    banner.innerHTML = `
      <div class="pg-inner">
        <div class="pg-left">
          <span class="pg-pill">PHISHING WARNING</span>
          <div class="pg-copy">
            <strong>Potential credential theft risk detected (${pct}% probability)</strong>
            <div class="pg-reasons">${escapeText(reasons || "Suspicious URL or page form structure detected.")}</div>
          </div>
        </div>
        <div class="pg-actions">
          <button type="button" id="pg-leave-btn" class="pg-btn pg-btn-safe">Leave Page</button>
          <button type="button" id="pg-dismiss-btn" class="pg-btn pg-btn-muted">Dismiss</button>
        </div>
      </div>
    `;

    document.documentElement.prepend(banner);

    document.getElementById("pg-leave-btn")?.addEventListener("click", () => {
      window.location.replace("about:blank");
    });

    document.getElementById("pg-dismiss-btn")?.addEventListener("click", () => {
      allowBypass = true;
      banner.remove();
    });

    // Guard password form submissions while warning banner is active
    document.addEventListener(
      "submit",
      (ev) => {
        if (allowBypass) return;
        const form = ev.target;
        if (form && form.querySelector && form.querySelector('input[type="password"]')) {
          ev.preventDefault();
          ev.stopPropagation();
          alert(
            "Phishing Detection Guard blocked password submission on this flagged page. Dismiss the warning banner first only if you trust this site."
          );
        }
      },
      true
    );
  }

  function escapeText(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
  }

  function sendTelemetry() {
    if (!chrome?.runtime?.sendMessage) return;
    const domSignals = collectDomSignals();
    chrome.runtime.sendMessage(
      {
        type: "PAGE_DOM_TELEMETRY",
        url: window.location.href,
        dom_signals: domSignals,
      },
      () => void chrome.runtime.lastError
    );
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "SHOW_WARNING_OVERLAY" && msg.result) {
      injectWarningBanner(msg.result);
      sendResponse({ ok: true });
    } else if (msg?.type === "COLLECT_DOM_NOW") {
      sendResponse({ dom_signals: collectDomSignals() });
    }
    return false;
  });

  sendTelemetry();
})();
