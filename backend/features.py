"""Multi-signal feature engineering: Lexical URL, Domain/SSL, and DOM Page Inspection.

Combines 22 offline lexical/host/keyword URL features with 12 live DOM page
inspection features (34 total features) for zero-day phishing detection in Chrome.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import numpy as np

LEXICAL_FEATURES: tuple[str, ...] = (
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "is_domain_ip",
    "tld_length",
    "subdomain_count",
    "has_obfuscation",
    "no_of_obfuscated_char",
    "no_of_letters_in_url",
    "letter_ratio_in_url",
    "no_of_digits_in_url",
    "digit_ratio_in_url",
    "no_of_equals_in_url",
    "no_of_qmark_in_url",
    "no_of_ampersand_in_url",
    "no_of_hyphens_in_url",
    "special_char_ratio_in_url",
    "char_continuation_rate",
    "url_entropy",
)

DOMAIN_SSL_FEATURES: tuple[str, ...] = (
    "is_https",
    "has_bank_keyword",
    "has_pay_keyword",
    "has_crypto_keyword",
    "has_auth_keyword",
    "has_brand_lookalike",
)

# Maps directly onto UCI PhiUSIIL DOM columns and Chrome content.js DOM telemetry
DOM_FEATURES: tuple[str, ...] = (
    "has_title",
    "domain_title_match_score",
    "has_favicon",
    "no_of_iframe",
    "has_external_form_submit",
    "has_submit_button",
    "has_hidden_fields",
    "has_password_field",
    "has_copyright_info",
    "no_of_js",
    "no_of_external_ref",
    "no_of_self_ref",
)

FEATURE_NAMES: tuple[str, ...] = LEXICAL_FEATURES + DOMAIN_SSL_FEATURES + DOM_FEATURES

PHIUSIIL_DOM_COLUMN_MAP: dict[str, str] = {
    "has_title": "HasTitle",
    "domain_title_match_score": "DomainTitleMatchScore",
    "has_favicon": "HasFavicon",
    "no_of_iframe": "NoOfiFrame",
    "has_external_form_submit": "HasExternalFormSubmit",
    "has_submit_button": "HasSubmitButton",
    "has_hidden_fields": "HasHiddenFields",
    "has_password_field": "HasPasswordField",
    "has_copyright_info": "HasCopyrightInfo",
    "no_of_js": "NoOfJS",
    "no_of_external_ref": "NoOfExternalRef",
    "no_of_self_ref": "NoOfSelfRef",
}

AUTH_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "secure",
    "update",
    "account",
    "confirm",
    "password",
    "credential",
    "unlock",
    "suspend",
    "auth",
)

LOOKALIKE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"paypa[1l!]|p[4a]ypal"),
    re.compile(r"g[0o]{2}g[1l]e|goog[1l]e"),
    re.compile(r"m[1i]cr[0o]s[0o]ft"),
    re.compile(r"[4a]pp[1l]e"),
    re.compile(r"[4a]m[4a]z[0o]n"),
    re.compile(r"netf[1l][1i]x"),
    re.compile(r"we[1l]{2}sf[4a]rg[0o]"),
)

TARGET_BRANDS: tuple[str, ...] = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "chase",
    "wellsfargo",
    "binance",
    "coinbase",
)


def normalize_url(raw_url: str) -> str:
    """Validate and normalize a URL string."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_host(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _char_continuation_rate(text: str) -> float:
    if not text:
        return 0.0
    max_alpha = max_digit = max_spec = 0
    cur_alpha = cur_digit = cur_spec = 0
    for ch in text:
        if ch.isalpha():
            cur_alpha += 1
            cur_digit = cur_spec = 0
            max_alpha = max(max_alpha, cur_alpha)
        elif ch.isdigit():
            cur_digit += 1
            cur_alpha = cur_spec = 0
            max_digit = max(max_digit, cur_digit)
        else:
            cur_spec += 1
            cur_alpha = cur_digit = 0
            max_spec = max(max_spec, cur_spec)
    return (max_alpha + max_digit + max_spec) / len(text)


def _split_host_parts(hostname: str) -> tuple[str, int, int]:
    """Return (tld, tld_length, subdomain_count) cleanly without network calls."""
    if not hostname or _is_ip_host(hostname):
        return "", 0, 0
    parts = [p for p in hostname.split(".") if p]
    if len(parts) < 2:
        return "", 0, 0
    tld = parts[-1]
    sub_count = max(0, len(parts) - 2)
    return tld, len(tld), sub_count


def _detect_brand_lookalike(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.lower()
    parts = [p for p in host.split(".") if p]
    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    if reg_domain in {f"{b}.com" for b in TARGET_BRANDS}:
        return False
    for pattern in LOOKALIKE_PATTERNS:
        if pattern.search(host):
            return True
    return any(b in host for b in TARGET_BRANDS)


def extract_url_only_features(raw_url: str) -> dict[str, float]:
    """Extract the 26 lexical + domain/SSL URL features."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(url)
    domain_len = len(hostname)
    path_len = len(path.strip("/"))
    query_len = len(query)
    is_ip = 1.0 if _is_ip_host(hostname) else 0.0
    _tld, tld_len, sub_count = _split_host_parts(hostname)

    obfuscated_hits = len(re.findall(r"%[0-9a-fA-F]{2}|@", url))
    has_punycode = "xn--" in hostname
    has_obfuscation = 1.0 if (obfuscated_hits > 0 or has_punycode) else 0.0

    letters = sum(1 for c in url if c.isalpha())
    digits = sum(1 for c in url if c.isdigit())
    specials = url_len - letters - digits

    lower = url.lower()
    return {
        "url_length": float(url_len),
        "domain_length": float(domain_len),
        "path_length": float(path_len),
        "query_length": float(query_len),
        "is_domain_ip": is_ip,
        "tld_length": float(tld_len),
        "subdomain_count": float(sub_count),
        "has_obfuscation": has_obfuscation,
        "no_of_obfuscated_char": float(obfuscated_hits),
        "no_of_letters_in_url": float(letters),
        "letter_ratio_in_url": letters / max(url_len, 1),
        "no_of_digits_in_url": float(digits),
        "digit_ratio_in_url": digits / max(url_len, 1),
        "no_of_equals_in_url": float(url.count("=")),
        "no_of_qmark_in_url": float(url.count("?")),
        "no_of_ampersand_in_url": float(url.count("&")),
        "no_of_hyphens_in_url": float(url.count("-")),
        "special_char_ratio_in_url": specials / max(url_len, 1),
        "char_continuation_rate": _char_continuation_rate(hostname),
        "url_entropy": _shannon_entropy(url),
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_bank_keyword": 1.0 if "bank" in lower else 0.0,
        "has_pay_keyword": 1.0 if ("pay" in lower or "payment" in lower) else 0.0,
        "has_crypto_keyword": 1.0 if ("crypto" in lower or "wallet" in lower) else 0.0,
        "has_auth_keyword": 1.0 if any(k in lower for k in AUTH_KEYWORDS) else 0.0,
        "has_brand_lookalike": 1.0 if _detect_brand_lookalike(hostname) else 0.0,
    }


def extract_combined_features(
    raw_url: str,
    dom_signals: dict[str, Any] | None = None,
) -> dict[str, float]:
    """Merge URL features with live DOM signals (using NaN for imputer if omitted)."""
    feats = extract_url_only_features(raw_url)
    dom = dom_signals or {}
    for key in DOM_FEATURES:
        val = dom.get(key)
        feats[key] = float(val) if val is not None else float(np.nan)
    return feats


def build_signal_report(
    raw_url: str,
    feats: dict[str, float],
    dom_signals: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Produce categorized Multi-Signal findings (Lexical, Domain/SSL, DOM)."""
    signals: list[dict[str, str]] = []
    dom = dom_signals or {}

    if feats["is_https"] == 0.0:
        signals.append(
            {
                "group": "Domain & SSL",
                "severity": "high",
                "title": "Unencrypted HTTP connection",
                "detail": "Page is not served over HTTPS/TLS.",
            }
        )
    else:
        signals.append(
            {
                "group": "Domain & SSL",
                "severity": "safe",
                "title": "HTTPS transport active",
                "detail": "Connection uses encrypted HTTPS.",
            }
        )

    if feats["has_brand_lookalike"] == 1.0:
        signals.append(
            {
                "group": "Lexical URL",
                "severity": "high",
                "title": "Look-alike brand impersonation",
                "detail": "Hostname resembles or embeds a target brand outside its official domain.",
            }
        )

    if feats["is_domain_ip"] == 1.0:
        signals.append(
            {
                "group": "Lexical URL",
                "severity": "high",
                "title": "Raw IP address host",
                "detail": "Uses numeric IP instead of a registered domain name.",
            }
        )

    if feats["has_obfuscation"] == 1.0:
        signals.append(
            {
                "group": "Lexical URL",
                "severity": "high",
                "title": "URL obfuscation detected",
                "detail": "Contains '@', hex percent encoding, or punycode (xn--).",
            }
        )

    if feats["subdomain_count"] >= 2 or feats["url_length"] > 75:
        signals.append(
            {
                "group": "Lexical URL",
                "severity": "medium",
                "title": "Long URL or deep subdomains",
                "detail": f"Length {int(feats['url_length'])} chars, {int(feats['subdomain_count'])} subdomain(s).",
            }
        )

    if feats["has_auth_keyword"] == 1.0:
        signals.append(
            {
                "group": "Lexical URL",
                "severity": "medium",
                "title": "Credential/auth bait keywords",
                "detail": "URL contains authentication terms (login, verify, secure, update, etc.).",
            }
        )

    if dom.get("has_external_form_submit"):
        signals.append(
            {
                "group": "DOM Inspection",
                "severity": "high",
                "title": "Cross-domain form action",
                "detail": "Form submits credentials to a different external origin.",
            }
        )

    if dom.get("has_password_field") and feats["is_https"] == 0.0:
        signals.append(
            {
                "group": "DOM Inspection",
                "severity": "high",
                "title": "Insecure password field",
                "detail": "Password input detected on a non-HTTPS page.",
            }
        )

    if (dom.get("hidden_iframe_count") or 0) > 0:
        signals.append(
            {
                "group": "DOM Inspection",
                "severity": "medium",
                "title": "Concealed iframe elements",
                "detail": f"Detected {int(dom['hidden_iframe_count'])} hidden or zero-size iframe(s).",
            }
        )

    if dom.get("favicon_origin_mismatch"):
        signals.append(
            {
                "group": "DOM Inspection",
                "severity": "medium",
                "title": "External favicon origin",
                "detail": "Favicon is loaded from a different domain than the active page.",
            }
        )

    return signals
