"""Tests for multi-signal feature extraction (Lexical, Domain/SSL, DOM)."""

import math

from backend.features import (
    FEATURE_NAMES,
    build_signal_report,
    extract_combined_features,
    extract_url_only_features,
)


def test_feature_count_exceeds_30():
    assert len(FEATURE_NAMES) >= 34


def test_url_and_dom_features_extraction():
    url = "http://secure-login.paypa1-verify.com/update/account?id=48213"
    dom = {
        "has_title": 1,
        "domain_title_match_score": 0,
        "has_favicon": 0,
        "favicon_origin_mismatch": True,
        "no_of_iframe": 2,
        "hidden_iframe_count": 1,
        "has_external_form_submit": 1,
        "has_submit_button": 1,
        "has_hidden_fields": 1,
        "has_password_field": 1,
        "has_copyright_info": 0,
        "no_of_js": 3,
        "no_of_external_ref": 4,
        "no_of_self_ref": 1,
    }
    feats = extract_combined_features(url, dom)
    assert set(feats.keys()) == set(FEATURE_NAMES)
    assert feats["is_https"] == 0.0
    assert feats["has_brand_lookalike"] == 1.0
    assert feats["has_auth_keyword"] == 1.0
    assert feats["has_external_form_submit"] == 1.0
    assert feats["has_password_field"] == 1.0

    signals = build_signal_report(url, feats, dom)
    groups = {s["group"] for s in signals}
    assert {"Domain & SSL", "Lexical URL", "DOM Inspection"} <= groups


def test_url_only_sets_dom_features_to_nan_for_imputer():
    feats = extract_combined_features("https://www.google.com", None)
    assert feats["is_https"] == 1.0
    assert feats["has_brand_lookalike"] == 0.0
    assert math.isnan(feats["has_password_field"])


def test_ip_host_and_obfuscation():
    feats = extract_url_only_features("http://192.168.1.10/login%20verify@evil")
    assert feats["is_domain_ip"] == 1.0
    assert feats["has_obfuscation"] == 1.0
