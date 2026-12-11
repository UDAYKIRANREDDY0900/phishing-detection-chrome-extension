"""Tests for FastAPI ML inference server and benchmark artifacts."""

from fastapi.testclient import TestClient

from backend.server import MODEL_PATH, app

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_analyze_and_metrics_if_trained():
    if not MODEL_PATH.exists():
        return

    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    assert "best_model" in metrics.json()

    phish_resp = client.post(
        "/api/analyze",
        json={
            "url": "http://secure-login.paypa1-verify.com/update/account?id=48213",
            "dom_signals": {
                "has_title": 1,
                "domain_title_match_score": 0,
                "has_favicon": 0,
                "no_of_iframe": 1,
                "has_external_form_submit": 1,
                "has_submit_button": 1,
                "has_hidden_fields": 1,
                "has_password_field": 1,
                "has_copyright_info": 0,
                "no_of_js": 2,
                "no_of_external_ref": 5,
                "no_of_self_ref": 0,
            },
        },
    )
    assert phish_resp.status_code == 200
    data = phish_resp.json()
    assert data["verdict"] == "PHISHING"
    assert data["phishing_probability"] > 0.5
    assert data["latency_ms"] < 150.0
    assert data["feature_count"] >= 34

    safe_resp = client.post(
        "/api/analyze",
        json={
            "url": "https://www.southbankmosaics.com",
            "dom_signals": {
                "has_title": 1,
                "domain_title_match_score": 100,
                "has_favicon": 1,
                "no_of_iframe": 0,
                "has_external_form_submit": 0,
                "has_submit_button": 1,
                "has_hidden_fields": 0,
                "has_password_field": 0,
                "has_copyright_info": 1,
                "no_of_js": 12,
                "no_of_external_ref": 10,
                "no_of_self_ref": 40,
            },
        },
    )
    assert safe_resp.status_code == 200
    assert safe_resp.json()["verdict"] == "SAFE"
