from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from conftest import SAMPLES, build_eml
from pea.config import Config
from pea.web.app import create_app

XSS = '<script>alert("x")</script><img src=x onerror=alert(1)>'


@pytest.fixture
def client():
    return TestClient(
        create_app(Config(), max_bytes=64 * 1024, samples_dir=SAMPLES), base_url="http://localhost"
    )


def test_index_lists_samples_and_sets_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "09-credential-harvest.eml" in r.text
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src" not in csp  # scripts fall back to 'none'
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_upload_eml(client):
    data = (SAMPLES / "10-bec-gift-card.eml").read_bytes()
    r = client.post("/analyze", files={"file": ("m.eml", data, "message/rfc822")})
    assert r.status_code == 200
    assert "Malicious" in r.text
    assert "Recommended actions" in r.text


def test_paste_raw_source(client):
    raw = build_eml(text="Lunch Friday?").decode()
    r = client.post("/analyze", data={"raw": raw})
    assert r.status_code == 200
    assert "Likely safe" in r.text


def test_empty_submission(client):
    r = client.post("/analyze", data={"raw": "   "})
    assert r.status_code == 400
    assert "Choose an .eml file" in r.text


def test_xss_in_subject_is_escaped(client):
    raw = build_eml(subject=XSS, from_=f'"{XSS}" <a@evil.test>', text=XSS)
    r = client.post("/analyze", files={"file": ("x.eml", raw, "message/rfc822")})
    assert r.status_code == 200
    assert "<script>" not in r.text
    assert "onerror=alert" not in r.text.replace("onerror=alert(1)&gt;", "")
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in r.text


def test_xss_in_attachment_name_and_link_text_is_escaped(client):
    raw = build_eml(
        text=None,
        html='<a href="https://evil.test/a">"><script>alert(2)</script></a>',
        attachments=[('"><svg onload=alert(3)>.html', b"<html></html>", "text/html")],
    )
    r = client.post("/analyze", files={"file": ("x.eml", raw, "message/rfc822")})
    assert "<script>alert(2)" not in r.text
    assert "<svg onload" not in r.text


def test_email_html_is_never_rendered(client):
    raw = build_eml(
        text=None, html='<h1 id="injected">Hi</h1><img src="https://tracker.test/p.gif">'
    )
    r = client.post("/analyze", data={"raw": raw.decode()})
    assert 'id="injected"' not in r.text
    assert 'src="https://tracker.test' not in r.text


def test_upload_over_limit_rejected_by_content_length(client):
    big = b"X-Pad: " + b"a" * (70 * 1024)
    r = client.post("/analyze", files={"file": ("big.eml", big, "message/rfc822")})
    assert r.status_code == 413
    assert "content-security-policy" in r.headers


def test_upload_over_limit_rejected_when_streamed():
    app = create_app(Config(), max_bytes=1024, samples_dir=SAMPLES)
    client = TestClient(app, base_url="http://localhost")

    def chunks():
        for _ in range(10):
            yield b"a" * 512

    r = client.post("/api/analyze", content=chunks())  # chunked: no Content-Length
    assert r.status_code == 413


def test_bad_content_length_header_rejected(client):
    r = client.post("/api/analyze", content=b"x", headers={"content-length": "abc"})
    assert r.status_code in (400, 413)


def test_sample_route_and_traversal(client):
    assert client.get("/samples/01-newsletter.eml").status_code == 200
    assert "Likely safe" in client.get("/samples/01-newsletter.eml").text
    assert client.get("/samples/..%2Fpyproject.toml").status_code == 404
    assert client.get("/samples/manifest.json").status_code == 404


def test_api_analyze_json(client):
    data = (SAMPLES / "11-malicious-attachment.eml").read_bytes()
    r = client.post("/api/analyze", content=data, headers={"content-type": "message/rfc822"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "Malicious"
    assert body["summary"]["attachments"][0]["sha256"]


def test_api_empty_body(client):
    assert client.post("/api/analyze", content=b"").status_code == 400


def test_healthz_and_no_docs(client):
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/docs").status_code == 404


def test_missing_samples_dir(tmp_path):
    client = TestClient(create_app(Config(), samples_dir=tmp_path), base_url="http://localhost")
    assert "Sample messages" not in client.get("/").text
    (tmp_path / "manifest.json").write_text("{not json")
    client = TestClient(create_app(Config(), samples_dir=tmp_path), base_url="http://localhost")
    assert client.get("/").status_code == 200
