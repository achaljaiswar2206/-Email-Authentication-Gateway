"""
Test suite for the Secure Email Authentication Gateway.

Covers:
- SPF, DKIM, and DMARC PASS and FAIL header results
- Missing authentication records in headers and DNS
- Invalid email headers and invalid domain names / selectors
- FastAPI web endpoints and sample DNS templates
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from analyzer import analyze_email_headers
from dns_checker import check_domain_dns
from main import app


client = TestClient(app)


# 1. Test SPF, DKIM, and DMARC all PASS
def test_headers_all_pass():
    raw = (
        "From: Security <security@example.com>\n"
        "Return-Path: <bounce@example.com>\n"
        "Subject: Welcome\n"
        "Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=default; b=abc==\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["spf"]["status"] == "PASS"
    assert result["authentication"]["dkim"]["status"] == "PASS"
    assert result["authentication"]["dmarc"]["status"] == "PASS"
    assert result["summary"]["overall_status"] == "LIKELY_AUTHENTIC"
    assert result["verification_scope"] == "parsed_header_only"
    assert "NOT independently verified" in result["trust_notice"]


# 2. Test SPF FAIL
def test_headers_spf_fail():
    raw = (
        "From: Billing <billing@example.com>\n"
        "Subject: Invoice\n"
        "Authentication-Results: mx.example.org; spf=fail; dkim=pass; dmarc=pass\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["spf"]["status"] == "FAIL"
    assert result["authentication"]["dkim"]["status"] == "PASS"
    assert result["authentication"]["dmarc"]["status"] == "PASS"
    assert result["summary"]["overall_status"] == "SUSPICIOUS"


# 3. Test DKIM FAIL
def test_headers_dkim_fail():
    raw = (
        "From: Alerts <alerts@example.com>\n"
        "Subject: Alert\n"
        "Authentication-Results: mx.example.org; spf=pass; dkim=fail; dmarc=pass\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["dkim"]["status"] == "FAIL"
    assert result["summary"]["overall_status"] == "SUSPICIOUS"


# 4. Test DMARC FAIL
def test_headers_dmarc_fail():
    raw = (
        "From: Support <support@example.com>\n"
        "Subject: Action Required\n"
        "Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=fail\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["dmarc"]["status"] == "FAIL"
    assert result["summary"]["overall_status"] == "SUSPICIOUS"


# 5. Test Received-SPF softfail fallback when Authentication-Results is absent
def test_headers_received_spf_softfail_fallback():
    raw = (
        "From: sender@example.com\n"
        "Subject: Test\n"
        "Received-SPF: softfail (mx.example.org: transitioning domain)\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["spf"]["status"] == "FAIL"
    assert result["authentication"]["spf"]["raw"] == "softfail"
    assert result["authentication"]["dkim"]["status"] == "NONE"
    assert result["authentication"]["dmarc"]["status"] == "NONE"
    assert result["summary"]["overall_status"] == "SUSPICIOUS"


# 6. Test missing authentication records in valid email headers
def test_headers_missing_authentication_records():
    raw = (
        "From: friend@example.com\n"
        "To: me@example.org\n"
        "Subject: Hello!\n"
        "Date: Tue, 01 Dec 2026 09:00:00 +0000\n"
    )
    result = analyze_email_headers(raw)
    assert result["authentication"]["spf"]["status"] == "NONE"
    assert result["authentication"]["dkim"]["status"] == "NONE"
    assert result["authentication"]["dmarc"]["status"] == "NONE"
    assert result["summary"]["overall_status"] == "UNVERIFIED"


# 7. Test invalid email headers (empty input)
def test_invalid_headers_empty_returns_400():
    response = client.post("/api/analyze", json={"raw_headers": "   "})
    assert response.status_code == 400
    assert "paste raw email headers" in response.json()["detail"].lower()


# 8. Test invalid email headers (random non-header text)
def test_invalid_headers_garbage_text_returns_400():
    response = client.post(
        "/api/analyze",
        json={"raw_headers": "This is just a normal paragraph without any email headers."},
    )
    assert response.status_code == 400
    assert "invalid email headers" in response.json()["detail"].lower()


# 9. Test invalid domain names in DNS checker
@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "not a domain",
        "https://example.com",
        "invalid..example.com",
        "-badstart.com",
    ],
)
def test_invalid_domain_names_return_400(bad_domain):
    response = client.post("/api/dns-check", json={"domain": bad_domain})
    assert response.status_code == 400
    detail = response.json()["detail"].lower()
    assert "domain" in detail


# 10. Test invalid DKIM selector returns 400
def test_invalid_dkim_selector_returns_400():
    response = client.post(
        "/api/dns-check",
        json={"domain": "example.com", "dkim_selector": "bad selector!"},
    )
    assert response.status_code == 400
    assert "dkim selector" in response.json()["detail"].lower()


# 11. Test DNS checker with valid mocked SPF, DMARC (p=none), and DKIM records
def test_dns_checker_valid_records():
    def fake_query(qname: str):
        if qname == "example.com":
            return (["v=spf1 include:_spf.example.com ~all"], None)
        if qname == "_dmarc.example.com":
            return (["v=DMARC1; p=none; rua=mailto:dmarc@example.com"], None)
        if qname == "default._domainkey.example.com":
            return (["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"], None)
        return ([], None)

    with patch("dns_checker._query_txt_records", side_effect=fake_query):
        result = check_domain_dns("example.com", "default")

    assert result["spf"]["status"] == "VALID"
    assert result["dmarc"]["status"] == "VALID"
    assert result["dmarc"]["policy"] == "none"
    assert result["dkim"]["status"] == "VALID"
    assert any("p=none" in rec for rec in result["recommendations"])


# 12. Test DNS checker with missing SPF, DMARC, and DKIM records
def test_dns_checker_missing_records():
    with patch("dns_checker._query_txt_records", return_value=([], None)):
        result = check_domain_dns("missing-records.example", "default")

    assert result["spf"]["status"] == "MISSING"
    assert result["dmarc"]["status"] == "MISSING"
    assert result["dkim"]["status"] == "MISSING"
    assert len(result["recommendations"]) == 3


# 13. Test DNS checker with misconfigured SPF (+all) and revoked DKIM (empty p=)
def test_dns_checker_misconfigured_records():
    def fake_query(qname: str):
        if qname == "weak.example":
            return (["v=spf1 +all"], None)
        if qname == "_dmarc.weak.example":
            return (["v=DMARC1; p=reject"], None)
        if qname == "old._domainkey.weak.example":
            return (["v=DKIM1; k=rsa; p="], None)
        return ([], None)

    with patch("dns_checker._query_txt_records", side_effect=fake_query):
        result = check_domain_dns("weak.example", "old")

    assert result["spf"]["status"] == "MISCONFIGURED"
    assert result["dmarc"]["status"] == "VALID"
    assert result["dkim"]["status"] == "MISCONFIGURED"


# 14. Test dashboard homepage, health check, and sample DNS templates endpoint
def test_web_endpoints_and_templates():
    home_res = client.get("/")
    assert home_res.status_code == 200
    assert "Secure Email Authentication Gateway" in home_res.text

    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json() == {"status": "ok"}

    tpl_res = client.get("/api/templates")
    assert tpl_res.status_code == 200
    tpl_data = tpl_res.json()
    assert "p=none" in tpl_data["dmarc"]["value"]
    assert "NOT live DNS configurations" in tpl_data["disclaimer"]
