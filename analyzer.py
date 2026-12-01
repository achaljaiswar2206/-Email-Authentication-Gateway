"""
Email Header Analyzer module for the Secure Email Authentication Gateway.

Parses raw email headers using Python's built-in `email` package and extracts
SPF, DKIM, and DMARC authentication results.

Important security note:
Results extracted from pasted email headers (such as `Authentication-Results`
or `Received-SPF`) are *self-reported header claims* from the text provided.
They are NOT independently verified by live DNS lookups or cryptographic
signature verification in this module.
"""

from __future__ import annotations

import re
from email.parser import HeaderParser
from email.policy import default as default_email_policy
from email.utils import parseaddr
from typing import Any


# Common email header names used to validate whether pasted text resembles headers
KNOWN_HEADER_NAMES = {
    "from",
    "to",
    "subject",
    "date",
    "received",
    "received-spf",
    "authentication-results",
    "arc-authentication-results",
    "dkim-signature",
    "return-path",
    "message-id",
    "reply-to",
    "mime-version",
    "content-type",
    "delivered-to",
}

PASS_TOKENS = {"pass"}
FAIL_TOKENS = {"fail", "softfail", "permerror", "temperror", "policy"}
NONE_TOKENS = {"none", "neutral"}


def _normalize_auth_result(raw_token: str | None) -> str:
    """Map raw authentication tokens (e.g., pass, softfail, none) to PASS, FAIL, or NONE."""
    if not raw_token:
        return "NONE"
    token = raw_token.strip().lower()
    if token in PASS_TOKENS:
        return "PASS"
    if token in FAIL_TOKENS:
        return "FAIL"
    if token in NONE_TOKENS:
        return "NONE"
    return "NONE"


def _extract_domain(address: str | None) -> str | None:
    """Extract the domain part from an email address string."""
    if not address:
        return None
    _, email_addr = parseaddr(address)
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return None


def _parse_dkim_signature(dkim_headers: list[str]) -> dict[str, Any]:
    """Extract basic metadata (domain `d=` and selector `s=`) from DKIM-Signature headers."""
    if not dkim_headers:
        return {"present": False, "domain": None, "selector": None}

    first_sig = " ".join(dkim_headers[0].splitlines())
    domain_match = re.search(r"\bd\s*=\s*([a-zA-Z0-9.-]+)", first_sig)
    selector_match = re.search(r"\bs\s*=\s*([a-zA-Z0-9._-]+)", first_sig)
    return {
        "present": True,
        "domain": domain_match.group(1).lower() if domain_match else None,
        "selector": selector_match.group(1) if selector_match else None,
    }


def _extract_from_auth_results(auth_headers: list[str]) -> dict[str, dict[str, Any]]:
    """
    Parse SPF, DKIM, and DMARC statuses from `Authentication-Results` headers.
    Iterates in top-down order so the topmost (most recent receiving server)
    result is preferred if multiple headers exist.
    """
    results: dict[str, dict[str, Any]] = {
        "spf": {"status": "NONE", "raw": None, "source": None},
        "dkim": {"status": "NONE", "raw": None, "source": None},
        "dmarc": {"status": "NONE", "raw": None, "source": None},
    }

    for header_val in auth_headers:
        flat = re.sub(r"\s+", " ", header_val).strip()
        for method in ("spf", "dkim", "dmarc"):
            if results[method]["raw"] is not None:
                continue
            match = re.search(rf"\b{method}\s*=\s*([a-zA-Z0-9_-]+)", flat, re.IGNORECASE)
            if match:
                raw_token = match.group(1).lower()
                results[method] = {
                    "status": _normalize_auth_result(raw_token),
                    "raw": raw_token,
                    "source": "Authentication-Results",
                }

    return results


def _extract_received_spf(received_spf_headers: list[str]) -> dict[str, Any] | None:
    """Fallback parser for `Received-SPF` headers when `Authentication-Results` lacks SPF."""
    for header_val in received_spf_headers:
        flat = re.sub(r"\s+", " ", header_val).strip()
        match = re.match(r"^([a-zA-Z0-9_-]+)\b", flat)
        if match:
            raw_token = match.group(1).lower()
            return {
                "status": _normalize_auth_result(raw_token),
                "raw": raw_token,
                "source": "Received-SPF",
            }
    return None


def _validate_raw_headers(raw_headers: str) -> None:
    """Ensure the user provided non-empty text that looks like valid email headers."""
    if not raw_headers or not raw_headers.strip():
        raise ValueError("Please paste raw email headers before clicking Analyze.")

    lines = [line for line in raw_headers.strip().splitlines() if line.strip()]
    header_line_pattern = re.compile(r"^[A-Za-z0-9-]+:\s*.*$")
    parsed_header_names = []

    for line in lines:
        # Continuation lines in folded headers start with whitespace
        if line[0] in (" ", "\t"):
            continue
        if header_line_pattern.match(line):
            name = line.split(":", 1)[0].strip().lower()
            parsed_header_names.append(name)

    if not parsed_header_names:
        raise ValueError(
            "Invalid email headers: no 'Header-Name: value' lines were found. "
            "Please paste raw email headers (for example, From, Authentication-Results, or Received-SPF)."
        )

    if not any(name in KNOWN_HEADER_NAMES for name in parsed_header_names):
        raise ValueError(
            "Invalid email headers: recognized email header fields (such as From, Subject, "
            "Received-SPF, or Authentication-Results) were not found."
        )


def _build_summary(
    auth: dict[str, dict[str, Any]],
    from_domain: str | None,
    return_path_domain: str | None,
    dkim_sig: dict[str, Any],
) -> dict[str, Any]:
    """Generate a beginner-friendly summary and security recommendations."""
    spf_status = auth["spf"]["status"]
    dkim_status = auth["dkim"]["status"]
    dmarc_status = auth["dmarc"]["status"]

    statuses = [spf_status, dkim_status, dmarc_status]
    recommendations: list[str] = []

    # Check domain alignment note (Return-Path vs From)
    alignment_mismatch = (
        from_domain
        and return_path_domain
        and from_domain != return_path_domain
        and not return_path_domain.endswith("." + from_domain)
    )

    if "FAIL" in statuses:
        overall_status = "SUSPICIOUS"
        verdict_label = "Suspicious — Authentication Failure Reported"
        failed_methods = [m.upper() for m in ("spf", "dkim", "dmarc") if auth[m]["status"] == "FAIL"]
        explanation = (
            f"One or more authentication checks reported FAIL ({', '.join(failed_methods)}). "
            "This means the message may be spoofed, altered in transit, or sent from an unauthorized server."
        )
        recommendations.append(
            "Do not trust links, attachments, or urgent requests in this email without verifying the sender through another channel."
        )
    elif all(s == "PASS" for s in statuses):
        overall_status = "LIKELY_AUTHENTIC"
        verdict_label = "Appears Authentic (Based on Header Claims)"
        explanation = (
            "The pasted headers report PASS for SPF, DKIM, and DMARC. "
            "Keep in mind that header text is self-reported by the receiving mail server and can be forged if the source is untrusted."
        )
    else:
        overall_status = "UNVERIFIED"
        verdict_label = "Incomplete / Unverified Authentication"
        missing_methods = [m.upper() for m in ("spf", "dkim", "dmarc") if auth[m]["status"] == "NONE"]
        explanation = (
            f"No explicit failures were reported, but {', '.join(missing_methods)} returned NONE (missing or not evaluated). "
            "Without all three checks passing, authenticity cannot be confirmed."
        )
        recommendations.append(
            "Check the sender domain in the DNS Record Checker below to see if SPF, DKIM, and DMARC records are published."
        )

    if spf_status != "PASS":
        recommendations.append(
            "SPF did not pass: verify that the sending server IP is authorized in the domain's SPF TXT record."
        )
    if dkim_status != "PASS":
        if dkim_sig["present"]:
            recommendations.append(
                "A DKIM-Signature header is present, but DKIM did not pass. The message may have been modified or the public key may be missing."
            )
        else:
            recommendations.append(
                "No passing DKIM result was found. Enabling DKIM signing protects email integrity."
            )
    if dmarc_status != "PASS":
        recommendations.append(
            "DMARC did not pass: domain owners should publish a DMARC record (starting with p=none for monitoring)."
        )
    if alignment_mismatch:
        recommendations.append(
            f"Domain mismatch noticed: the visible 'From' domain ({from_domain}) differs from the 'Return-Path' domain ({return_path_domain}). "
            "While some legitimate mailers use a separate bounce domain, this can affect DMARC SPF alignment."
        )

    if not recommendations:
        recommendations.append(
            "For stronger assurance, verify the sender domain's live DNS records using the DNS Record Checker."
        )

    return {
        "overall_status": overall_status,
        "verdict_label": verdict_label,
        "explanation": explanation,
        "alignment_mismatch": bool(alignment_mismatch),
        "recommendations": recommendations,
    }


def analyze_email_headers(raw_headers: str) -> dict[str, Any]:
    """
    Parse raw email headers and return structured SPF, DKIM, DMARC results,
    metadata, and a beginner-friendly authentication summary.
    """
    _validate_raw_headers(raw_headers)

    parser = HeaderParser(policy=default_email_policy)
    msg = parser.parsestr(raw_headers.lstrip())

    auth_headers = msg.get_all("Authentication-Results", [])
    received_spf_headers = msg.get_all("Received-SPF", [])
    dkim_headers = msg.get_all("DKIM-Signature", [])

    auth_results = _extract_from_auth_results([str(h) for h in auth_headers])

    # Fallback to Received-SPF if Authentication-Results had no SPF entry
    if auth_results["spf"]["raw"] is None and received_spf_headers:
        fallback_spf = _extract_received_spf([str(h) for h in received_spf_headers])
        if fallback_spf:
            auth_results["spf"] = fallback_spf

    from_header = str(msg.get("From", "")).strip() or None
    return_path = str(msg.get("Return-Path", "")).strip() or None
    from_domain = _extract_domain(from_header)
    return_path_domain = _extract_domain(return_path)
    dkim_sig = _parse_dkim_signature([str(h) for h in dkim_headers])

    summary = _build_summary(auth_results, from_domain, return_path_domain, dkim_sig)

    return {
        "verification_scope": "parsed_header_only",
        "trust_notice": (
            "Header-reported results only: These statuses were extracted from the pasted email headers. "
            "They are NOT independently verified by live DNS lookups or cryptographic signature checks."
        ),
        "metadata": {
            "from": from_header,
            "from_domain": from_domain,
            "return_path": return_path,
            "return_path_domain": return_path_domain,
            "subject": str(msg.get("Subject", "")).strip() or None,
            "date": str(msg.get("Date", "")).strip() or None,
            "message_id": str(msg.get("Message-ID", "")).strip() or None,
            "dkim_signature": dkim_sig,
        },
        "authentication": auth_results,
        "summary": summary,
    }
