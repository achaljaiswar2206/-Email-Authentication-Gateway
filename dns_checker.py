"""
Live DNS Record Checker for SPF, DKIM, and DMARC.

Uses `dnspython` to perform live DNS TXT lookups for a target domain and
evaluates whether SPF, DMARC, and (optionally) DKIM records are present
and properly configured.
"""

from __future__ import annotations

import re
from typing import Any

import dns.exception
import dns.resolver


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
SELECTOR_REGEX = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$")


def validate_domain(domain: str) -> str:
    """Validate and normalize a domain name."""
    if not domain or not domain.strip():
        raise ValueError("Please enter a domain name (for example, 'example.com').")

    cleaned = domain.strip().lower().rstrip(".")
    if not DOMAIN_REGEX.match(cleaned):
        raise ValueError(
            f"Invalid domain name '{domain.strip()}'. "
            "Please enter a valid domain such as 'example.com' (without http:// or spaces)."
        )
    return cleaned


def validate_selector(selector: str | None) -> str | None:
    """Validate an optional DKIM selector string."""
    if not selector or not selector.strip():
        return None
    cleaned = selector.strip()
    if not SELECTOR_REGEX.match(cleaned):
        raise ValueError(
            f"Invalid DKIM selector '{cleaned}'. "
            "Use only letters, numbers, dots, hyphens, or underscores (for example, 'default' or 'selector1')."
        )
    return cleaned


def _query_txt_records(qname: str) -> tuple[list[str], str | None]:
    """
    Query DNS TXT records for `qname`.
    Returns `(records, error_message)`. `error_message` is None on success or
    when the domain simply has no TXT records (NXDOMAIN / NoAnswer).
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 5.0

    try:
        answers = resolver.resolve(qname, "TXT")
        records: list[str] = []
        for rdata in answers:
            txt_value = "".join(
                part.decode("utf-8", errors="replace") for part in rdata.strings
            )
            records.append(txt_value)
        return records, None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except dns.resolver.LifetimeTimeout:
        return [], f"DNS lookup timed out while querying {qname}."
    except dns.resolver.NoNameservers:
        return [], f"No reachable DNS nameservers responded for {qname}."
    except dns.exception.DNSException as exc:
        return [], f"DNS lookup error for {qname}: {exc}"


def _evaluate_spf(domain: str) -> dict[str, Any]:
    """Check and evaluate the SPF TXT record for `domain`."""
    records, error = _query_txt_records(domain)
    if error:
        return {
            "status": "ERROR",
            "configured": False,
            "record": None,
            "details": error,
        }

    spf_records = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf_records:
        return {
            "status": "MISSING",
            "configured": False,
            "record": None,
            "details": f"No SPF (v=spf1) TXT record was found for {domain}.",
        }

    if len(spf_records) > 1:
        return {
            "status": "MISCONFIGURED",
            "configured": False,
            "record": " | ".join(spf_records),
            "details": "Multiple SPF records found. RFC 7208 requires a single v=spf1 TXT record.",
        }

    record = spf_records[0]
    lower = record.lower()

    if "+all" in lower:
        return {
            "status": "MISCONFIGURED",
            "configured": False,
            "record": record,
            "details": "SPF uses '+all', which allows ANY server on the internet to send email as your domain.",
        }

    if "-all" in lower:
        return {
            "status": "VALID",
            "configured": True,
            "record": record,
            "details": "SPF record is configured with a strict fail policy (-all).",
        }

    if "~all" in lower:
        return {
            "status": "VALID",
            "configured": True,
            "record": record,
            "details": "SPF record is configured with a softfail policy (~all).",
        }

    return {
        "status": "WARNING",
        "configured": True,
        "record": record,
        "details": "SPF record exists, but lacks a clear '-all' or '~all' enforcement mechanism.",
    }


def _evaluate_dmarc(domain: str) -> dict[str, Any]:
    """Check and evaluate the DMARC TXT record at `_dmarc.<domain>`."""
    qname = f"_dmarc.{domain}"
    records, error = _query_txt_records(qname)
    if error:
        return {
            "status": "ERROR",
            "configured": False,
            "record": None,
            "policy": None,
            "details": error,
        }

    dmarc_records = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        return {
            "status": "MISSING",
            "configured": False,
            "record": None,
            "policy": None,
            "details": f"No DMARC (v=DMARC1) record was found at {qname}.",
        }

    if len(dmarc_records) > 1:
        return {
            "status": "MISCONFIGURED",
            "configured": False,
            "record": " | ".join(dmarc_records),
            "policy": None,
            "details": "Multiple DMARC records found. Publish only one v=DMARC1 record.",
        }

    record = dmarc_records[0]
    policy_match = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", record, re.IGNORECASE)
    if not policy_match:
        return {
            "status": "MISCONFIGURED",
            "configured": False,
            "record": record,
            "policy": None,
            "details": "DMARC record is missing a valid 'p=' policy (none, quarantine, or reject).",
        }

    policy = policy_match.group(1).lower()
    if policy == "none":
        details = (
            "DMARC record is configured in monitoring mode (p=none). "
            "Reports are collected without blocking emails."
        )
    elif policy == "quarantine":
        details = "DMARC record is configured with 'p=quarantine' (suspicious emails go to spam)."
    else:
        details = "DMARC record is configured with 'p=reject' (strictest protection)."

    return {
        "status": "VALID",
        "configured": True,
        "record": record,
        "policy": policy,
        "details": details,
    }


def _evaluate_dkim(domain: str, selector: str | None) -> dict[str, Any]:
    """Check and evaluate the DKIM TXT record at `<selector>._domainkey.<domain>`."""
    if not selector:
        return {
            "status": "NOT_CHECKED",
            "configured": None,
            "selector": None,
            "record": None,
            "details": "No DKIM selector provided. Enter a selector (e.g., 'default' or 'google') to verify DKIM DNS.",
        }

    qname = f"{selector}._domainkey.{domain}"
    records, error = _query_txt_records(qname)
    if error:
        return {
            "status": "ERROR",
            "configured": False,
            "selector": selector,
            "record": None,
            "details": error,
        }

    dkim_records = [r for r in records if "p=" in r.lower() or "v=dkim1" in r.lower()]
    if not dkim_records:
        return {
            "status": "MISSING",
            "configured": False,
            "selector": selector,
            "record": None,
            "details": f"No DKIM public key TXT record found at {qname}.",
        }

    record = dkim_records[0]
    # An empty p= tag (e.g., "v=DKIM1; p=;") indicates a revoked DKIM key
    key_match = re.search(r"\bp\s*=\s*([A-Za-z0-9+/=]*)", record)
    if not key_match or not key_match.group(1):
        return {
            "status": "MISCONFIGURED",
            "configured": False,
            "selector": selector,
            "record": record,
            "details": f"DKIM record at {qname} has an empty public key (p=), meaning the key is revoked or incomplete.",
        }

    return {
        "status": "VALID",
        "configured": True,
        "selector": selector,
        "record": record,
        "details": f"DKIM public key record is published at {qname}.",
    }


def _build_dns_recommendations(
    domain: str,
    spf: dict[str, Any],
    dkim: dict[str, Any],
    dmarc: dict[str, Any],
) -> list[str]:
    """Generate actionable security recommendations based on live DNS check results."""
    recommendations: list[str] = []

    if spf["status"] == "MISSING":
        recommendations.append(
            f"Publish an SPF TXT record on {domain} (e.g., 'v=spf1 include:_spf.yourprovider.com ~all') to list authorized mail servers."
        )
    elif spf["status"] in ("MISCONFIGURED", "WARNING"):
        recommendations.append(
            f"Review and fix the SPF record on {domain}: ensure only one v=spf1 record exists and end it with '~all' or '-all' (never '+all')."
        )

    if dmarc["status"] == "MISSING":
        recommendations.append(
            f"Add a DMARC TXT record at _dmarc.{domain} starting with 'v=DMARC1; p=none; rua=mailto:dmarc-reports@{domain}' to monitor email traffic safely."
        )
    elif dmarc["status"] == "MISCONFIGURED":
        recommendations.append(
            f"Fix the DMARC record at _dmarc.{domain} so there is a single v=DMARC1 record with a valid p= policy."
        )
    elif dmarc["status"] == "VALID" and dmarc.get("policy") == "none":
        recommendations.append(
            f"Your DMARC policy on {domain} is currently 'p=none' (monitoring only). Once reports confirm legitimate senders pass, consider upgrading to 'p=quarantine' or 'p=reject'."
        )

    if dkim["status"] == "NOT_CHECKED":
        recommendations.append(
            "Enter your email provider's DKIM selector (such as 'default', 'selector1', or 'google') to verify your DKIM public key."
        )
    elif dkim["status"] in ("MISSING", "MISCONFIGURED"):
        recommendations.append(
            f"Publish a valid DKIM public key TXT record at {dkim['selector']}._domainkey.{domain} so receivers can verify message signatures."
        )

    if not recommendations:
        recommendations.append(
            f"All checked DNS records (SPF, DKIM, DMARC) for {domain} are present and properly formatted."
        )

    return recommendations


def check_domain_dns(domain: str, dkim_selector: str | None = None) -> dict[str, Any]:
    """
    Perform live DNS TXT checks for SPF, DMARC, and optional DKIM on `domain`.
    """
    clean_domain = validate_domain(domain)
    clean_selector = validate_selector(dkim_selector)

    spf = _evaluate_spf(clean_domain)
    dmarc = _evaluate_dmarc(clean_domain)
    dkim = _evaluate_dkim(clean_domain, clean_selector)
    recommendations = _build_dns_recommendations(clean_domain, spf, dkim, dmarc)

    return {
        "verification_scope": "live_dns_lookup",
        "domain": clean_domain,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "recommendations": recommendations,
    }


def get_sample_dns_templates() -> dict[str, Any]:
    """
    Return beginner-friendly sample DNS record templates (NOT live configurations).
    Uses a monitoring DMARC policy (p=none) as required.
    """
    return {
        "disclaimer": (
            "Sample Templates Only — These are example DNS records for learning and setup. "
            "They are NOT live DNS configurations for any domain."
        ),
        "spf": {
            "host": "@ (yourdomain.com)",
            "type": "TXT",
            "value": "v=spf1 ip4:203.0.113.10 include:_spf.example-mail.com ~all",
            "notes": "Lists authorized IP addresses and mail providers, and soft-fails (~all) unauthorized senders.",
        },
        "dkim": {
            "host": "default._domainkey.yourdomain.com",
            "type": "TXT",
            "value": "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...(sample-public-key)",
            "notes": "Publishes your DKIM public key under a selector ('default'). Never publish your private key.",
        },
        "dmarc": {
            "host": "_dmarc.yourdomain.com",
            "type": "TXT",
            "value": "v=DMARC1; p=none; rua=mailto:dmarc-reports@yourdomain.com; pct=100; adkim=r; aspf=r",
            "notes": "Starts in safe monitoring mode (p=none) so you receive aggregate reports without blocking legitimate mail.",
        },
        "dkim_key_instructions": [
            "Generate a 2048-bit RSA private/public key pair using OpenSSL or your mail provider's dashboard (e.g., `openssl genrsa -out dkim_private.pem 2048` and `openssl rsa -in dkim_private.pem -pubout -out dkim_public.pem`).",
            "Store the private key securely on your outbound mail server so it can sign outgoing emails.",
            "Copy the base64 public key string (without BEGIN/END lines or spaces) into a DNS TXT record at `<selector>._domainkey.yourdomain.com` with `v=DKIM1; k=rsa; p=<YOUR_PUBLIC_KEY>`.",
            "Use the DNS Record Checker above with your domain and selector to verify the public key is visible in DNS.",
        ],
    }
