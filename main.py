"""
Main FastAPI application for the Secure Email Authentication Gateway.

Provides the web dashboard and JSON API endpoints for:
1. Analyzing raw email headers (SPF, DKIM, DMARC extraction).
2. Checking live DNS records for SPF, DMARC, and optional DKIM selectors.
3. Serving beginner-friendly sample DNS configuration templates.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from analyzer import analyze_email_headers
from dns_checker import check_domain_dns, get_sample_dns_templates


BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="Secure Email Authentication Gateway",
    description="Beginner-friendly cybersecurity dashboard for SPF, DKIM, and DMARC analysis.",
    version="1.0.0",
)

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


class HeaderAnalyzeRequest(BaseModel):
    raw_headers: str = Field(..., description="Raw email headers pasted by the user.")


class DnsCheckRequest(BaseModel):
    domain: str = Field(..., description="Domain name to check (e.g., example.com).")
    dkim_selector: Optional[str] = Field(
        default=None,
        description="Optional DKIM selector (e.g., default, selector1).",
    )


@app.get("/", response_class=HTMLResponse)
async def home(request: Request) -> HTMLResponse:
    """Render the main Secure Email Authentication Gateway dashboard."""
    dns_templates = get_sample_dns_templates()
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"dns_templates": dns_templates},
    )


@app.post("/api/analyze")
async def analyze_headers_endpoint(payload: HeaderAnalyzeRequest) -> dict:
    """Analyze pasted raw email headers and return SPF, DKIM, and DMARC status."""
    try:
        return analyze_email_headers(payload.raw_headers)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/dns-check")
async def dns_check_endpoint(payload: DnsCheckRequest) -> dict:
    """Perform live DNS TXT lookups for SPF, DMARC, and optional DKIM."""
    try:
        return check_domain_dns(payload.domain, payload.dkim_selector)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/templates")
async def templates_endpoint() -> dict:
    """Return sample SPF, DKIM, and DMARC DNS configuration templates."""
    return get_sample_dns_templates()


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Simple health check endpoint."""
    return {"status": "ok"}
