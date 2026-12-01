# Secure Email Authentication Gateway

A beginner-friendly cybersecurity web application built with **Python** and **FastAPI** to inspect email authentication headers and verify live DNS records for **SPF**, **DKIM**, and **DMARC**.

## Features

- **Educational Dashboard**: Explains SPF, DKIM, and DMARC in plain language.
- **Email Header Analyzer**: Paste raw email headers (or load safe sample headers) to extract `SPF`, `DKIM`, and `DMARC` results (`PASS`, `FAIL`, or `NONE`), inspect `From` / `Return-Path` / `DKIM-Signature` metadata, and read a clear authentication summary.
- **Trust & Verification Distinction**: Clearly separates **parsed header claims** (extracted from `Authentication-Results` or `Received-SPF`, which are self-reported by the header text) from **live DNS lookups**.
- **Live DNS Record Checker**: Queries real public DNS TXT records for any domain's SPF and DMARC records, plus DKIM records when a selector is provided.
- **Security Recommendations**: Provides actionable suggestions when SPF, DKIM, or DMARC records are missing or misconfigured.
- **Sample DNS Templates**: Includes starter SPF, DKIM, and monitoring-mode DMARC (`p=none`) templates along with DKIM key generation steps. *(Sample templates are for learning only and are not live DNS configurations.)*

## Project Structure

```text
Email Authentication Gateway/
├── main.py                 # FastAPI app and API endpoints
├── analyzer.py             # Email header parsing and SPF/DKIM/DMARC extraction
├── dns_checker.py          # Live DNS TXT lookup and validation using dnspython
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── templates/
│   └── index.html          # Responsive dark-blue & white dashboard UI
├── static/
│   ├── styles.css          # Cybersecurity dashboard styling
│   └── app.js              # Client-side API calls and UI rendering
└── tests/
    └── test_gateway.py     # Automated test suite (14 test functions / 18 test cases)
```

## Installation

1. Open the project folder in **VS Code**.
2. Open the VS Code integrated terminal (`Ctrl + ~` or **Terminal → New Terminal**).
3. *(Optional but recommended)* Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
4. Install the required packages:
   ```powershell
   pip install -r requirements.txt
   ```

## Running the Application in VS Code

1. In the VS Code terminal, start the FastAPI server with Uvicorn:
   ```powershell
   python -m uvicorn main:app --reload
   ```
2. Open your browser and visit:
   ```text
   http://127.0.0.1:8000
   ```

## Running the Tests

Run the automated test suite using `pytest`:

```powershell
python -m pytest -v
```

## Sample DNS Record Templates (Not Live Configurations)

- **SPF (`@` TXT)**:
  `v=spf1 ip4:203.0.113.10 include:_spf.example-mail.com ~all`
- **DKIM (`default._domainkey` TXT)**:
  `v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...(sample-public-key)`
- **DMARC (`_dmarc` TXT, monitoring mode)**:
  `v=DMARC1; p=none; rua=mailto:dmarc-reports@yourdomain.com; pct=100; adkim=r; aspf=r`

### Generating DKIM Keys

1. Generate a 2048-bit RSA key pair:
   ```bash
   openssl genrsa -out dkim_private.pem 2048
   openssl rsa -in dkim_private.pem -pubout -out dkim_public.pem
   ```
2. Keep `dkim_private.pem` secret on your outbound mail server.
3. Publish the base64 public key from `dkim_public.pem` as a DNS TXT record at `<selector>._domainkey.yourdomain.com`.
