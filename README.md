# VulnScanner

A Python-based web application security scanner for penetration testing and vulnerability assessment. Designed for security professionals, system auditors, and cybersecurity experts.

## Features

Runs 10 security checks against any web target:

| Check | Description |
|-------|-------------|
| **HTTP Headers** | Audits security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy, Cache-Control |
| **SSL/TLS** | Certificate expiry date, issuer, subject, TLS protocol support, HSTS preload readiness |
| **Common Paths** | Discovers exposed sensitive files: .env, .git, backups, admin panels, config files. Supports `--base-path` for subdirectory scanning |
| **SQL Injection** | Tests URL parameters with common SQL injection payloads (OR 1=1, UNION SELECT, etc.) |
| **XSS** | Tests URL parameters for reflected cross-site scripting vulnerabilities |
| **CORS** | Checks for CORS misconfigurations: wildcard origins, origin reflection, credentialed requests |
| **Cookies** | Validates Secure, HttpOnly, and SameSite flags on all cookies |
| **Info Disclosure** | Detects server version leaks, email addresses in source, sensitive HTML comments, directory listing |
| **Forms** | Analyzes forms for CSRF protection, file upload fields, HTTP submission, autocomplete settings |
| **Risk Scoring** | Findings rated Critical, High, Medium, Low, or Info with actionable recommendations |

## Installation

```bash
# Clone or copy the project, then:
cd vulnscanner
pip install -r requirements.txt
```

## Usage

```bash
# Basic scan
python vulnscanner.py https://example.com

# Generate HTML report
python vulnscanner.py https://example.com -o report.html

# Verbose output (show findings in real-time)
python vulnscanner.py https://example.com -v

# Custom timeout
python vulnscanner.py https://example.com --timeout 30

# Skip certain checks
python vulnscanner.py https://example.com --skip-ssl --skip-paths

# Scan a site in a subdirectory (paths probed relative to the subdirectory)
python vulnscanner.py https://example.org/siteInSub

# Also probe domain root paths for server-level misconfigurations
python vulnscanner.py https://example.org/siteInSub --base-path root
```

### Base Path Flag

The `--base-path` flag controls where the Common Paths check probes for sensitive files:

- **`target`** (default) - Paths probed relative to the given URL
  - `https://example.org/siteInSub` probes `/siteInSub/.env`, `/siteInSub/admin/`
  - `https://example.com` probes `/.env`, `/admin/`

- **`root`** - Always probes from the domain root, ignoring the URL path
  - `https://example.org/siteInSub --base-path root` probes `/.env`, `/admin/`

### Exit Codes

- `0` - No findings or only informational findings
- `1` - High severity findings detected
- `2` - Critical severity findings detected

## Report Output

When using `-o report.html`, generates a professional dark-themed HTML report with:

- Executive summary with risk score
- Table of contents
- Findings grouped by severity with color-coded badges
- Detailed evidence for each finding (HTTP request/response data)
- Actionable remediation recommendations
- Timestamp and target information

## Architecture

```
vulnscanner/
├── vulnscanner.py          # CLI entry point
├── requirements.txt        # Python dependencies
└── scanner/
    ├── __init__.py
    ├── report.py           # HTML report generator
    └── checks/
        ├── __init__.py
        ├── headers.py
        ├── ssl.py
        ├── common_paths.py
        ├── sqli.py
        ├── xss.py
        ├── cors.py
        ├── cookies.py
        ├── info_disclosure.py
        └── forms.py
```

Each check module is self-contained and returns a list of `Finding` namedtuples with severity, title, description, evidence, and recommendation.

## Dependencies

- `requests` - HTTP client
- `beautifulsoup4` + `lxml` - HTML parsing
- `cryptography` - SSL certificate parsing
- `colorama` - Colored terminal output
- `tqdm` - Progress bars
- `dnspython` - DNS resolution

## Legal

Only use against targets you own or have explicit written permission to test. Unauthorized security testing may be illegal.
