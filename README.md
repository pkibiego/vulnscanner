# VulnScanner

A Python-based web application security scanner for penetration testing and vulnerability assessment. Designed for security professionals, system auditors, and cybersecurity experts.

## Features

Runs **20 security checks** against any web target:

### Security Headers & Configuration
| Check | Description |
|-------|-------------|
| **HTTP Headers** | Audits security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy, Cache-Control |
| **SSL/TLS** | Certificate expiry date, issuer, subject, TLS protocol support, HSTS preload readiness |
| **CORS** | Checks for CORS misconfigurations: wildcard origins, origin reflection, credentialed requests |
| **HTTP Method Tampering** | Probes PUT, DELETE, PATCH, TRACE, CONNECT; checks OPTIONS Allow header |

### Authentication & Session Management
| Check | Description |
|-------|-------------|
| **Cookies** | Validates Secure, HttpOnly, and SameSite flags on all cookies |
| **JWT Analysis** | Detects JWT tokens in headers/cookies/body; checks alg:none, weak claims, missing expiry |
| **Rate Limiting** | Sends repeated requests to auth/login endpoints to verify rate limiting is enforced |

### Information Disclosure
| Check | Description |
|-------|-------------|
| **Info Disclosure** | Detects server version leaks, email addresses in source, sensitive HTML comments, directory listing, stack traces, internal IPs |
| **Common Paths** | Discovers exposed sensitive files: .env, .git, backups, admin panels, config files. Supports `--base-path` flag |

### Input Validation & Injection
| Check | Description |
|-------|-------------|
| **SQL Injection** | Tests URL parameters with common SQL injection payloads (OR 1=1, UNION SELECT, etc.) |
| **XSS** | Tests URL parameters for reflected cross-site scripting vulnerabilities |
| **Open Redirect** | Tests URL parameters for unvalidated redirects to external domains |
| **LFI/RFI** | Tests for local/remote file inclusion via path traversal and URL injection |
| **Command Injection** | Tests for OS command injection using sleep-based and error-based detection |
| **SSTI** | Tests for server-side template injection across Jinja2, Twig, FreeMarker, ERB, and more |
| **SSRF** | Tests parameters with internal IP and cloud metadata payloads (AWS/GCP) |
| **XXE** | Tests XML endpoints for external entity processing vulnerabilities |

### Forms & Application Logic
| Check | Description |
|-------|-------------|
| **Forms** | Analyzes forms for CSRF protection, file upload fields, HTTP submission, autocomplete settings |
| **GraphQL Introspection** | Detects exposed GraphQL introspection endpoints revealing the full API schema |
| **Cache Poisoning** | Detects CDN/proxy caching headers, stale cached content, and cache key injection |

### Risk Scoring
- Findings rated **Critical**, **High**, **Medium**, **Low**, or **Info** with actionable recommendations
- Overall risk score (0–100) based on finding severity distribution

## Installation

```bash
# Clone or copy the project, then:
cd vulnscanner
pip install -r requirements.txt
```

### Docker

```bash
# Build the image
docker build -t vulnscanner .

# Run a scan
docker run --rm vulnscanner https://example.com -o report.html

# Save output locally
docker run --rm -v $(pwd):/app vulnscanner https://example.com -o /app/report.html
```

## Usage

```bash
# Basic scan
python vulnscanner.py https://example.com

# Generate HTML report
python vulnscanner.py https://example.com -o report.html

# JSON output (machine-readable)
python vulnscanner.py https://example.com -o results.json --format json

# Verbose output (show findings in real-time)
python vulnscanner.py https://example.com -v

# Concurrent scanning (default: 4 workers)
python vulnscanner.py https://example.com --workers 8

# Sequential scan with delay between checks
python vulnscanner.py https://example.com --workers 1 --delay 1

# Custom timeout
python vulnscanner.py https://example.com --timeout 30

# Skip certain checks
python vulnscanner.py https://example.com --skip-ssl --skip-paths

# Scan a site in a subdirectory (paths probed relative to the subdirectory)
python vulnscanner.py https://example.org/siteInSub

# Also probe domain root paths for server-level misconfigurations
python vulnscanner.py https://example.org/siteInSub --base-path root
```

## Command-Line Options

| Flag | Default | Description |
|------|---------|-------------|
| `url` | (required) | Target URL (e.g. `https://example.com`) |
| `-o, --output` | — | Output report file path |
| `--format` | `html` | Output format: `html` or `json` |
| `--delay` | `0` | Delay in seconds between sequential checks |
| `--workers` | `4` | Number of concurrent check workers (set to `1` for sequential) |
| `-v, --verbose` | — | Print findings in real-time during scan |
| `--timeout` | `15` | Request timeout in seconds |
| `--skip-ssl` | — | Skip SSL/TLS checks |
| `--skip-paths` | — | Skip path discovery checks |
| `--base-path` | `target` | Path probing mode: `target` (relative to URL) or `root` (domain root) |

### Base Path Flag

The `--base-path` flag controls where the Common Paths check probes for sensitive files:

- **`target`** (default) — Paths probed relative to the given URL
  - `https://example.org/siteInSub` probes `/siteInSub/.env`, `/siteInSub/admin/`
  - `https://example.com` probes `/.env`, `/admin/`

- **`root`** — Always probes from the domain root, ignoring the URL path
  - `https://example.org/siteInSub --base-path root` probes `/.env`, `/admin/`

### Exit Codes

- `0` — No findings or only informational findings
- `1` — High severity findings detected
- `2` — Critical severity findings detected

## Report Output

When using `--format html` (default) with `-o report.html`, generates a professional dark-themed HTML report with:

- **Executive summary** with risk score (0–100)
- **Severity distribution** with visual bar charts
- **Findings by category** — grouped into Server Configuration, Access Control, Authentication & Session Management, Information Disclosure, Input Validation, and File Exposure
- **Table of contents** with links to each finding
- **Color-coded severity badges** (Critical, High, Medium, Low, Info)
- **Detailed evidence** for each finding (HTTP request/response data)
- **Actionable remediation recommendations**
- Timestamp and target information

### JSON Output

When using `--format json`, the output is a structured JSON file:

```json
{
  "target": "https://example.com",
  "scan_time": "2026-05-06 12:00:00",
  "total_findings": 5,
  "findings": [
    {
      "severity": "HIGH",
      "title": "Missing HSTS Header",
      "description": "...",
      "evidence": "...",
      "recommendation": "..."
    }
  ]
}
```

## Architecture

```
vulnscanner/
├── vulnscanner.py              # CLI entry point
├── requirements.txt            # Python dependencies
├── Dockerfile                  # Container build
├── setup.cfg                   # pytest/coverage config
└── scanner/
    ├── __init__.py
    ├── models.py               # Shared Finding type & session factory
    ├── report.py               # HTML report generator
    └── checks/
        ├── __init__.py
        ├── headers.py          # HTTP security headers
        ├── ssl.py              # SSL/TLS certificate & protocol
        ├── common_paths.py     # Sensitive file/directory discovery
        ├── sqli.py             # SQL injection
        ├── xss.py              # Cross-site scripting
        ├── cors.py             # CORS misconfiguration
        ├── cookies.py          # Cookie security flags
        ├── info_disclosure.py  # Information leakage
        ├── forms.py            # Form security analysis
        ├── open_redirect.py    # Open redirect detection
        ├── lfi_rfi.py          # File inclusion
        ├── command_injection.py# OS command injection
        ├── method_tampering.py # HTTP verb tampering
        ├── graphql.py          # GraphQL introspection
        ├── jwt.py              # JWT token analysis
        ├── ssrf.py             # Server-side request forgery
        ├── xxe.py              # XML external entities
        ├── ssti.py             # Server-side template injection
        ├── cache_poisoning.py  # Web cache poisoning
        └── rate_limiting.py    # Rate limiting assessment
```

Each check module is self-contained and exposes two entry points:
- **`run(url, session, verbose=False)`** — accepts a shared requests Session
- **`check_*(url, timeout=15)`** — standalone wrapper that creates its own session

## Testing

```bash
# Install test dependencies
pip install pytest pytest-cov

# Run all tests
pytest

# Run with coverage
pytest --cov=scanner --cov-report=term

# Run specific test file
pytest tests/test_headers.py -v
```

Tests use mocked HTTP responses via `unittest.mock` — no network access required. 31 unit tests cover the shared models, all check modules, and the report generator.

## Dependencies

- `requests` — HTTP client
- `beautifulsoup4` + `lxml` — HTML parsing
- `cryptography` — SSL certificate parsing
- `colorama` — Colored terminal output
- `tqdm` — Progress bars
- `dnspython` — DNS resolution
- `pytest` / `pytest-cov` — Testing (optional, dev only)

## Legal

Only use against targets you own or have explicit written permission to test. Unauthorized security testing may be illegal.
