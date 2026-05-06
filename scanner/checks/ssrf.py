"""SSRF Check - detect potential Server-Side Request Forgery vectors."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from scanner.models import Finding, create_session

# SSRF test payloads targeting internal services
SSRF_PAYLOADS = [
    'http://127.0.0.1:80',
    'http://127.0.0.1:443',
    'http://127.0.0.1:8080',
    'http://localhost:80',
    'http://localhost:8080',
    'http://169.254.169.254/latest/meta-data/',  # AWS metadata
    'http://metadata.google.internal/',             # GCP metadata
]

# Indicators that the server fetched our URL
SSRF_INDICATORS = [
    'meta-data',
    'dynamic-instance-identifier',
    'localhost',
    'It works',
    'Apache Tomcat',
]


def run(url, session, verbose=False):
    """Test URL parameters for SSRF vulnerabilities."""
    findings = []

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return findings

    tested_params = set()
    for param, values in params.items():
        for payload in SSRF_PAYLOADS:
            if param in tested_params:
                break
            try:
                test_params = params.copy()
                test_params[param] = [payload]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                r = session.get(test_url, timeout=15, allow_redirects=False)

                # Check for cloud metadata or internal service responses
                body_lower = r.text.lower()
                if any(indicator.lower() in body_lower for indicator in SSRF_INDICATORS):
                    findings.append(Finding(
                        'HIGH',
                        f'Possible SSRF in parameter "{param}"',
                        f'The parameter "{param}" may be vulnerable to SSRF. '
                        f'The response contained indicators of an internal service.',
                        f'Payload: {payload}\nURL: {test_url}\nStatus: {r.status_code}',
                        'Validate and whitelist allowed URLs. Block requests to private IP ranges.'
                    ))
                    tested_params.add(param)
                    break

                # Check for unusual status codes from internal targets
                if r.status_code in (200, 201, 202) and '127.0.0.1' in payload:
                    findings.append(Finding(
                        'MEDIUM',
                        f'Potential SSRF via parameter "{param}"',
                        f'The parameter "{param}" returned HTTP {r.status_code} when targeting '
                        f'a localhost URL, suggesting the server may be making requests.',
                        f'Payload: {payload}\nURL: {test_url}\nStatus: {r.status_code}',
                        'Investigate whether this parameter is used in server-side requests.'
                    ))
                    tested_params.add(param)
                    break

            except requests.RequestException:
                continue

    return findings


def check_ssrf(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
