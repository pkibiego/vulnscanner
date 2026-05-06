"""SQL Injection Check - test URL parameters with SQL injection payloads."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from scanner.models import Finding, create_session


def run(url, session, verbose=False):
    """Test URL query parameters for SQL injection vulnerabilities."""
    findings = []

    payloads = [
        "' OR 1=1 --",
        "' OR '1'='1",
        "admin'--",
        '" OR 1=1 --',
        "' UNION SELECT NULL--",
        "1' ORDER BY 1--",
        "' UNION SELECT 1,2,3--",
        "'; DROP TABLE users--",
        "' AND 1=1--",
        "' AND 1=2--",
    ]

    error_indicators = [
        'sql', 'mysql', 'syntax error', 'unclosed quotation mark',
        'odbc', 'driver', 'ora-', 'postgresql', 'sqlite',
        'warning: mysql', 'microsoft ole db', 'mysql_fetch',
        'pg_', 'unknown column', 'where clause', 'db2',
    ]

    # Test URL parameters
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    for param, values in params.items():
        for payload in payloads:
            try:
                test_params = params.copy()
                test_params[param] = [payload]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))
                r = session.get(test_url, timeout=15)
                body = r.text.lower()
                if any(indicator in body for indicator in error_indicators):
                    findings.append(Finding(
                        'HIGH',
                        f'Possible SQL Injection in parameter "{param}"',
                        f'The parameter "{param}" may be vulnerable to SQL injection. '
                        f'The server returned an error message containing SQL-related keywords.',
                        f'Payload: {payload}\nURL: {test_url}',
                        'Use parameterized queries or prepared statements. Validate and sanitize all inputs.'
                    ))
                    break
            except requests.RequestException:
                continue

    # Test URL path injection
    for payload in ["'", '"', "';"]:
        try:
            test_url = url.rstrip('/') + payload
            r = session.get(test_url, timeout=15)
            if any(indicator in r.text.lower() for indicator in error_indicators):
                findings.append(Finding(
                    'HIGH',
                    'Possible SQL Injection in URL path',
                    'The URL path may be vulnerable to SQL injection.',
                    f'Payload: {payload}\nURL: {test_url}',
                    'Use parameterized queries or prepared statements.'
                ))
                break
        except requests.RequestException:
            continue

    return findings


def check_sqli(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
