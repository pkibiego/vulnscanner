"""Open Redirect Check - test URL parameters for unvalidated redirects."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from scanner.models import Finding, create_session

# Redirect test payloads — a diverse set of schemes and patterns
REDIRECT_PAYLOADS = [
    'https://evil.com',
    '//evil.com',
    '//evil.com/',
    'https://evil.com/redirect',
    '//evil.com/redirect',
    '/\\\\./evil.com',
]

# Suspicious redirect targets that should never be followed
SUSPICIOUS_REDIRECT_INDICATORS = [
    'evil.com',
    'attacker',
    'malicious',
]


def run(url, session, verbose=False):
    """Test URL parameters for open redirect vulnerabilities."""
    findings = []

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return findings

    tested_params = set()
    for param, values in params.items():
        for payload in REDIRECT_PAYLOADS:
            if param in tested_params:
                break
            try:
                test_params = params.copy()
                test_params[param] = [payload]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                r = session.get(test_url, timeout=15, allow_redirects=False)

                # Check 3xx redirect to our payload domain
                if r.status_code in (301, 302, 303, 307, 308):
                    location = r.headers.get('Location', '')
                    if any(indicator in location.lower() for indicator in SUSPICIOUS_REDIRECT_INDICATORS):
                        findings.append(Finding(
                            'HIGH',
                            f'Open Redirect in parameter "{param}"',
                            f'The parameter "{param}" redirects to an external domain without '
                            f'validation, enabling phishing attacks.',
                            f'Payload: {payload}\nRedirects to: {location}',
                            'Validate and whitelist redirect targets. Avoid user-controlled redirects.'
                        ))
                        tested_params.add(param)
                        break

                    # Meta refresh redirect check
                    if payload in r.text or payload.lower() in r.text.lower():
                        meta_refresh = False
                        body_lower = r.text.lower()
                        if 'meta' in body_lower and 'refresh' in body_lower and 'url=' in body_lower:
                            meta_refresh = True
                        if meta_refresh:
                            findings.append(Finding(
                                'MEDIUM',
                                f'Meta-refresh redirect in parameter "{param}"',
                                f'The parameter "{param}" reflects into a meta-refresh tag, '
                                f'which can be used for open redirect.',
                                f'Payload: {payload}\nURL: {test_url}',
                                'Avoid using user input in meta-refresh URLs.'
                            ))
                            tested_params.add(param)
                            break

            except requests.RequestException:
                continue

    return findings


def check_open_redirect(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
