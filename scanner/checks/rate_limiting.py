"""Rate Limiting Check - assess if endpoints enforce rate limits."""

import time
import requests
from scanner.models import Finding, create_session

# Common endpoints where rate limiting is expected
LOGIN_PATHS = [
    '/login',
    '/admin/login',
    '/wp-login.php',
    '/api/login',
    '/signin',
    '/auth',
    '/api/auth',
    '/oauth/token',
]

# Sensitive endpoints that should be rate-limited
SENSITIVE_PATHS = [
    '/api/',
    '/graphql',
    '/admin/',
    '/register',
    '/signup',
    '/password-reset',
    '/api/v1/',
    '/2fa',
    '/otp',
    '/verify',
]

REQUESTS_TO_SEND = 15  # Number of rapid requests to send
STATUS_RATE_LIMITED = [429, 503]  # Common rate-limit status codes


def run(url, session, verbose=False):
    """Test endpoints for rate limiting."""
    findings = []
    from urllib.parse import urlparse, urljoin

    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    # Collect candidate endpoints to test
    endpoints_to_test = [url]  # Always test the main URL

    # Add login paths
    for path in LOGIN_PATHS:
        endpoints_to_test.append(base + path)

    # Add sensitive paths
    for path in SENSITIVE_PATHS:
        endpoints_to_test.append(base + path)

    tested = set()
    for endpoint in endpoints_to_test:
        if endpoint in tested:
            continue
        tested.add(endpoint)

        try:
            statuses = []
            times = []
            rate_limited = False

            for i in range(REQUESTS_TO_SEND):
                start = time.time()
                r = session.get(endpoint, timeout=15)
                elapsed = time.time() - start
                statuses.append(r.status_code)
                times.append(elapsed)

                if r.status_code in STATUS_RATE_LIMITED:
                    rate_limited = True
                    findings.append(Finding(
                        'INFO',
                        f'Rate limiting active on {endpoint} (HTTP {r.status_code})',
                        f'The endpoint returns HTTP {r.status_code} after '
                        f'{i + 1} rapid requests, indicating rate limiting is active.',
                        f'URL: {endpoint}\nBlocked after: {i + 1} requests\nStatus: {r.status_code}',
                        'Rate limiting is properly configured. Monitor for tuning.'
                    ))
                    break

                # Respect Retry-After header (if present, rate limiting likely active)
                if 'Retry-After' in r.headers:
                    rate_limited = True
                    findings.append(Finding(
                        'INFO',
                        f'Rate limiting detected via Retry-After on {endpoint}',
                        'The response includes a Retry-After header.',
                        f'URL: {endpoint}\nRetry-After: {r.headers["Retry-After"]}',
                        'Rate limiting is configured.'
                    ))
                    break

            if not rate_limited:
                # All requests succeeded - might lack rate limiting
                # Only flag as finding if it's a sensitive endpoint
                is_sensitive = any(p in endpoint.lower() for p in ['login', 'auth', 'admin', 'register', 'password'])
                if is_sensitive:
                    findings.append(Finding(
                        'MEDIUM',
                        f'No rate limiting detected on {endpoint}',
                        f'The endpoint accepted {REQUESTS_TO_SEND} rapid requests without rate limiting. '
                        f'This enables brute-force and credential-stuffing attacks.',
                        f'URL: {endpoint}\nConsecutive requests: {REQUESTS_TO_SEND}\n'
                        f'Status codes: {set(statuses)}',
                        'Implement rate limiting on authentication and sensitive endpoints.'
                    ))
                    break  # One finding is enough

        except requests.RequestException:
            continue

    return findings


def check_rate_limiting(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
