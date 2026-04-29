"""HTTP Security Headers Check - audit response headers for security best practices."""

from collections import namedtuple
from urllib.parse import urlparse

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def run(target_url, session, verbose=False):
    """Check security headers of the target URL."""
    findings = []
    try:
        resp = session.get(target_url, timeout=15)
        headers = resp.headers
        headers_lower = {k.lower(): v for k, v in headers.items()}

        # Strict-Transport-Security
        hsts = headers_lower.get('strict-transport-security')
        if not hsts:
            findings.append(Finding(
                'MEDIUM', 'Missing HSTS Header',
                'HTTP Strict-Transport-Security header is not set. This allows downgrade attacks.',
                'Header absent',
                'Add Strict-Transport-Security: max-age=31536000; includeSubDomains'
            ))
        else:
            hsts_lower = hsts.lower()
            if 'max-age=0' in hsts_lower:
                findings.append(Finding(
                    'HIGH', 'HSTS max-age set to zero',
                    'HSTS is explicitly disabled with max-age=0, leaving the site vulnerable to downgrade attacks.',
                    f'Strict-Transport-Security: {hsts}',
                    'Set a positive max-age (e.g., max-age=31536000)'
                ))
            elif 'max-age' not in hsts_lower:
                findings.append(Finding(
                    'HIGH', 'HSTS missing max-age directive',
                    'HSTS header is present but missing the required max-age directive.',
                    f'Strict-Transport-Security: {hsts}',
                    'Add max-age=31536000 to the HSTS header'
                ))
            else:
                findings.append(Finding(
                    'INFO', 'HSTS Header Present',
                    'HTTP Strict-Transport-Security header is configured.',
                    f'Strict-Transport-Security: {hsts}',
                    'Ensure max-age is at least 31536000 (1 year) and includeSubDomains is set'
                ))

        # Content-Security-Policy
        csp = headers_lower.get('content-security-policy')
        if not csp:
            findings.append(Finding(
                'HIGH', 'Missing Content-Security-Policy',
                'CSP header is not set, increasing risk of XSS and data injection attacks.',
                'Header absent',
                'Implement a Content-Security-Policy header. Start with: default-src \'self\''
            ))
        else:
            issues = []
            if "'unsafe-inline'" in csp.lower():
                issues.append("uses 'unsafe-inline' which weakens XSS protection")
            if "'unsafe-eval'" in csp.lower():
                issues.append("uses 'unsafe-eval' which allows arbitrary code execution")
            if issues:
                findings.append(Finding(
                    'MEDIUM', 'CSP Contains Unsafe Directives',
                    f"Content-Security-Policy {'; '.join(issues)}.",
                    f'Content-Security-Policy: {csp}',
                    'Avoid unsafe-inline and unsafe-eval. Use nonces or hashes for inline scripts.'
                ))
            else:
                findings.append(Finding(
                    'INFO', 'Content-Security-Policy Present',
                    'CSP header is configured.',
                    f'Content-Security-Policy: {csp[:200]}',
                    'Review CSP periodically to ensure it covers all resources'
                ))

        # X-Content-Type-Options
        xcto = headers_lower.get('x-content-type-options')
        if not xcto:
            findings.append(Finding(
                'LOW', 'Missing X-Content-Type-Options',
                'Browser may MIME-sniff responses, leading to content-type confusion attacks.',
                'Header absent',
                'Add X-Content-Type-Options: nosniff'
            ))
        elif xcto.lower() != 'nosniff':
            findings.append(Finding(
                'LOW', 'X-Content-Type-Options Misconfigured',
                f'Header value is "{xcto}" instead of "nosniff".',
                f'X-Content-Type-Options: {xcto}',
                'Set X-Content-Type-Options: nosniff'
            ))

        # X-Frame-Options
        xfo = headers_lower.get('x-frame-options')
        if not xfo:
            findings.append(Finding(
                'MEDIUM', 'Missing X-Frame-Options',
                'Page can be embedded in frames, making it vulnerable to clickjacking.',
                'Header absent',
                'Add X-Frame-Options: DENY or SAMEORIGIN'
            ))
        elif xfo.upper() not in ('DENY', 'SAMEORIGIN'):
            findings.append(Finding(
                'LOW', 'X-Frame-Options Misconfigured',
                f'Value "{xfo}" does not provide adequate clickjacking protection.',
                f'X-Frame-Options: {xfo}',
                'Use X-Frame-Options: DENY (preferred) or SAMEORIGIN'
            ))

        # X-XSS-Protection
        xss_prot = headers_lower.get('x-xss-protection')
        if not xss_prot:
            findings.append(Finding(
                'INFO', 'X-XSS-Protection Not Set',
                'Modern browsers rely on CSP instead. This header is deprecated but can still provide legacy protection.',
                'Header absent',
                'Consider adding X-XSS-Protection: 1; mode=block for legacy browser support'
            ))
        elif '1; mode=block' not in xss_prot.lower() and '1' not in xss_prot:
            findings.append(Finding(
                'LOW', 'X-XSS-Protection Disabled',
                f'X-XSS-Protection is set to "{xss_prot}", which may disable the filter.',
                f'X-XSS-Protection: {xss_prot}',
                'Set X-XSS-Protection: 1; mode=block or remove the header'
            ))

        # Referrer-Policy
        rp = headers_lower.get('referrer-policy')
        if not rp:
            findings.append(Finding(
                'LOW', 'Missing Referrer-Policy',
                'Referrer information may leak in cross-origin requests.',
                'Header absent',
                'Add Referrer-Policy: strict-origin-when-cross-origin or same-origin'
            ))

        # Permissions-Policy
        pp = headers_lower.get('permissions-policy')
        if not pp:
            findings.append(Finding(
                'LOW', 'Missing Permissions-Policy',
                'Browser features are not restricted, potentially allowing access to sensitive APIs.',
                'Header absent',
                'Add Permissions-Policy header to restrict feature access (e.g., geolocation=(), camera=())'
            ))

        # Cache-Control for non-sensitive pages (just report)
        cc = headers_lower.get('cache-control')
        if not cc:
            findings.append(Finding(
                'INFO', 'Missing Cache-Control Header',
                'Caching behavior is not explicitly defined.',
                'Header absent',
                'Add Cache-Control header to control caching behavior'
            ))

    except Exception as e:
        findings.append(Finding(
            'INFO', 'Headers Check Error',
            f'Could not complete headers check: {str(e)}',
            str(e),
            'Verify the target is reachable and returns HTTP responses'
        ))

    return findings


def check_headers(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    import requests
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
    return run(url, session, verbose=False)
