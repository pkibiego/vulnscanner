"""Cookie Security Check - audit cookies for security flags and attributes."""

from collections import namedtuple

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def check_cookies(url, timeout=15):
    """Check cookies set by the target for security attributes."""
    findings = []
    import requests
    from datetime import datetime, timezone

    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})

    try:
        r = session.get(url, timeout=timeout)

        if not session.cookies:
            findings.append(Finding(
                'INFO',
                'No cookies set',
                'The server did not set any cookies during the request.',
                'No Set-Cookie headers found',
                'No action needed if the application does not require cookies.'
            ))
            return findings

        findings.append(Finding(
            'INFO',
            f'{len(session.cookies)} cookie(s) set',
            f'The server set {len(session.cookies)} cookie(s) during the request.',
            f'Cookies: {", ".join(c.name for c in session.cookies)}',
            'Review each cookie for proper security attributes.'
        ))

        for cookie in session.cookies:
            name = cookie.name

            # Check Secure flag
            if not cookie.secure:
                findings.append(Finding(
                    'MEDIUM',
                    f'Cookie "{name}" missing Secure flag',
                    'Cookie can be transmitted over unencrypted HTTP connections, '
                    'making it susceptible to network sniffing.',
                    f'Cookie: {name}={cookie.value}',
                    'Set the Secure flag on all cookies.'
                ))

            # Check HttpOnly flag
            if not cookie.has_nonstandard_attr('HttpOnly'):
                findings.append(Finding(
                    'MEDIUM',
                    f'Cookie "{name}" missing HttpOnly flag',
                    'Cookie can be accessed by JavaScript, making it vulnerable to XSS attacks '
                    'that aim to steal session tokens.',
                    f'Cookie: {name}={cookie.value}',
                    'Set the HttpOnly flag on all cookies that do not need JavaScript access.'
                ))

            # Check SameSite
            samesite = cookie.get_nonstandard_attr('SameSite', '').lower()
            if samesite == 'none':
                findings.append(Finding(
                    'LOW',
                    f'Cookie "{name}" has SameSite=None',
                    'Cookie will be sent on cross-site requests, increasing CSRF risk.',
                    f'SameSite: None',
                    'Consider using SameSite=Lax or SameSite=Strict for better CSRF protection.'
                ))
            elif not samesite:
                findings.append(Finding(
                    'INFO',
                    f'Cookie "{name}" missing SameSite attribute',
                    'Browser default SameSite behavior applies (Lax in modern browsers).',
                    f'Cookie: {name}',
                    'Explicitly set SameSite attribute for clarity (Lax or Strict).'
                ))

            # Check domain scope
            domain = cookie.domain
            if domain and domain.startswith('.'):
                findings.append(Finding(
                    'LOW',
                    f'Cookie "{name}" set on wildcard domain {domain}',
                    'Cookie is accessible to all subdomains, expanding the attack surface.',
                    f'Domain: {domain}',
                    'Use a specific domain instead of wildcard if possible.'
                ))

            # Check path scope
            path = cookie.path
            if path and path == '/':
                findings.append(Finding(
                    'INFO',
                    f'Cookie "{name}" accessible on all paths (/)',
                    'Cookie is sent with every request to the domain.',
                    f'Path: {path}',
                    'Restrict cookie path to the minimum necessary scope.'
                ))

    except Exception as e:
        findings.append(Finding(
            'INFO',
            'Cookie check error',
            f'Could not complete cookie check: {str(e)}',
            str(e),
            'Ensure the target is reachable.'
        ))

    return findings
