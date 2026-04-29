"""CORS Check - test for insecure Cross-Origin Resource Sharing configuration."""

from collections import namedtuple

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def check_cors(url, timeout=15):
    """Test CORS configuration for insecure policies."""
    findings = []
    import requests
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', 'Origin': 'https://evil.com'})

    try:
        r = session.get(url, timeout=timeout)
        acao = r.headers.get('Access-Control-Allow-Origin', '')
        acac = r.headers.get('Access-Control-Allow-Credentials', '')
        acm = r.headers.get('Access-Control-Allow-Methods', '')
        ach = r.headers.get('Access-Control-Allow-Headers', '')
        max_age = r.headers.get('Access-Control-Max-Age', '')

        if acao == '*':
            findings.append(Finding(
                'MEDIUM',
                'CORS allows all origins (wildcard)',
                'The server returns Access-Control-Allow-Origin: *, '
                'allowing any website to make cross-origin requests to this resource.',
                f'Access-Control-Allow-Origin: {acao}',
                'Restrict CORS to specific trusted origins instead of using wildcard.'
            ))
        elif acao == 'https://evil.com' or 'evil.com' in acao:
            findings.append(Finding(
                'HIGH',
                'CORS reflects arbitrary origins',
                'The server reflects the Origin header back without validation, '
                'allowing any site to make authenticated cross-origin requests.',
                f'Sent Origin: https://evil.com\nReceived: {acao}',
                'Validate the Origin header against a whitelist of allowed origins.'
            ))
        elif acao and acao != 'null':
            findings.append(Finding(
                'INFO',
                'CORS allows specific origin',
                f'The server allows cross-origin requests from: {acao}',
                f'Access-Control-Allow-Origin: {acao}',
                'Verify that only trusted origins are permitted.'
            ))

        if acac and acac.lower() == 'true':
            if acao and acao != '*':
                findings.append(Finding(
                    'HIGH',
                    'CORS with credentials enabled',
                    'Access-Control-Allow-Credentials: true combined with a specific '
                    'origin allows credential-bearing cross-origin requests.',
                    f'Access-Control-Allow-Credentials: {acac}\nAccess-Control-Allow-Origin: {acao}',
                    'Only allow credentials on CORS requests to specific, trusted origins.'
                ))
            elif acao == '*':
                findings.append(Finding(
                    'HIGH',
                    'CORS credentials with wildcard origin',
                    'Access-Control-Allow-Credentials: true with Access-Control-Allow-Origin: * '
                    'is a dangerous misconfiguration that browsers may reject but signals bad intent.',
                    f'Access-Control-Allow-Credentials: {acac}\nAccess-Control-Allow-Origin: {acao}',
                    'Remove credentials support or use a specific origin.'
                ))

        if acm:
            permissive_methods = [m.strip() for m in acm.split(',')]
            dangerous = ['PUT', 'DELETE', 'PATCH']
            found_dangerous = [m for m in permissive_methods if m.upper() in dangerous]
            if found_dangerous:
                findings.append(Finding(
                    'LOW',
                    'CORS allows dangerous HTTP methods',
                    f'The CORS policy allows write methods: {", ".join(found_dangerous)}',
                    f'Access-Control-Allow-Methods: {acm}',
                    'Restrict CORS methods to only those needed (typically GET, POST).'
                ))

    except:
        pass

    # Test preflight (OPTIONS request)
    session2 = requests.Session()
    session2.headers.update({
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Origin': 'https://malicious-site.com',
        'Access-Control-Request-Method': 'GET',
    })
    try:
        r = session2.options(url, timeout=timeout)
        acao = r.headers.get('Access-Control-Allow-Origin', '')
        if acao and acao != '*':
            findings.append(Finding(
                'INFO',
                'CORS preflight responds to arbitrary origins',
                f'The preflight (OPTIONS) request returned Access-Control-Allow-Origin: {acao} '
                f'for Origin: https://malicious-site.com',
                f'Origin sent: https://malicious-site.com\nResponse: {acao}',
                'Ensure the CORS preflight validates the Origin header.'
            ))
    except:
        pass

    return findings
