"""HTTP Method Tampering Check - test for dangerous/alternative HTTP methods."""

import requests
from scanner.models import Finding, create_session

DANGEROUS_METHODS = ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT', 'OPTIONS']


def run(url, session, verbose=False):
    """Test the target for dangerous HTTP methods."""
    findings = []

    # First, probe with OPTIONS to see what the server advertises
    try:
        options_resp = session.options(url, timeout=15)
        allow_header = options_resp.headers.get('Allow', '')
        public_header = options_resp.headers.get('Public', '')

        advertised = set()
        for hdr in [allow_header, public_header]:
            for method in hdr.split(','):
                method = method.strip().upper()
                if method:
                    advertised.add(method)

        if advertised:
            allowed = advertised & set(DANGEROUS_METHODS)
            if allowed:
                findings.append(Finding(
                    'MEDIUM',
                    f'Server advertises dangerous methods: {", ".join(sorted(allowed))}',
                    f'The OPTIONS response lists dangerous HTTP methods. '
                    f'These should be restricted if not needed.',
                    f'Allow header: {allow_header}\nPublic header: {public_header}',
                    'Disable unused HTTP methods. Restrict PUT, DELETE, PATCH, TRACE, CONNECT.'
                ))
            else:
                findings.append(Finding(
                    'INFO',
                    'No dangerous methods advertised',
                    'The server does not advertise dangerous HTTP methods via OPTIONS.',
                    f'Allow: {allow_header}',
                    'Continue monitoring for method changes.'
                ))
        else:
            findings.append(Finding(
                'INFO',
                'No Allow header in OPTIONS response',
                'The server did not return Allow or Public headers.',
                f'Status: {options_resp.status_code}',
                'Manually verify allowed methods.'
            ))
    except requests.RequestException as e:
        findings.append(Finding(
            'INFO',
            'OPTIONS request failed',
            f'Could not send OPTIONS preflight: {str(e)}',
            str(e),
            'Ensure the target is reachable.'
        ))
        return findings

    # Test dangerous methods directly
    for method in DANGEROUS_METHODS:
        try:
            resp = session.request(method, url, timeout=15)

            # 2xx = method likely enabled
            if 200 <= resp.status_code < 300:
                severity = 'HIGH' if method in ('PUT', 'DELETE', 'PATCH') else 'MEDIUM'
                findings.append(Finding(
                    severity,
                    f'HTTP {method} method returned {resp.status_code}',
                    f'The server accepted a {method} request and returned HTTP {resp.status_code}. '
                    f'This method can modify or delete server resources.',
                    f'Method: {method}\nURL: {url}\nStatus: {resp.status_code}\n'
                    f'Response length: {len(resp.text)}',
                    f'Disable {method} on production web servers unless explicitly required.'
                ))

            elif resp.status_code == 405:
                findings.append(Finding(
                    'INFO',
                    f'HTTP {method} properly rejected (405)',
                    f'Method Not Allowed for {method}.',
                    f'Status: {resp.status_code}',
                    'No action needed.'
                ))

            elif resp.status_code == 501:
                findings.append(Finding(
                    'INFO',
                    f'HTTP {method} not implemented (501)',
                    f'The server does not support {method}.',
                    f'Status: {resp.status_code}',
                    'No action needed.'
                ))

        except requests.RequestException:
            continue

    return findings


def check_method_tampering(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
