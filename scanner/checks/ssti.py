"""SSTI Check - detect Server-Side Template Injection vulnerabilities."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from scanner.models import Finding, create_session

# Template engine test payloads mapped to their reflection indicators
SSTI_PAYLOADS = [
    # Jinja2 / Twig / Django
    ('{{7*7}}', ['49']),
    # Jinja2 specific
    ('{{7*\'7\'}}', ['7777777']),
    # Twig specific
    ('{{7*7}}', ['49']),
    # Java (FreeMarker / Velocity)
    ('${7*7}', ['49']),
    ('${7*7}', ['${7*7}']),
    # ERB (Ruby on Rails)
    ('<%= 7*7 %>', ['49']),
    # Smarty (PHP)
    ('{7*7}', ['49']),
    # Generic expression language
    ('#{7*7}', ['49']),
]

TEMPLATE_KEYWORDS = [
    'jinja', 'twig', 'smarty', 'velocity', 'freemarker',
    'django', 'mako', 'erb', 'handlebars', 'mustache',
]


def run(url, session, verbose=False):
    """Test URL parameters for SSTI vulnerabilities."""
    findings = []

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        # Check response headers for template engine hints
        try:
            r = session.get(url, timeout=15)
            server = r.headers.get('X-Powered-By', '') + r.headers.get('Server', '')
            server_lower = server.lower()
            detected = [kw for kw in TEMPLATE_KEYWORDS if kw in server_lower]
            if detected:
                findings.append(Finding(
                    'INFO',
                    f'Potential template engine detected: {", ".join(detected)}',
                    f'The server headers suggest {", ".join(detected)} may be in use. '
                    f'Manual SSTI testing is recommended.',
                    f'Headers: {server}',
                    'Test all user inputs for template injection vulnerabilities.'
                ))
        except requests.RequestException:
            pass
        return findings

    tested_params = set()

    for param, values in params.items():
        for payload, expected_indicators in SSTI_PAYLOADS:
            if param in tested_params:
                break
            try:
                test_params = params.copy()
                test_params[param] = [payload]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                r = session.get(test_url, timeout=15)
                body = r.text

                # Check if any expected indicator is reflected
                # (not just in the payload itself, but as evaluated output)
                for indicator in expected_indicators:
                    if indicator in body:
                        # Confirm it's not just echoing the raw payload
                        if payload not in body or indicator not in payload:
                            findings.append(Finding(
                                'CRITICAL',
                                f'Possible SSTI in parameter "{param}"',
                                f'The parameter "{param}" evaluated template expression {payload}, '
                                f'producing output "{indicator}". This indicates server-side '
                                f'template injection.',
                                f'Payload: {payload}\nURL: {test_url}\nMatched: {indicator}',
                                'Do not pass user input to template engines. '
                                'Use sandboxed template rendering if dynamic templates are needed.'
                            ))
                            tested_params.add(param)
                            break
                if param in tested_params:
                    break

            except requests.RequestException:
                continue

    return findings


def check_ssti(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
