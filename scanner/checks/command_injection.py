"""Command Injection Check - test URL parameters for OS command injection."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from scanner.models import Finding, create_session

# Command injection payloads across different OS injection patterns
CI_PAYLOADS = [
    # Unix command injection
    '; ping -c 10 127.0.0.1',
    '| ping -c 10 127.0.0.1',
    '`ping -c 10 127.0.0.1`',
    '$(ping -c 10 127.0.0.1)',
    '& ping -c 10 127.0.0.1 &',
    '&& ping -c 10 127.0.0.1',
    '; sleep 5',
    '| sleep 5',
    '`sleep 5`',
    '$(sleep 5)',
    # Windows command injection
    '& ping -n 10 127.0.0.1 &',
    '| ping -n 10 127.0.0.1',
    # Time-based detection payloads (short delay to detect)
    '; sleep 3',
    '| sleep 3',
    '`sleep 3`',
    '$(sleep 3)',
]

# Error-based detection patterns
ERROR_INDICATORS = [
    'not recognized',
    'is not recognized',
    'command not found',
    'COMMAND_NOT_FOUND',
    'bash: ',
    'sh: ',
    'syntax error',
    'no such file',
]


def run(url, session, verbose=False):
    """Test URL parameters for OS command injection vulnerabilities."""
    findings = []

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return findings

    tested_params = set()

    for param, values in params.items():
        for payload in CI_PAYLOADS:
            if param in tested_params:
                break
            try:
                test_params = params.copy()
                test_params[param] = [payload]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                # Baseline request (without injection) for comparison
                baseline_params = params.copy()
                baseline_params[param] = ['baseline_test_value']
                baseline_query = urlencode(baseline_params, doseq=True)
                baseline_url = urlunparse(parsed._replace(query=baseline_query))

                try:
                    baseline_resp = session.get(baseline_url, timeout=15)
                    baseline_length = len(baseline_resp.text)
                except requests.RequestException:
                    baseline_length = 0

                r = session.get(test_url, timeout=15)

                # Check for error indicators in response
                if any(indicator in r.text for indicator in ERROR_INDICATORS):
                    findings.append(Finding(
                        'HIGH',
                        f'Possible Command Injection in parameter "{param}"',
                        f'The parameter "{param}" caused the server to return command-line '
                        f'error messages, suggesting OS command injection.',
                        f'Payload: {payload}\nURL: {test_url}',
                        'Avoid passing user input to system commands. Use APIs instead of shell commands.'
                    ))
                    tested_params.add(param)
                    break

                # Check for significant response length difference with sleep payloads
                # (sleep should delay but not change content significantly)
                if 'sleep' in payload:
                    resp_diff = abs(len(r.text) - baseline_length)
                    if resp_diff > 500:
                        findings.append(Finding(
                            'MEDIUM',
                            f'Possible Command Injection (timing) in parameter "{param}"',
                            f'The parameter "{param}" may be vulnerable to time-based command injection. '
                            f'Response length changed by {resp_diff} bytes with sleep payload.',
                            f'Payload: {payload}\nURL: {test_url}',
                            'Validate and sanitize all input passed to system commands.'
                        ))
                        tested_params.add(param)
                        break

            except requests.RequestException:
                continue

    return findings


def check_command_injection(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
