"""JWT Token Analysis - detect and analyze JWT tokens for security issues."""

import re
import json
import base64
import requests
from scanner.models import Finding, create_session

JWT_PATTERN = re.compile(
    r'(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)'
)


def _decode_jwt_part(part):
    """Base64-decode a JWT segment, padding if needed."""
    try:
        padding = 4 - len(part) % 4
        if padding != 4:
            part += '=' * padding
        decoded = base64.urlsafe_b64decode(part)
        return json.loads(decoded)
    except (ValueError, json.JSONDecodeError):
        return None


def _analyze_jwt(token, source_description):
    """Analyze a single JWT token for security issues."""
    findings = []
    parts = token.split('.')

    if len(parts) != 3:
        return findings

    # Decode header
    header = _decode_jwt_part(parts[0])
    if not header:
        return findings

    alg = header.get('alg', '').upper()

    # Check for 'none' algorithm
    if alg == 'NONE':
        findings.append(Finding(
            'CRITICAL',
            f'JWT uses "none" algorithm ({source_description})',
            'The JWT token uses the "none" algorithm, allowing signature bypass. '
            'Attackers can forge arbitrary tokens.',
            f'Token: {token[:80]}...\nHeader: {json.dumps(header)}',
            'Reject "none" algorithm. Use RS256 or HS256 with a strong secret.'
        ))
        return findings

    # Check for weak algorithms
    if alg == 'HS256':
        findings.append(Finding(
            'MEDIUM',
            f'JWT uses symmetric algorithm HS256 ({source_description})',
            'HS256 is a symmetric algorithm. If the secret is weak, tokens can be forged. '
            'Public-key infrastructure (RS256/ES256) is preferred.',
            f'Algorithm: {alg}\nToken: {token[:80]}...',
            'Consider using RS256 or ES256 asymmetric algorithms.'
        ))
    elif alg not in ('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512'):
        findings.append(Finding(
            'LOW',
            f'JWT uses unusual algorithm: {alg} ({source_description})',
            'The JWT uses a non-standard or rarely used algorithm.',
            f'Algorithm: {alg}\nToken: {token[:80]}...',
            'Use standard algorithms: RS256, ES256, or HS256 with strong keys.'
        ))

    # Decode and check payload
    payload = _decode_jwt_part(parts[1])
    if payload:
        # Check for weak claims
        now_checks = payload.get('iat'), payload.get('exp'), payload.get('nbf')
        if not any(now_checks):
            findings.append(Finding(
                'MEDIUM',
                f'JWT missing temporal claims ({source_description})',
                'The JWT has no iat, exp, or nbf claims, meaning it never expires.',
                f'Payload keys: {list(payload.keys())}\nToken: {token[:80]}...',
                'Add exp (expiry) claim to all issued tokens.'
            ))
        elif 'exp' not in payload:
            findings.append(Finding(
                'LOW',
                f'JWT missing expiration (exp) ({source_description})',
                'The JWT has no expiration claim, meaning it is valid indefinitely.',
                f'Payload keys: {list(payload.keys())}',
                'Always include an exp claim with a reasonable expiration.'
            ))

    return findings


def run(url, session, verbose=False):
    """Detect and analyze JWT tokens from HTTP responses."""
    findings = []

    try:
        r = session.get(url, timeout=15)
    except requests.RequestException as e:
        findings.append(Finding(
            'INFO',
            'JWT check error',
            f'Could not fetch URL: {str(e)}',
            str(e),
            'Ensure the target is reachable.'
        ))
        return findings

    # Check for JWT in Authorization header
    auth = r.request.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        token = auth[7:]
        if JWT_PATTERN.match(token):
            findings.extend(_analyze_jwt(token, 'Authorization header'))

    # Check for JWT in cookies
    for cookie in session.cookies:
        if JWT_PATTERN.match(cookie.value):
            findings.extend(_analyze_jwt(cookie.value, f'Cookie "{cookie.name}"'))

    # Search response body for JWT tokens
    matches = JWT_PATTERN.findall(r.text)
    for token in matches:
        findings.extend(_analyze_jwt(token, 'Response body'))

    # Check response headers for JWT
    for header_name, header_value in r.headers.items():
        if JWT_PATTERN.match(header_value):
            findings.extend(_analyze_jwt(header_value, f'Header "{header_name}"'))

    if not findings:
        findings.append(Finding(
            'INFO',
            'No JWT tokens detected',
            'No JWT tokens were found in headers, cookies, or response body.',
            'No tokens detected',
            'If the app uses JWT for auth, ensure tokens have proper security claims.'
        ))

    return findings


def check_jwt(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
