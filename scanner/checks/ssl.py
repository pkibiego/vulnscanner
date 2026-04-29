"""SSL/TLS Check - analyze certificate and protocol security."""

from collections import namedtuple
import ssl
import socket
from datetime import datetime, timezone

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def run(target_url, session, verbose=False):
    """Check SSL/TLS configuration of the target."""
    findings = []
    from urllib.parse import urlparse
    parsed = urlparse(target_url)
    hostname = parsed.hostname
    port = parsed.port or 443

    if parsed.scheme != 'https':
        findings.append(Finding(
            'HIGH', 'Non-HTTPS Connection',
            'The target does not use HTTPS. All data transmitted in cleartext.',
            f'Scheme: {parsed.scheme}',
            'Enforce HTTPS with a valid TLS certificate and redirect HTTP to HTTPS'
        ))
        return findings

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=15) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

                # Certificate subject
                subject = dict(x[0] for x in cert.get('subject', []))
                cn = subject.get('commonName', 'N/A')
                findings.append(Finding(
                    'INFO', 'Certificate Subject',
                    'The common name (CN) on the certificate.',
                    f'CN: {cn}',
                    'Verify the CN matches the target domain'
                ))

                # Certificate issuer
                issuer = dict(x[0] for x in cert.get('issuer', []))
                org = issuer.get('organizationName', 'N/A')
                findings.append(Finding(
                    'INFO', 'Certificate Issuer',
                    'The organization that issued the certificate.',
                    f'Issuer: {org}',
                    'Use a trusted Certificate Authority (CA)'
                ))

                # Certificate expiry
                not_after = cert.get('notAfter', '')
                not_before = cert.get('notBefore', '')
                try:
                    expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                    start = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    days_left = (expiry - now).days

                    if days_left < 0:
                        findings.append(Finding(
                            'CRITICAL', 'Certificate Expired',
                            f'The TLS certificate expired {abs(days_left)} days ago.',
                            f'Valid from: {not_before}\nExpires: {not_after}\nDays remaining: {days_left}',
                            'Renew the certificate immediately'
                        ))
                    elif days_left < 14:
                        findings.append(Finding(
                            'HIGH', 'Certificate Expiring Soon',
                            f'The TLS certificate expires in {days_left} days.',
                            f'Valid from: {not_before}\nExpires: {not_after}\nDays remaining: {days_left}',
                            'Renew the certificate before it expires'
                        ))
                    elif days_left < 60:
                        findings.append(Finding(
                            'MEDIUM', 'Certificate Nearing Expiry',
                            f'The TLS certificate expires in {days_left} days.',
                            f'Valid from: {not_before}\nExpires: {not_after}\nDays remaining: {days_left}',
                            'Plan to renew the certificate within the next month'
                        ))
                    else:
                        findings.append(Finding(
                            'INFO', 'Certificate Valid',
                            f'The TLS certificate is valid and expires in {days_left} days.',
                            f'Valid from: {not_before}\nExpires: {not_after}\nDays remaining: {days_left}',
                            'Continue monitoring certificate expiry dates'
                        ))
                except ValueError:
                    findings.append(Finding(
                        'INFO', 'Certificate Date Parse',
                        'Could not parse certificate validity dates.',
                        f'Not Before: {not_before}\nNot After: {not_after}',
                        'Manually verify certificate validity'
                    ))

                # Protocol version (TLS version)
                version = ssock.version()
                if version in ('TLSv1.3',):
                    findings.append(Finding(
                        'INFO', f'TLS {version} Supported',
                        'The server supports the latest TLS protocol version.',
                        f'Negotiated protocol: {version}',
                        'Excellent. Continue using TLS 1.3.'
                    ))
                elif version in ('TLSv1.2',):
                    findings.append(Finding(
                        'INFO', f'TLS {version} Supported',
                        'The server supports TLS 1.2, which is secure.',
                        f'Negotiated protocol: {version}',
                        'Consider adding TLS 1.3 support for improved security and performance.'
                    ))
                else:
                    findings.append(Finding(
                        'HIGH', f'Outdated Protocol: {version}',
                        f'The server negotiated {version}, which is deprecated and insecure.',
                        f'Negotiated protocol: {version}',
                        'Disable TLS 1.0 and TLS 1.1. Enable TLS 1.2 and TLS 1.3.'
                    ))

                # HSTS preload readiness
                # Check if the hostname contains typical patterns
                if len(hostname.split('.')) >= 2:
                    findings.append(Finding(
                        'INFO', 'HSTS Preload Check',
                        'Consider submitting the domain to the HSTS preload list for added protection.',
                        f'Domain: {hostname}',
                        'Visit https://hstspreload.org/ to check eligibility and submit'
                    ))

    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            'HIGH', 'SSL Certificate Verification Failed',
            f'The certificate could not be verified: {str(e)}',
            str(e),
            'Check that the certificate is signed by a trusted CA and has not been revoked'
        ))
    except socket.timeout:
        findings.append(Finding(
            'HIGH', 'SSL Connection Timed Out',
            'Could not establish an SSL connection within the timeout period.',
            'Connection timeout after 15 seconds',
            'Check firewall rules and ensure the SSL service is running'
        ))
    except ConnectionRefusedError:
        findings.append(Finding(
            'HIGH', 'SSL Connection Refused',
            'The server refused the SSL connection on the expected port.',
            f'{hostname}:{port} refused connection',
            'Verify the server is running and listening on the correct port'
        ))
    except Exception as e:
        findings.append(Finding(
            'INFO', 'SSL Check Error',
            f'Could not complete SSL check: {str(e)}',
            str(e),
            'Ensure the target is accessible over HTTPS'
        ))

    return findings


def check_ssl(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    import requests
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
    return run(url, session, verbose=False)
