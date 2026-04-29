"""Information Disclosure Check - identify data leaks in responses."""

from collections import namedtuple
import re

Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def check_info_disclosure(url, timeout=15):
    """Scan responses for leaked sensitive information."""
    findings = []
    import requests
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})

    try:
        r = session.get(url, timeout=timeout)

        # -- Header disclosures --

        # Server header
        server = r.headers.get('Server', '')
        if server:
            findings.append(Finding(
                'LOW',
                f'Server version disclosure: {server}',
                'The Server header reveals software name and version information, '
                'helping attackers identify vulnerabilities.',
                f'Server: {server}',
                'Hide or obfuscate the Server header in production.'
            ))

        # X-Powered-By
        xpb = r.headers.get('X-Powered-By', '')
        if xpb:
            findings.append(Finding(
                'LOW',
                f'Technology disclosure: {xpb}',
                'The X-Powered-By header reveals backend technology (e.g., PHP, ASP.NET), '
                'narrowing attack vectors.',
                f'X-Powered-By: {xpb}',
                'Remove the X-Powered-By header from server responses.'
            ))

        # Via header (proxy info)
        via = r.headers.get('Via', '')
        if via:
            findings.append(Finding(
                'INFO',
                'Proxy information disclosed via Via header',
                'The Via header may reveal proxy software versions.',
                f'Via: {via}',
                'Consider removing or obfuscating Via headers in responses.'
            ))

        # X-AspNet-Version / X-AspNetMvc-Version
        for header in ['X-AspNet-Version', 'X-AspNetMvc-Version', 'X-Drupal-Cache',
                        'X-Drupal-Dynamic-Cache', 'X-Generator', 'X-Debug-Token',
                        'X-Debug-Token-Link']:
            val = r.headers.get(header, '')
            if val:
                findings.append(Finding(
                    'LOW',
                    f'Technology disclosure via {header}: {val}',
                    f'The {header} header reveals specific framework version information.',
                    f'{header}: {val}',
                    'Remove framework-specific headers in production.'
                ))

        # -- Body disclosures --

        # Email addresses
        emails = set(re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', r.text))
        # Filter out common false positives
        emails = {e for e in emails if not e.endswith(('.example.com', '.test', '.local', '.invalid'))}
        if emails:
            findings.append(Finding(
                'INFO',
                f'Email addresses found in source ({len(emails)})',
                'Email addresses exposed in HTML source may be harvested by spam bots '
                'and used for phishing.',
                f'Emails: {", ".join(list(emails)[:5])}{"..." if len(emails) > 5 else ""}',
                'Consider obfuscating email addresses or using contact forms instead.'
            ))

        # HTML comments
        comments = re.findall(r'<!--(.*?)-->', r.text, re.DOTALL)
        sensitive_keywords = ['todo', 'fixme', 'hack', 'password', 'secret', 'key',
                              'api', 'fix', 'bug', 'note', 'temp', 'remove', 'update',
                              'token', 'credential', 'username', 'login', 'debug']
        sensitive_comments = [
            c.strip() for c in comments
            if any(w in c.lower() for w in sensitive_keywords)
        ]
        if sensitive_comments:
            findings.append(Finding(
                'MEDIUM',
                f'Sensitive HTML comments found ({len(sensitive_comments)})',
                'HTML comments containing keywords like TODO, FIXME, or PASSWORD '
                'may leak internal notes or credentials.',
                f'Comments found: {len(sensitive_comments)}\nFirst comment snippet: '
                f'{sensitive_comments[0][:150]}',
                'Remove sensitive comments from production code.'
            ))
        elif comments:
            findings.append(Finding(
                'INFO',
                f'{len(comments)} HTML comment(s) found',
                'HTML comments found in source. Most are likely harmless.',
                f'Total comments: {len(comments)}',
                'Consider removing unnecessary HTML comments in production.'
            ))

        # JSON/API endpoints leaking data
        if r.headers.get('Content-Type', '').startswith('application/json'):
            findings.append(Finding(
                'INFO',
                'JSON response detected',
                'The response is JSON-formatted. Review for any sensitive data exposure.',
                f'Content-Type: application/json\nResponse length: {len(r.text)} chars',
                'Ensure JSON responses do not leak sensitive data.'
            ))

        # Internal IP addresses
        internal_ips = set(re.findall(r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b', r.text))
        if internal_ips:
            findings.append(Finding(
                'LOW',
                f'Internal IP addresses found ({len(internal_ips)})',
                'Internal IP addresses exposed in responses can aid network mapping attacks.',
                f'IPs found: {", ".join(list(internal_ips)[:3])}',
                'Remove internal IP addresses from responses.'
            ))

        # Stack traces / error messages
        error_patterns = [
            r'Fatal error',
            r'Stack trace:',
            r'Warning:.*on line',
            r'Parse error:',
            r'Notice:.*on line',
            r'Traceback \(most recent call last\)',
            r'in <module>',
            r'File ".*", line \d+',
            r'An unhandled exception occurred',
        ]
        errors_found = []
        for pattern in error_patterns:
            matches = re.findall(pattern, r.text, re.IGNORECASE)
            errors_found.extend(matches)
        if errors_found:
            findings.append(Finding(
                'HIGH',
                'Error messages with stack traces detected',
                'The server returned error messages containing stack traces, '
                'revealing code structure and paths.',
                f'Patterns found: {", ".join(set(errors_found[:5]))}',
                'Disable debug mode and configure custom error pages.'
            ))

    except Exception as e:
        findings.append(Finding(
            'INFO',
            'Info disclosure check error',
            f'Could not complete check: {str(e)}',
            str(e),
            'Ensure the target is reachable.'
        ))

    # -- Directory listing check (separate request) --
    common_dirs = ['/', '/css/', '/js/', '/images/', '/uploads/', '/backup/', '/admin/', '/includes/']
    for d in common_dirs:
        try:
            test_url = url.rstrip('/') + d
            r2 = session.get(test_url, timeout=timeout)
            if 'Index of' in r2.text or 'Directory listing' in r2.text:
                findings.append(Finding(
                    'HIGH',
                    f'Directory listing enabled: {d}',
                    'Directory listing is enabled, revealing all files in the directory '
                    'and potentially exposing sensitive files.',
                    f'URL: {test_url}',
                    'Disable directory listing in your web server configuration.'
                ))
                break
        except:
            continue

    return findings
