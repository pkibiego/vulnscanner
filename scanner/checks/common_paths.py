"""Common Paths Check - discover exposed sensitive files and directories."""

from urllib.parse import urljoin
from scanner.models import Finding, create_session

# Common sensitive paths to check
COMMON_PATHS = [
    # Source control & config
    '/.env',
    '/.git/config',
    '/.git/HEAD',
    '/.gitignore',
    '/.svn/entries',
    '/.DS_Store',
    '/config/',
    '/config.php',
    '/config.json',
    '/configuration.php',
    # Admin & management
    '/admin/',
    '/administrator/',
    '/manager/',
    '/phpmyadmin/',
    '/wp-admin/',
    '/confluence/',
    '/jenkins/',
    # Common CMS
    '/wp-content/',
    '/wp-includes/',
    '/wp-config.php',
    '/wp-config.bak',
    '/joomla.xml',
    # Standard files
    '/robots.txt',
    '/sitemap.xml',
    '/crossdomain.xml',
    '/clientaccesspolicy.xml',
    # Server info
    '/phpinfo.php',
    '/info.php',
    '/test.php',
    '/server-status',
    '/server-info',
    # Backup files (common patterns)
    '/backup/',
    '/backups/',
    '/bak/',
    # API paths
    '/api/',
    '/swagger.json',
    '/api-docs',
    '/openapi.json',
    # Sensitive
    '/.htaccess',
    '/.htpasswd',
    '/.well-known/security.txt',
    '/security.txt',
    # Common file extensions - backup/old versions
    '/index.html.bak',
    '/index.php.bak',
    '/config.php.old',
    '/config.php.swp',
    '/config.php~',
]


def run(url_or_base, session, verbose=False, base='target'):
    """Probe common paths for exposed sensitive content.

    Args:
        url_or_base: The target URL or scan base.
        session: Requests session.
        verbose: Enable verbose output.
        base: 'target' for path-relative scanning, 'root' for domain root.
    """
    from urllib.parse import urlparse
    findings = []

    if base == 'root':
        parsed = urlparse(url_or_base)
        scan_base = f"{parsed.scheme}://{parsed.netloc}/"
    else:
        scan_base = url_or_base.rstrip('/') + '/'

    # First check robots.txt if available
    robots_url = urljoin(scan_base, 'robots.txt')
    try:
        robots_resp = session.get(robots_url, timeout=10)
        if robots_resp.status_code == 200:
            findings.append(Finding(
                'INFO', 'robots.txt Found',
                'The robots.txt file is accessible. It may reveal hidden paths.',
                f'URL: {robots_url}\nContent snippet: {robots_resp.text[:300]}',
                'Review robots.txt to ensure no sensitive paths are exposed'
            ))
    except Exception:
        pass

    for path in COMMON_PATHS:
        try:
            url = urljoin(scan_base, path.lstrip('/'))
            resp = session.get(url, timeout=10, allow_redirects=True)

            if resp.status_code == 200:
                # Check if it's a directory listing or real file
                content_type = resp.headers.get('Content-Type', '')
                content_lower = resp.text.lower()

                if 'text/html' in content_type and ('index of' in content_lower or 'directory listing' in content_lower):
                    findings.append(Finding(
                        'HIGH', f'Directory Listing Enabled: {path}',
                        f'Directory listing is enabled at {path}, exposing all files in the directory.',
                        f'URL: {url}\nStatus: {resp.status_code}\nDirectory contents visible',
                        'Disable directory listing in the web server configuration'
                    ))
                elif path.endswith('.git/config') and '[core]' in resp.text:
                    findings.append(Finding(
                        'CRITICAL', f'Git Repository Exposed: {path}',
                        'The .git directory is publicly accessible, exposing the full source code and revision history.',
                        f'URL: {url}\nStatus: {resp.status_code}\n.git/config is readable',
                        'Block access to .git directory in web server config (e.g., deny all)'
                    ))
                elif '.env' in path and '=' in resp.text:
                    findings.append(Finding(
                        'CRITICAL', f'Environment File Exposed: {path}',
                        'The .env file is publicly accessible, likely exposing API keys, database passwords, and secrets.',
                        f'URL: {url}\nStatus: {resp.status_code}\nFile content contains key=value pairs',
                        'Block access to .env files and rotate any exposed credentials'
                    ))
                elif 'phpinfo' in path.lower() or path == '/info.php' or path == '/test.php':
                    findings.append(Finding(
                        'HIGH', f'PHP Information File Exposed: {path}',
                        'A PHP info file is publicly accessible, revealing server configuration details.',
                        f'URL: {url}\nStatus: {resp.status_code}',
                        'Remove phpinfo files from production servers'
                    ))
                elif 'admin' in path.strip('/').split('/')[0].lower():
                    findings.append(Finding(
                        'MEDIUM', f'Admin Interface Found: {path}',
                        'An admin or management interface is accessible without authentication.',
                        f'URL: {url}\nStatus: {resp.status_code}\nContent length: {len(resp.text)}',
                        'Restrict admin interfaces by IP, add authentication, or use VPN'
                    ))
                elif 'backup' in path.lower() or path.endswith(('.bak', '.old', '.swp', '~')):
                    findings.append(Finding(
                        'HIGH', f'Backup File Exposed: {path}',
                        'A backup or temporary file is publicly accessible, potentially containing source code or secrets.',
                        f'URL: {url}\nStatus: {resp.status_code}\nContent length: {len(resp.text)}',
                        'Remove backup files from the web root. Use version control instead.'
                    ))
                elif path == '/.htaccess':
                    findings.append(Finding(
                        'MEDIUM', f'.htaccess File Exposed: {path}',
                        'The .htaccess file is readable, revealing server configuration rules.',
                        f'URL: {url}\nStatus: {resp.status_code}\nContent snippet: {resp.text[:200]}',
                        'Ensure .htaccess files are not served by the web server'
                    ))
                elif path in ('/crossdomain.xml', '/clientaccesspolicy.xml'):
                    findings.append(Finding(
                        'MEDIUM', f'Cross-Domain Policy File: {path}',
                        'A cross-domain policy file is publicly accessible, potentially allowing overly permissive access.',
                        f'URL: {url}\nStatus: {resp.status_code}\nContent: {resp.text[:200]}',
                        'Restrict cross-domain policies to only trusted domains'
                    ))
                else:
                    findings.append(Finding(
                        'INFO', f'Accessible Path: {path}',
                        f'The path {path} returned HTTP 200.',
                        f'URL: {url}\nStatus: {resp.status_code}\nContent length: {len(resp.text)}',
                        'Verify this path is intentionally accessible'
                    ))

            elif resp.status_code in (401, 403):
                findings.append(Finding(
                    'INFO', f'Restricted Path (HTTP {resp.status_code}): {path}',
                    f'The path {path} exists but requires authentication (HTTP {resp.status_code}).',
                    f'URL: {url}\nStatus: {resp.status_code}',
                    'Ensure proper access controls are in place'
                ))

        except Exception:
            # Skip paths that fail (timeouts, connection errors)
            continue

    return findings


def check_common_paths(url, timeout=15, base='target'):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False, base=base)
