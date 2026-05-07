"""Cache Poisoning Check - detect web cache poisoning opportunities."""

from urllib.parse import urlparse

import requests
from scanner.models import Finding, create_session

CACHE_HEADERS = [
    'x-cache',
    'cf-cache-status',
    'x-served-by',
    'x-cache-hits',
    'x-drupal-cache',
    'x-varnish',
    'x-akamai-cache',
    'x-proxy-cache',
    'x-cache-status',
    'age',
    'x-amz-cf-pop',
    'x-amz-cf-id',
]


def run(url, session, verbose=False):
    """Check for web cache poisoning opportunities."""
    findings = []

    try:
        r = session.get(url, timeout=15)
    except requests.RequestException as e:
        findings.append(Finding(
            'INFO',
            'Cache check error',
            f'Could not fetch URL: {str(e)}',
            str(e),
            'Ensure the target is reachable.'
        ))
        return findings

    # Check for cache-related headers
    cache_headers_found = {}
    for header in CACHE_HEADERS:
        val = r.headers.get(header, '')
        if val:
            cache_headers_found[header] = val

    if cache_headers_found:
        findings.append(Finding(
            'INFO',
            f'Caching detected via headers ({len(cache_headers_found)})',
            'The response contains cache-related headers, indicating the use of a CDN or proxy cache.',
            '\n'.join(f'{k}: {v}' for k, v in cache_headers_found.items()),
            'Ensure cached responses do not contain sensitive data. Avoid caching authenticated responses.'
        ))

        # Check for X-Cache: HIT (cache is being used)
        for header, val in cache_headers_found.items():
            val_lower = val.lower()
            if 'hit' in val_lower:
                findings.append(Finding(
                    'LOW',
                    f'Cache hit detected ({header}: {val})',
                    'The response was served from cache, indicating the page is cached.',
                    f'{header}: {val}',
                    'If this page contains dynamic or user-specific content, ensure it is not cached.'
                ))
            break

        # Check for Age header indicating stale cache
        age = r.headers.get('Age', '')
        if age:
            try:
                age_seconds = int(age)
                if age_seconds > 300:
                    findings.append(Finding(
                        'LOW',
                        f'Stale cached content (Age: {age}s)',
                        'The cached response is over 5 minutes old, which may serve stale content.',
                        f'Age: {age}s',
                        'Reduce cache TTL if content changes frequently.'
                    ))
            except ValueError:
                pass

    # Test for cache key injection via query params
    parsed = urlparse(url)
    if parsed.query:
        try:
            test_url = url + '&__cachebuster=test123'
            r2 = session.get(test_url, timeout=15)
            if r2.headers.get('X-Cache', '').lower() == 'miss':
                findings.append(Finding(
                    'INFO',
                    'Cache key includes query parameters',
                    'Adding an unknown query parameter caused a cache miss, '
                    'meaning query parameters are part of the cache key.',
                    'Original: MISS\nTest param caused: MISS',
                    'Unknown parameters should not create new cache entries to prevent cache poisoning.'
                ))
        except requests.RequestException:
            pass

    return findings


def check_cache_poisoning(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
