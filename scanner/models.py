"""Shared data models and utilities for VulnScanner."""

from collections import namedtuple

# Central Finding type used by all check modules
Finding = namedtuple('Finding', ['severity', 'title', 'description', 'evidence', 'recommendation'])


def create_session():
    """Create a requests Session with standard headers."""
    import requests
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    })
    return session
