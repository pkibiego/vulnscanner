"""Shared test fixtures for VulnScanner tests."""

import pytest
from unittest.mock import Mock, MagicMock
from scanner.models import Finding


@pytest.fixture
def mock_session():
    """Create a mock requests Session."""
    session = MagicMock()
    session.headers = {}
    return session


@pytest.fixture
def mock_response():
    """Create a mock requests Response."""
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {}
    resp.text = ''
    resp.content = b''
    resp.request = MagicMock()
    resp.request.headers = {}
    return resp


@pytest.fixture
def sample_finding():
    """Return a sample Finding for testing."""
    return Finding(
        severity='HIGH',
        title='Test Finding',
        description='A test finding description',
        evidence='Test evidence',
        recommendation='Test recommendation',
    )


@pytest.fixture
def sample_findings():
    """Return a list of sample findings across severities."""
    return [
        Finding('CRITICAL', 'Critical issue', 'Critical desc', 'ev', 'fix it'),
        Finding('HIGH', 'High issue', 'High desc', 'ev', 'fix it'),
        Finding('MEDIUM', 'Medium issue', 'Medium desc', 'ev', 'fix it'),
        Finding('LOW', 'Low issue', 'Low desc', 'ev', 'fix it'),
        Finding('INFO', 'Info issue', 'Info desc', 'ev', 'fix it'),
    ]
