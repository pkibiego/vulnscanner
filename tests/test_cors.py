"""Tests for CORS check module."""

from scanner.checks.cors import check_cors, run


class TestCorsCheck:
    """Test CORS detection."""

    def test_wildcard_origin(self, mock_session, mock_response):
        """Access-Control-Allow-Origin: * -> MEDIUM finding."""
        mock_response.headers = {'Access-Control-Allow-Origin': '*'}
        mock_session.get.return_value = mock_response
        mock_session.options.return_value = mock_response
        findings = run('https://example.com', mock_session)
        assert any('wildcard' in f.title.lower() or 'all origin' in f.title.lower() for f in findings)

    def test_reflected_origin(self, mock_session, mock_response):
        """Origin reflected back -> HIGH finding."""
        mock_response.headers = {'Access-Control-Allow-Origin': 'https://evil.com'}
        mock_session.get.return_value = mock_response
        mock_session.options.return_value = mock_response
        findings = run('https://example.com', mock_session)
        reflected = [f for f in findings if 'reflect' in f.title.lower() or 'arbitrary' in f.title.lower()]
        assert len(reflected) >= 1

    def test_no_cors_headers(self, mock_session, mock_response):
        """No CORS headers -> no findings."""
        mock_session.get.return_value = mock_response
        mock_session.options.return_value = mock_response
        findings = run('https://example.com', mock_session)
        cors_findings = [f for f in findings if 'CORS' in f.title]
        assert len(cors_findings) == 0
