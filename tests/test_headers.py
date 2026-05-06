"""Tests for HTTP Headers check module."""

from scanner.checks.headers import run


class TestHeadersCheck:
    """Test the headers check with various response configurations."""

    def test_missing_all_headers(self, mock_session, mock_response):
        """All security headers absent -> multiple findings."""
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        titles = [f.title for f in findings]
        assert 'Missing HSTS Header' in titles
        assert 'Missing Content-Security-Policy' in titles
        assert 'Missing X-Frame-Options' in titles
        assert 'Missing X-Content-Type-Options' in titles

    def test_hsts_present(self, mock_session, mock_response):
        """HSTS properly configured -> INFO-level finding."""
        mock_response.headers = {
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        }
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        hsts_findings = [f for f in findings if 'HSTS' in f.title]
        assert len(hsts_findings) == 1
        assert hsts_findings[0].severity == 'INFO'

    def test_hsts_max_age_zero(self, mock_session, mock_response):
        """HSTS max-age=0 -> HIGH severity."""
        mock_response.headers = {
            'Strict-Transport-Security': 'max-age=0',
        }
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        hsts_findings = [f for f in findings if 'max-age' in f.title.lower()]
        assert len(hsts_findings) >= 1
        assert hsts_findings[0].severity == 'HIGH'

    def test_csp_unsafe_inline(self, mock_session, mock_response):
        """CSP with unsafe-inline -> MEDIUM severity."""
        mock_response.headers = {
            'Content-Security-Policy': "default-src 'self' 'unsafe-inline'",
        }
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        csp_findings = [f for f in findings if 'CSP' in f.title and 'Unsafe' in f.title]
        assert len(csp_findings) >= 1
        assert csp_findings[0].severity == 'MEDIUM'

    def test_x_frame_options_deny(self, mock_session, mock_response):
        """X-Frame-Options: DENY -> no finding for missing."""
        mock_response.headers = {'X-Frame-Options': 'DENY'}
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        xfo = [f for f in findings if 'X-Frame-Options' in f.title]
        assert len(xfo) == 0

    def test_request_error(self, mock_session):
        """Connection error handled gracefully."""
        import requests
        mock_session.get.side_effect = requests.RequestException('Connection refused')
        findings = run('https://example.com', mock_session)
        assert len(findings) == 1
        assert 'Error' in findings[0].title
