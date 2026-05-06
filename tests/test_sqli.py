"""Tests for SQL Injection check module."""

from scanner.checks.sqli import run


class TestSqliCheck:
    """Test SQLi detection with various response patterns."""

    def test_no_params_no_findings(self, mock_session, mock_response):
        """URL without query params -> no findings."""
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        assert len(findings) == 0

    def test_error_indicator_triggers_finding(self, mock_session, mock_response):
        """SQL error in response -> HIGH finding."""

        def side_effect(url, **kwargs):
            resp = mock_response
            # urlencode encodes ' OR 1=1 ' -> '%27+OR+1%3D1+--'
            if 'OR+1%3D1' in url:
                resp.text = 'You have an error in your SQL syntax'
            else:
                resp.text = 'Normal page content'
            return resp

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com/page?id=1', mock_session)
        assert any('SQL Injection' in f.title for f in findings)

    def test_clean_response_no_findings(self, mock_session, mock_response):
        """No SQL errors in response -> no findings."""
        mock_response.text = 'Normal page content with no errors whatsoever'
        mock_session.get.return_value = mock_response
        findings = run('https://example.com/page?id=1', mock_session)
        assert len(findings) == 0

    def test_request_error_skipped(self, mock_session):
        """Request exceptions -> skipped, no crash."""
        import requests
        mock_session.get.side_effect = requests.RequestException('timeout')
        findings = run('https://example.com/page?id=1', mock_session)
        assert len(findings) == 0
