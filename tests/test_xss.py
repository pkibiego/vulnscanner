"""Tests for XSS check module."""

from scanner.checks.xss import run


class TestXssCheck:
    """Test XSS detection with various response patterns."""

    def test_no_params_no_findings(self, mock_session, mock_response):
        """URL without query params -> at most INFO finding (forms)."""
        mock_response.text = '<html><body>No forms here</body></html>'
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        xss_findings = [f for f in findings if f.severity != 'INFO']
        assert len(xss_findings) == 0

    def test_reflected_payload(self, mock_session, mock_response):
        """Payload reflected in response -> HIGH finding."""

        # urllib.parse.urlencode encodes '<script>alert(1)</script>' as
        # '%3Cscript%3Ealert%281%29%3C%2Fscript%3E' in the URL
        def side_effect(url, **kwargs):
            resp = mock_response
            # Check for encoded form in URL, then reflect the payload in response body
            if '%3Cscript%3E' in url:
                resp.text = '<html><body><script>alert(1)</script></body></html>'
            else:
                resp.text = '<html><body>Normal</body></html>'
            return resp

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com/page?q=test', mock_session)
        xss_high = [f for f in findings if f.severity == 'HIGH']
        assert len(xss_high) >= 1

    def test_no_reflection(self, mock_session, mock_response):
        """Payload not reflected -> no HIGH findings."""

        def side_effect(url, **kwargs):
            mock_response.text = '<html><body>Normal page content</body></html>'
            return mock_response

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com/page?q=test', mock_session)
        high = [f for f in findings if f.severity == 'HIGH']
        assert len(high) == 0
