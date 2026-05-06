"""Tests for the Common Paths check module."""

from scanner.checks.common_paths import run, check_common_paths


class TestCommonPaths:
    """Test path discovery with mocked responses."""

    def test_robots_txt_found(self, mock_session, mock_response):
        """robots.txt returning 200 -> INFO finding."""

        def side_effect(url, **kwargs):
            if 'robots.txt' in url:
                resp = mock_response
                resp.text = 'User-agent: *\nDisallow: /admin/'
                return resp
            resp = mock_response
            resp.status_code = 404
            resp.text = 'Not Found'
            return resp

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com', mock_session)
        assert any('robots.txt' in f.title for f in findings)

    def test_git_config_exposed(self, mock_session, mock_response):
        """.git/config returning with [core] -> CRITICAL finding."""

        def side_effect(url, **kwargs):
            if '.git/config' in url:
                resp = mock_response
                resp.status_code = 200
                resp.headers = {'Content-Type': 'text/plain'}
                resp.text = '[core]\n\trepositoryformatversion = 0'
                return resp
            resp = mock_response
            resp.status_code = 404
            return resp

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com', mock_session)
        assert any('Git Repository' in f.title for f in findings)

    def test_directory_listing(self, mock_session, mock_response):
        """Directory listing detected -> HIGH finding."""

        def side_effect(url, **kwargs):
            resp = mock_response
            resp.status_code = 200
            resp.headers = {'Content-Type': 'text/html'}
            resp.text = '<html><body><h1>Index of /backup</h1><ul><li>secret.txt</li></ul></body></html>'
            return resp

        mock_session.get.side_effect = side_effect
        findings = run('https://example.com', mock_session)
        assert any('Directory Listing' in f.title for f in findings)

    def test_all_404(self, mock_session, mock_response):
        """All paths return 404 -> no findings."""
        mock_response.status_code = 404
        mock_session.get.return_value = mock_response
        findings = run('https://example.com', mock_session)
        assert len(findings) == 0

    def test_base_root_mode(self, mock_session, mock_response):
        """Base='root' probes domain root regardless of URL path."""
        mock_response.status_code = 404
        mock_session.get.return_value = mock_response
        findings = run('https://example.com/subdir/app', mock_session, base='root')
        # Should have called URLs starting with https://example.com/
        assert len(findings) == 0  # all 404
