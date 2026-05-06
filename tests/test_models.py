"""Tests for shared models and utilities."""

from scanner.models import Finding, create_session


class TestFinding:
    """Verify the Finding namedtuple works as expected."""

    def test_creation(self):
        f = Finding('HIGH', 'Test', 'Desc', 'Evidence', 'Recommendation')
        assert f.severity == 'HIGH'
        assert f.title == 'Test'
        assert f.description == 'Desc'
        assert f.evidence == 'Evidence'
        assert f.recommendation == 'Recommendation'

    def test_unpacking(self):
        f = Finding('LOW', 'Title', 'Desc', 'Evidence', 'Rec')
        sev, title, desc, ev, rec = f
        assert sev == 'LOW'
        assert title == 'Title'
        assert desc == 'Desc'
        assert ev == 'Evidence'
        assert rec == 'Rec'

    def test_immutable(self):
        f = Finding('INFO', 'T', 'D', 'E', 'R')
        import pytest
        with pytest.raises(AttributeError):
            f.severity = 'HIGH'


class TestCreateSession:
    """Verify the session factory."""

    def test_session_has_user_agent(self):
        session = create_session()
        ua = session.headers.get('User-Agent', '')
        assert 'Mozilla' in ua
        assert 'Windows' in ua

    def test_session_is_new_instance(self):
        s1 = create_session()
        s2 = create_session()
        assert s1 is not s2
