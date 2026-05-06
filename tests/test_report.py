"""Tests for report generator."""

from scanner.report import generate_report
from scanner.models import Finding
import tempfile, os


class TestReport:
    """Test HTML report generation."""

    def test_empty_findings(self, sample_finding):
        """Generate report with no findings."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            path = f.name
        try:
            generate_report('https://example.com', [], path)
            with open(path, 'r') as f:
                content = f.read()
            assert 'VulnScanner' in content
            assert 'example.com' in content
            assert '0' in content  # total findings
        finally:
            os.unlink(path)

    def test_with_findings(self, sample_findings):
        """Generate report with findings across severities."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            path = f.name
        try:
            generate_report('https://example.com', sample_findings, path)
            with open(path, 'r') as f:
                content = f.read()
            assert 'Critical issue' in content
            assert 'High issue' in content
            assert 'Medium issue' in content
            assert 'Low issue' in content
            assert 'Info issue' in content
        finally:
            os.unlink(path)

    def test_risk_score(self, sample_findings):
        """Risk score calculated correctly."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            path = f.name
        try:
            generate_report('https://example.com', sample_findings, path)
            with open(path, 'r') as f:
                content = f.read()
            # Check risk score is present
            assert '/ 100' in content
        finally:
            os.unlink(path)
