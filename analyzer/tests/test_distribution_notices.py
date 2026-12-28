"""Distribution notices must survive the Dockerfile's analyzer-only context."""
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[2]

@pytest.mark.parametrize('upstream', ['gitleaks', 'osv-scalibr'])
@pytest.mark.parametrize('filename', ['LICENSE', 'NOTICE.md'])
def test_distribution_notices(upstream, filename):
    original = ROOT / 'third_party' / upstream / filename
    bundled = ROOT / 'analyzer/src/third_party' / upstream / filename
    assert original.read_bytes() == bundled.read_bytes()
