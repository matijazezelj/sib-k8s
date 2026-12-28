"""Before/after contract tests, including explicit (not hidden) baseline defects."""
import json
import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.config import ObfuscationLevel
from src.obfuscator import Obfuscator
from tests.secret_pattern_cases import cases
from tests.secret_pattern_matrix import observe

ROOT = Path(__file__).resolve().parents[2]
DATA = json.loads((ROOT / "docs/secret-patterns-regression.json").read_text())
RECORDS = {(r["pattern"], r["case"]): r for r in DATA["cases"]}
PHASE = os.environ.get("SECRET_PATTERN_PHASE", "after")
assert PHASE in {"before", "after"}
FIXTURES = cases()
IDS = [f"{f['pattern']}/{f['case']}" for f in FIXTURES]


def test_inventory_and_order():
    actual = [(n, label) for n, _, label in Obfuscator.SECRET_PATTERNS]
    assert actual == [(r["name"], r["label"]) for r in DATA["patterns"]]
    assert len(actual) == 41
    assert len([n for n, _ in actual if n != "generic_token_field"]) == 40
    assert {f["pattern"] for f in FIXTURES} == {n for n, _ in actual}
    assert len(RECORDS) == len(FIXTURES)
    for name, _ in actual:
        assert any(f["expected"] for f in FIXTURES if f["pattern"] == name)
        assert any(not f["expected"] for f in FIXTURES if f["pattern"] == name)


@pytest.mark.parametrize("fixture", FIXTURES, ids=IDS)
def test_recorded_before_after(fixture):
    record = RECORDS[fixture["pattern"], fixture["case"]]
    assert observe(Obfuscator, fixture) == record[PHASE]
    # Compare covered character positions, not merely a boolean: do not leave a
    # suffix unredacted while still reporting 'detected'.
    def positions(observation):
        return {i for start, end in observation["spans"] for i in range(start, end)}
    assert positions(record["before"]) <= positions(record["after"])
    if record["before"]["pipeline_changed"]:
        assert record["after"]["pipeline_changed"]
    if not record["before"]["pipeline_input_retained"]:
        assert not record["after"]["pipeline_input_retained"]


@pytest.mark.parametrize("fixture", FIXTURES, ids=IDS)
def test_intended_detection(fixture, request):
    key = fixture["pattern"], fixture["case"]
    azure_failures = {"positive", "lower-case", "upper-case", "quoted-boundary", "repeated", "generic-overlap"}
    if key[0] == "azure_storage_key" and key[1] in azure_failures:
        request.node.add_marker(pytest.mark.xfail(reason="UNRESOLVED baseline defect: word boundary after == misses normal termination", strict=True))
    if key == ("gitlab_runner", "modern-prefix"):
        request.node.add_marker(pytest.mark.xfail(reason="UNRESOLVED baseline defect: legacy GR prefix excludes modern glrt tokens", strict=True))
    if PHASE == "before" and key == ("private_key", "new-algorithm"):
        request.node.add_marker(pytest.mark.xfail(reason="Baseline header allowlist excludes additional private-key algorithm names", strict=True))
    assert observe(Obfuscator, fixture)["detected"] == fixture["expected"]


@pytest.mark.xfail(reason="UNRESOLVED baseline defect: final word boundary leaves base64 padding", strict=True)
@pytest.mark.parametrize("name", ["aws_session_token", "basic_auth"])
def test_complete_padding_redaction(name):
    fixture = next(f for f in FIXTURES if f["pattern"] == name and f["case"] == "padding")
    # Keep intended full-redaction coverage visible instead of redefining a
    # padded credential as a positive partial match.
    assert observe(Obfuscator, fixture)["full_match"]


@pytest.mark.parametrize("level", list(ObfuscationLevel))
def test_end_to_end_generic_and_identifier_redaction(level):
    fake = "FAKE_NOT_A_TOKEN"
    token = "ghp_" + "A" * 36
    obfuscator = Obfuscator(level)
    text = f"api_key={fake} token={token} user=synthetic-user namespace=synthetic-ns from 192.0.2.1"
    output = obfuscator.obfuscate_text(text)
    assert fake not in output and token not in output
    assert "[REDACTED-TOKEN]" in output
    assert "[REDACTED-GITHUB-TOKEN]" in output
    if level != ObfuscationLevel.MINIMAL:
        assert "192.0.2.1" not in output
    if level == ObfuscationLevel.PARANOID:
        assert "synthetic-user" not in output and "synthetic-ns" not in output
    # Kubernetes Secret identity is deliberately not a generic credential.
    minimal = Obfuscator(ObfuscationLevel.MINIMAL)
    assert minimal.obfuscate_text("secret=db-credentials") == "secret=db-credentials"
