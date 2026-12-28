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
    provenance = json.loads((ROOT / "docs/secret-patterns-provenance.json").read_text())
    assert [(r["pattern"], r["label"]) for r in provenance["patterns"]] == actual
    assert provenance["scope_count"] == sum(provenance["status_counts"].values()) == 41
    for record in provenance["patterns"]:
        relevant = [f for f in FIXTURES if f["pattern"] == record["pattern"]]
        assert record["positive_case_count"] == sum(f["expected"] for f in relevant)
        assert record["negative_case_count"] == sum(not f["expected"] for f in relevant)
        assert record["status"] and record["sources"] and record["implementation_process"]
    for fixture in FIXTURES:
        assert bool(fixture["secret_ranges"]) == fixture["expected"]
        assert "[REDACTED-" not in fixture["text"]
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
    if PHASE == "before" and key[0] == "azure_storage_key" and key[1] in azure_failures:
        request.node.add_marker(pytest.mark.xfail(reason="UNRESOLVED baseline defect: word boundary after == misses normal termination", strict=True))
    if PHASE == "before" and key in {("gitlab_runner", "modern-prefix"), ("azure_sas_token", "version-first"), ("sentry_dsn", "http-protocol")}:
        request.node.add_marker(pytest.mark.xfail(reason="Baseline excludes the documented variant", strict=True))
    if PHASE == "before" and key == ("private_key", "new-algorithm"):
        request.node.add_marker(pytest.mark.xfail(reason="Baseline header allowlist excludes additional private-key algorithm names", strict=True))
    assert observe(Obfuscator, fixture)["detected"] == fixture["expected"]


@pytest.mark.xfail(PHASE == "before", reason="Baseline defect: final word boundary leaves base64 padding", strict=True)
@pytest.mark.parametrize("name", ["aws_session_token", "basic_auth"])
def test_complete_padding_redaction(name):
    fixture = next(f for f in FIXTURES if f["pattern"] == name and f["case"] == "padding")
    # Keep intended full-redaction coverage visible instead of redefining a
    # padded credential as a positive partial match.
    assert observe(Obfuscator, fixture)["full_match"]


# These explicit baseline failures are not learned from the matrix: a newly
# introduced leak must fail, not silently acquire an expected-failure marker.
BASELINE_LEAKS = {
    ("azure_storage_key", case) for case in
    ("positive", "lower-case", "upper-case", "quoted-boundary", "repeated")
} | {
    ("mongodb_uri", "repeated"), ("redis_uri", "repeated"),
    ("aws_session_token", "padding"), ("aws_session_token", "session-symbol-tail"),
    ("basic_auth", "padding"), ("basic_auth", "basic-symbol-tail"), ("basic_auth", "rfc-user-pass"),
    ("gitlab_runner", "modern-prefix"), ("private_key", "new-algorithm"),
    ("azure_sas_token", "version-first"), ("sentry_dsn", "http-protocol"),
    ("bearer_token", "b64token-alphabet"),
}
POSITIVE_FIXTURES = [f for f in FIXTURES if f["expected"]]


@pytest.mark.parametrize("fixture", POSITIVE_FIXTURES,
                         ids=[f"{f['pattern']}/{f['case']}" for f in POSITIVE_FIXTURES])
def test_complete_secret_redaction(fixture, request):
    if PHASE == "before" and (fixture["pattern"], fixture["case"]) in BASELINE_LEAKS:
        request.node.add_marker(pytest.mark.xfail(reason="Baseline leaves original secret material", strict=True))
    result = observe(Obfuscator, fixture)
    # All secret-origin characters must disappear, including tails shorter than
    # eight characters. Marker-origin letters are not leaked input: e.g. the
    # fixed PASSWORD label can coincide with a word in a synthetic value.
    assert result["remaining_secret_indices"] == []
    assert not result["secret_value_retained"]
    assert result["leaked_8gram_count"] == 0
    values = [fixture["text"][start:end] for start, end in fixture["secret_ranges"]]
    for level in ObfuscationLevel:
        output = Obfuscator(level).obfuscate_text(fixture["text"])
        # Only known generated marker strings are exempt from the substring
        # check; original text fixtures never contain any such marker.
        for _, _, label in Obfuscator.SECRET_PATTERNS:
            output = output.replace(f"[REDACTED-{label}]", "\x00")
        for value in values:
            assert value not in output
            assert all(value[i:i + 8] not in output for i in range(len(value) - 7))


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
