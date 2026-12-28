"""Reproduce the matrix against an immutable Git baseline (no network access)."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import types

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "analyzer"))
from src.config import ObfuscationLevel
from src.obfuscator import Obfuscator
from tests.secret_pattern_cases import cases

BASE = "c4c1e112de41afb027c5afaad919864f28d5d3aa"
MATRIX = ROOT / "docs/secret-patterns-regression.json"


def surviving_origins(cls, text):
    """Replay substitutions with origin indices; verify against real output."""
    origins = list(range(len(text)))
    for _, pattern, label in cls.SECRET_PATTERNS:
        pieces, positions, last = [], [], 0
        for match in re.finditer(pattern, text, re.IGNORECASE):
            pieces.extend([text[last:match.start()], f"[REDACTED-{label}]"])
            positions.extend(origins[last:match.start()])
            positions.extend([None] * len(f"[REDACTED-{label}]"))
            last = match.end()
        pieces.append(text[last:])
        positions.extend(origins[last:])
        text, origins = "".join(pieces), positions
    original_only = "".join(char if origin is not None else "\x00" for char, origin in zip(text, origins))
    return text, {i for i in origins if i is not None}, original_only


def observe(cls, fixture):
    name = fixture["pattern"]
    pattern = next(p for n, p, _ in cls.SECRET_PATTERNS if n == name)
    text = fixture["text"]
    matches = list(re.finditer(pattern, text, re.IGNORECASE))
    output = cls(ObfuscationLevel.MINIMAL).obfuscate_text(text)
    replay, origins, original_only = surviving_origins(cls, text)
    assert replay == output, "Origin tracking must agree with real obfuscate_text"
    secret_indices = {i for start, end in fixture["secret_ranges"] for i in range(start, end)}
    secret_values = [text[start:end] for start, end in fixture["secret_ranges"]]
    windows = {value[i:i + 8] for value in secret_values for i in range(len(value) - 7)}
    # Store counts/positions only, never assembled credential-shaped strings.
    return {
        "remaining_secret_indices": sorted(origins & secret_indices),
        "secret_value_retained": any(value in output for value in secret_values),
        "raw_output_8gram_count": sum(fragment in output for fragment in windows),
        "leaked_8gram_count": sum(fragment in original_only for fragment in windows),
        "spans": [list(m.span()) for m in matches],
        "detected": bool(matches),
        "full_match": bool(re.fullmatch(pattern, text, re.IGNORECASE)),
        "pipeline_changed": output != text,
        "pipeline_labels": re.findall(r"\[REDACTED-([^\]]+)\]", output),
        "pipeline_input_retained": text in output,
    }


def baseline_class():
    source = subprocess.check_output(
        ["git", "show", f"{BASE}:analyzer/src/obfuscator.py"], cwd=ROOT, text=True
    )
    module = types.ModuleType("src._regression_baseline")
    module.__package__ = "src"
    exec(compile(source, f"{BASE}:obfuscator.py", "exec"), module.__dict__)
    return module.Obfuscator


def build():
    before = baseline_class()
    assert [(n, label) for n, _, label in before.SECRET_PATTERNS] == [
        (n, label) for n, _, label in Obfuscator.SECRET_PATTERNS
    ]
    records = []
    for fixture in cases():
        records.append({
            "pattern": fixture["pattern"], "case": fixture["case"],
            "expected_detection": fixture["expected"],
            "before": observe(before, fixture), "after": observe(Obfuscator, fixture),
        })
    return {
        "schema_version": 2,
        "positive_case_count": sum(f["expected"] for f in cases()),
        "negative_case_count": sum(not f["expected"] for f in cases()),
        "base_sha": BASE,
        "flags": "re.IGNORECASE (production behaviour)",
        "scope": "40 historical entries plus current-main generic_token_field (41 total)",
        "fixture_sha256": hashlib.sha256(Path(__file__).with_name("secret_pattern_cases.py").read_bytes()).hexdigest(),
        "patterns": [{"name": n, "label": label,
                      "before_regex_sha256": hashlib.sha256(p.encode()).hexdigest(),
                      "after_regex_sha256": hashlib.sha256(after.encode()).hexdigest()}
                     for (n, p, label), (_, after, _) in zip(before.SECRET_PATTERNS, Obfuscator.SECRET_PATTERNS)],
        "cases": records,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare rather than overwrite")
    args = parser.parse_args()
    data = build()
    encoded = json.dumps(data, indent=2) + "\n"
    if args.check:
        assert MATRIX.read_text() == encoded, "Matrix is stale; regenerate and review differences"
    else:
        MATRIX.parent.mkdir(parents=True, exist_ok=True)
        MATRIX.write_text(encoded)
    lost = [r for r in data["cases"] if r["before"]["detected"] and not r["after"]["detected"]]
    changed = [r for r in data["cases"] if r["before"] != r["after"]]
    print(f"{len(data['patterns'])} patterns; {len(data['cases'])} cases; {len(lost)} lost detections; {len(changed)} changed observations")
    assert not lost
