# Secret-pattern provenance and regression review

**Partial remediation — owner review required; 24 entries remain UNRESOLVED.**
This is not a license clearance, independent-provenance certification, or clean-room implementation.
Do not merge or release v0.1.1 without the owner's review.

## Scope and evidence

Baseline: [`c4c1e112de41afb027c5afaad919864f28d5d3aa`](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py). The historical review names **40** entries.
Current main has **41**: it additionally includes `generic_token_field`. All 41 remain in
the same order with the same labels; the generic entry is unchanged and tested too.
No rule is dropped, disabled, or reclassified. Identifier/privacy redaction remains in place.

The baseline list-wide comment credited [TruffleHog detectors](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors)
(AGPL-3.0), without per-pattern revisions. That historical attribution is retained here as
an unresolved provenance fact, not erased by changing regex syntax. The reviewing assistant
has seen the old implementation; neither different syntax nor passing tests establishes independent origin.

**16 replacements derive from Gitleaks MIT rules** at [`5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml).
Copyright (c) 2019 Zachary Rice. See the [complete MIT notice](../third_party/gitleaks/LICENSE)
and [attribution](../third_party/gitleaks/NOTICE.md). The full notice is also embedded in
the module so the existing Docker source-copy step carries it into analyzer images.
Pinned config and LICENSE bytes were
checked against the reused research artifacts. Exact rule IDs and original upstream expressions
are recorded in [the provenance JSON](secret-patterns-provenance.json).
There are **0 vendor-format replacements** and **24 retained UNRESOLVED entries**.
The latter are intentionally not presented as cleared by the Gitleaks license.

Upstream rules are not installed as a scanner. The adaptations preserve the existing
case-insensitive, context-free redaction contract: no entropy filters, allowlists, keyword
prefilters or network validation. Captures used only for grouping may become noncapturing;
replacement continues to use the entire match. Several derived expressions necessarily
retain the old match language. Source mapping and permission to adapt MIT code do not prove
the origin or legal status of the historical code or every compatibility choice.

## Before/after regression coverage

[Machine-readable observations](secret-patterns-regression.json) contain **380 synthetic cases**
for all 41 entries: explicit positives/near-miss negatives, case variants, quoted boundaries,
repeated values, generic overlap, prefix/format variants, padding and header cases.
The fixture source builds repetitive fake strings at runtime; it never uses real credentials
or calls a provider. The matrix contains spans/labels, not assembled token strings.

Both baseline and new implementation execute the same cases through individual regexes and
the real `obfuscate_text` pipeline. Tests compare match character positions, not just a detection
boolean; they check inventory, labels/order, generic overlap and end-to-end generic/identifier redaction.
The matrix is a finite regression corpus, not proof of equivalence for all strings.

**0 lost detections or shortened covered spans. One changed case:** `private_key/new-algorithm`
is newly detected. The source change broadens the header alphabet to the upstream 0–100-character
algorithm field (including multiple spaces, digits, underscore and hyphen); it still requires
`PRIVATE KEY`, preserves header-only matching, and runs after full-content matching. This can
increase false positives on unusual private-key-like headers and requires owner review.
All other recorded observations are unchanged. Existing permissive/false-positive behaviour is
not silently tightened, including certificate redaction by `private_key_content`.

### Baseline defects retained, not hidden

- `azure_storage_key`: ending `\b` after `==` misses ordinarily terminated base64 values.
  Six positive fixture variants expose this. The odd legacy following-word case still matches.
- `gitlab_runner`: the legacy `GR1348941` rule misses modern `glrt-` tokens. The candidate
  Gitleaks rule has the opposite prefix scope; a straight swap would reduce legacy coverage.
- `aws_session_token` and `basic_auth`: ending word boundary leaves trailing `=` padding
  outside the redacted match. Separate whole-value assertions expose this, despite detection succeeding.
- `private_key`: baseline excludes additional algorithm names; the new upstream-derived header
  addresses this case. The baseline run expects this failure; the after run must pass it.

These are explicit **strict xfails**, not weakened positive fixtures or unreported passes.
Before: 10 expected failures. After: 9 expected failures. Fixing retained expressions before
establishing a source would falsely suggest that provenance had been resolved; they are left
unchanged for the owner's follow-up decision. Other legacy boundary/length policy may also
have false positives/negatives beyond this corpus.

## Per-pattern disposition

`G` means Gitleaks MIT-derived replacement at the pinned SHA above; `U` means **UNRESOLVED**
and retained byte-for-byte from the linked baseline, not a licensed-source claim.
All rows require owner review. Source IDs map to the pinned config, not floating master.

| Pattern | Source/status | Adaptations / unresolved blocker | Behaviour vs baseline |
|---|---|---|---|
| `aws_access_key` | G: `aws-access-token` | Retain legacy AWS identifier prefixes and digits 0,1,8,9; no entropy filtering. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `aws_session_token` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | Existing defect retained: ending word boundary leaves trailing base64 padding outside the match. |
| `aws_mws_key` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `gcp_service_account` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `google_api_key` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `google_oauth_id` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `google_oauth_secret` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `azure_storage_key` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | Existing defect retained: word boundary after == prevents matching a normally terminated key, but matches when a word character follows the padding. |
| `azure_sas_token` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `github_fine_grained` | G: `github-fine-grained-pat` | Split upstream 82-character word body into the existing 22/underscore/59 layout; keep word boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `github_pat` | G: `github-pat`, `github-oauth`, `github-app-token`, `github-refresh-token` | Union five prefixes; retain unbounded legacy length and word boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `gitlab_pat` | G: `gitlab-pat` | Use legacy ASCII body (plus Python IGNORECASE equivalences), unbounded length, and word boundaries rather than Unicode word characters. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `gitlab_pipeline` | G: `gitlab-ptt` | Retain legacy alphanumeric body, not upstream hexadecimal-only body; keep boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `gitlab_runner` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | Candidate gitlab-runner-authentication-token uses glrt-, whereas the legacy rule uses GR1348941. Replacing it would drop the legacy prefix; no documented legacy vendor format established in the reused review. | Existing defect retained: modern glrt- prefix is not detected by this rule. |
| `slack_webhook` | G: `slack-webhook-url` | Use existing HTTPS services T/B layout, literal dots, and unbounded team/channel lengths; no global 56-character upper bound. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `slack_bot_token` | G: `slack-bot-token` | Retain legacy separated 24-character final body and word boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `slack_user_token` | G: `slack-user-token` | Retain xoxp prefix, hexadecimal 32-character body and word boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `slack_app_token` | G: `slack-app-token` | Use ASCII digits and legacy length minima/final length; retain boundaries. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `discord_webhook` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `discord_bot_token` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | Candidate discord-api-token detects an assignment-context 64-character hexadecimal token, not this three-segment bot token. It is not a drop-in source for this expression. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `stripe_secret_key` | G: `stripe-access-token` | Keep test/live environments, legacy minimum 24 and no maximum; substitute word boundaries for upstream delimiter consumption. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `stripe_pub_key` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `twilio_api_key` | G: `twilio-api-key` | Keep word boundaries; global IGNORECASE remains in effect. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `twilio_account_sid` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `npm_token` | G: `npm-access-token` | Replace consumed trailing delimiter with legacy word boundary; retain IGNORECASE; omit entropy/allowlists. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `pypi_token` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | Candidate PyPI rule requires a macaroon prefix and a bounded body; the legacy rule accepts any 50+ character body. The documented basis for that broader legacy format remains unresolved. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `digitalocean_pat` | G: `digitalocean-pat` | Replace consumed trailing delimiter with legacy word boundary; retain IGNORECASE. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `sendgrid_api_key` | G: `sendgrid-api-token` | Split upstream 66-character body at legacy dot position, retain legacy alphabet and boundaries; global IGNORECASE replaces inline Go flag. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `sentry_dsn` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `postgres_uri` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `mysql_uri` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `mongodb_uri` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `redis_uri` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `jwt` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `bearer_token` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `basic_auth` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | Existing defect retained: ending word boundary leaves trailing base64 padding outside the match. |
| `private_key_content` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | Candidate private-key requires PRIVATE KEY and a minimum body length. Legacy content rule also redacts certificates and other BEGIN/END blocks of any nonempty permitted body; that extra coverage must not be dropped. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `private_key` | G: `private-key` | Use upstream header only (existing header-only redaction); retain separate legacy full-content rule. Broadens header algorithm names. | Broadened: additional header algorithm names (0–100 characters in the upstream header alphabet) now redact, including the synthetic FAKE algorithm. Existing header labels/order and full-content precedence unchanged. |
| `password_field` | U: **UNRESOLVED**, [baseline](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | No appropriately licensed replacement or vendor-documented token format was established in the reused review. Existing expression retained pending a documented source and owner review. | No detection, match-span, or pipeline-label difference on the committed corpus. |
| `telegram_bot_token` | G: `telegram-bot-api-token` | Remove assignment context and required A first character, retain legacy ID lengths and word boundaries; global IGNORECASE. | No detection, match-span, or pipeline-label difference on the committed corpus. |

### Additional current-main entry

`generic_token_field` is outside the historical 40-entry provenance review and is retained
unchanged, with positive/negative, JSON, overlap, case and Kubernetes Secret-name coverage.
This scope distinction is not a provenance certification for that entry.

## Reproduction

Use Python 3.11 in an isolated venv and install `analyzer/requirements.txt` plus `pytest`.
Python 3.14 cannot build this project's pinned pydantic-core; no dependency pins were changed.

```sh
python analyzer/tests/secret_pattern_matrix.py --check
python -m pytest -q analyzer/tests
```

The matrix command needs the pinned baseline commit in local Git history. It reads the
baseline module with `git show`, runs it, and compares deterministic observations. Tests
normally require neither Git nor network. For a detached baseline worktree, copy the new
three test modules and matrix there, then run `SECRET_PATTERN_PHASE=before python -m pytest
-q analyzer/tests`; the module under test must be that worktree's unmodified baseline module.
The phase variable chooses which recorded observations to assert; it does not swap source code.
Exact executed commands/output are included in the draft PR body.

Root `LICENSE` and all `rules/k8s_audit_rules*.yaml` are untouched; Falco notices are
preserved byte-for-byte. This work does not merge, tag, or release anything.
