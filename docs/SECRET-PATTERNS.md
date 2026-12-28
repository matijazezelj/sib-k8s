# Secret-pattern provenance and regression review

**Draft; owner review required. Four entries remain UNRESOLVED.** No merge or v0.1.1 release is authorized.
This record documents replacement sources and compatibility choices; it is not legal clearance,
a clean-room claim, or certification of the historical code's independent provenance.

## All 41 entries accounted for

Baseline: `c4c1e112de41afb027c5afaad919864f28d5d3aa`. First-pass head: `9653b01024589991cc502ac04f90dfe8f179a182`.
The original review named 40 patterns. Main additionally has `generic_token_field`.
The first-pass provenance JSON omitted its individual row; this pass corrects that accounting.

**18 Gitleaks MIT-derived + 3 OSV-SCALIBR Apache-derived + 15 documented-format +
1 first-party repository addition + 4 unresolved = 41.**
Reconciled before → after: Gitleaks 16 → 18; OSV-SCALIBR 0 → 3; documented-format 0 → 15;
first-party addition 1 → 1 (formerly outside the JSON rows); unresolved 24 → 4.
All names, labels and ordering remain. No entry is dropped, disabled or reclassified.

`generic_token_field` was added in [ce00ebe61dc88d59f1182a217aad64450a35a423](https://github.com/matijazezelj/sib-k8s/commit/ce00ebe61dc88d59f1182a217aad64450a35a423),
Git author **Matija Žeželj**, **2026-12-23T21:45:02+01:00**, subject
“fix: redact generic API key and token fields”. The commit records a coauthor trailer
**Claude Opus 5.6 &lt;noreply@anthropic.com&gt;**. Verified with `git log -S`, `git blame`
and `git show --format=fuller`. FIRST_PARTY_REPOSITORY_ADDITION records repository origin,
not proof of sole authorship or rights; the expression is unchanged.

## Source preference and implementation process

1. Gitleaks MIT at [`5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`](https://github.com/gitleaks/gitleaks/tree/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c)
   was checked first. Complete [MIT license](../third_party/gitleaks/LICENSE),
   copyright and [attribution](../third_party/gitleaks/NOTICE.md) are preserved; the notice
   is also embedded in the module so container/source copies retain it.
2. Where Gitleaks did not fit, Google OSV-SCALIBR Apache-2.0 at
   [`49ec7913b240c7073c2eda87acf298d6050991bb`](https://github.com/google/osv-scalibr/tree/49ec7913b240c7073c2eda87acf298d6050991bb) supplies the Google OAuth
   client ID/secret and Discord bot token cores. Copyright 2026 Google LLC.
   [Complete pinned license](../third_party/osv-scalibr/LICENSE) and
   [modified-source attribution](../third_party/osv-scalibr/NOTICE.md) are included.
   The complete license is also bundled under `analyzer/src/third_party/osv-scalibr/` for the
   existing Docker source-copy step. The pinned tree had no upstream NOTICE file.
   Upstream itself notes that exact Google OAuth formats lack official documentation;
   these entries reuse licensed implementations rather than claim vendor guarantees.
3. DOCUMENTED_FORMAT entries were **written from the cited specification** (URL and
   exact section below). The previous expressions were seen. The process separated
   documented structure from local compatibility policy, implemented the shape in Python,
   and test-drove it against unchanged fixtures and new format variants. It was not clean-room.
   Numeric length thresholds, permissive legacy alphabets, boundaries and malformed-input
   over-redaction are explicitly local policy where a specification does not guarantee them.

The original list-wide [TruffleHog attribution](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors)
(AGPL-3.0) is a historical provenance fact. Changing syntax or adopting these sources does
not retroactively clear that history. MIT/Apache grants apply to their own material, not
unresolved branches. No entropy/allowlist/keyword gating or network credential validation is introduced.
The entire match is still replaced case-insensitively; these are redactors, not format validators.

## Regression and complete-redaction contract

[The matrix](secret-patterns-regression.json) executes **391 cases**:
**284 positives / false-negative checks** (must detect) and
**107 negatives / false-positive checks** (must not detect).
Every one of 41 entries has both; the table gives individual counts. Original 380 fixture
texts and expectations remain unchanged. New cases cover RFC alphabets, actual JSON/Base64
serialization, padded/symbol tails, SAS query ordering, HTTP DSNs and long PyPI bodies.
All values are synthetic runtime constructions; none is a real or issuer-validated credential.

Zero lost detections and zero shortened covered spans versus the baseline. Tests also trace
original-character provenance through every substitution and verify the traced output equals
actual `obfuscate_text`. For all positive cases, **no original secret character may survive**,
including padding shorter than eight characters; the full synthetic value and every contiguous
8-character window must disappear. Windows of any length ≥8 contain an 8-character window.
All three obfuscation levels are checked for full values and windows. Context-only quotes,
`token=` wrappers, repeat separators, and the Azure following-word sentinel are not secret material.
No credential prefix is intentionally retained.

**Explicit generated-marker exception:** literal `PASSWORD` and `POSTGRES` can occur both in
synthetic input and in newly generated `[REDACTED-PASSWORD]` / `[REDACTED-DB-POSTGRES]` labels.
Those marker-origin letters are not leaked input and are excluded from the material-window check.
The matrix separately records `raw_output_8gram_count`, so this literal overlap is not hidden.
Origin tracking checks every original secret character independently of that exception.
No original-input redaction marker occurs in this corpus. This is finite regression evidence,
not a proof of complete coverage of every real credential format.

### Behavioural changes and baseline defects

There are **18 changed observations** versus baseline.
Baseline leaks original secret material in **17 positive cases**;
remediated leaks in **0**. All detected baseline leaks in this corpus are fixed:

- Azure storage: normal padding termination now matches; specific label wins over generic overlap.
- AWS session and Basic: terminal padding/symbol runs are fully consumed. AWS prefix provenance remains unresolved.
- Bearer: RFC `~`, `+`, `/` and padding no longer leave a token suffix exposed.
- MongoDB/Redis repeated URIs: greedy legacy host matching previously consumed the second scheme,
  leaving its credential tail visible. The match now extends through that slash-separated userinfo
  continuation. This intentionally broadens path-like over-redaction while retaining every old covered span.
- GitLab runner: modern `glrt-` is added; legacy branch is retained and still unsourced.
- SAS: a version-first/query/signature-last shape is added; not every SAS permutation is supported.
- Sentry: HTTP hosted-ingest DSNs are added; hosted key/host restrictions are unchanged.
- The first-pass private-key header expansion is retained; synthetic unfamiliar algorithms can match,
  potentially increasing header false positives. It is not a claim that the fake algorithm exists.

Baseline failures are explicit strict xfails; the remediated suite has none. Missing baseline
variants and unchanged heuristic limitations are not evidence of licensing clearance. Existing
certificate-block redaction and all identity/privacy handling remain. See exact test output in the PR body.

## Per-pattern disposition (all 41)

Status keys: G = GITLEAKS_MIT_DERIVED; A = OSV_SCALIBR_APACHE_DERIVED;
D = DOCUMENTED_FORMAT; F = FIRST_PARTY_REPOSITORY_ADDITION; U = UNRESOLVED.
All rows require owner review. Full source expressions and process records are in
[the provenance JSON](secret-patterns-provenance.json). P/N means required positive/negative checks.

| Pattern | Status | P/N | Sources (exact sections) | Adaptations / unresolved reason | Behaviour vs baseline |
|---|---|---:|---|---|---|
| `aws_access_key` | G | 7/4 | [aws-access-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Retain legacy AWS identifier prefixes and digits 0,1,8,9; no entropy filtering. | No detection, span or pipeline behaviour change on the committed corpus. |
| `aws_session_token` | U | 8/2 | [retained baseline, not a license clearance](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py); [Credentials: SessionToken](https://docs.aws.amazon.com/STS/latest/APIReference/API_Credentials.html#STS-Type-Credentials-SessionToken) | Retain the two legacy prefixes; remove trailing word boundary to consume all existing-alphabet tail characters. Status remains UNRESOLVED. **UNRESOLVED:** AWS STS Credentials documents SessionToken only as an opaque string, not the two legacy encoded prefixes or alphabet. No applicable pinned licensed rule established. Keep the legacy prefix coverage UNRESOLVED; fix terminal padding/symbol leakage without claiming provenance resolution. | Now consumes terminal / + = runs including previously leaked padding and long tails. Legacy prefix provenance remains unresolved. |
| `aws_mws_key` | U | 6/3 | [retained baseline, not a license clearance](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py); [Request example](https://developer.amazon.com/docs/amazon-pay-registration/token-exchange.html) | None. Existing expression retained byte-for-byte; no removal, disabling or reclassification. **UNRESOLVED:** Amazon Pay documents an amzn.mws example, but it does not establish the UUID-shaped suffix used here. No matching pinned licensed rule established. Exact legacy expression retained rather than infer a token specification from an example. | No detection, span or pipeline behaviour change on the committed corpus. |
| `gcp_service_account` | D | 6/2 | [Service account principals](https://cloud.google.com/iam/docs/service-account-overview#service_account_principals) | Written from the documented email identity shape; local/project alphabets and word boundaries remain permissive legacy policy. This is still identity redaction, not replaced by a service-account JSON-only rule. | No detection, span or pipeline behaviour change on the committed corpus. |
| `google_api_key` | G | 6/3 | [gcp-api-key](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Port the MIT token core. Use the existing ASCII alphanumeric/underscore/hyphen alphabet and word boundaries instead of upstream Unicode word characters and consumed delimiters; no entropy/allowlists. | No detection, span or pipeline behaviour change on the committed corpus. |
| `google_oauth_id` | A | 6/2 | [clientIDRe](https://github.com/google/osv-scalibr/blob/49ec7913b240c7073c2eda87acf298d6050991bb/veles/secrets/gcpoauth2client/detector.go) | Port the suffix-based client-ID core; relax numeric prefix from 10-15 to 1+ digits, retain legacy 32-character ASCII/underscore body and word boundaries. Omit pairing and maximum-length policy. | No detection, span or pipeline behaviour change on the committed corpus. |
| `google_oauth_secret` | A | 6/3 | [clientSecretRe](https://github.com/google/osv-scalibr/blob/49ec7913b240c7073c2eda87acf298d6050991bb/veles/secrets/gcpoauth2client/detector.go) | Port the GOCSPX and 28-character token core; retain trailing word boundary and IGNORECASE. Omit client-ID pairing. Upstream explicitly says an exact vendor format is not documented. | No detection, span or pipeline behaviour change on the committed corpus. |
| `azure_storage_key` | D | 7/2 | [Manage storage account access keys](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage); [Encoding the signature](https://learn.microsoft.com/en-us/rest/api/storageservices/authorize-with-shared-key#encoding-the-signature); [4. Base 64 Encoding](https://www.rfc-editor.org/rfc/rfc4648#section-4) | Written from 512-bit keys in Base64: 64 bytes encode as 86 alphabet characters plus ==. Retain leading boundary and case-insensitive matching, remove erroneous trailing word boundary. Not a key validator. | Now detects ordinarily terminated padded keys; the specific AZURE-STORAGE label replaces the generic TOKEN label on the overlap fixture (same entry labels/order, newly effective specific rule). |
| `azure_sas_token` | D | 7/3 | [Specify the signedVersion field; Specify the signature; Specify the access policy](https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas) | Written from documented query fields. Preserve sig-first/numeric-expiry compatibility shape; add sv-first ISO-date version with intermediate name=value pairs and final sig. Not all parameter permutations or URL encodings are covered. | Adds sv-first ISO-date-version query shape with intermediate fields and final signature; original sig-first numeric-expiry shape retained. Extra query-like text may redact. |
| `github_fine_grained` | G | 6/3 | [github-fine-grained-pat](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Split upstream 82-character word body into the existing 22/underscore/59 layout; keep word boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `github_pat` | G | 11/3 | [github-pat](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml); [github-oauth](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml); [github-app-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml); [github-refresh-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Union five prefixes; retain unbounded legacy length and word boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `gitlab_pat` | G | 7/3 | [gitlab-pat](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Use legacy ASCII body (plus Python IGNORECASE equivalences), unbounded length, and word boundaries rather than Unicode word characters. | No detection, span or pipeline behaviour change on the committed corpus. |
| `gitlab_pipeline` | G | 6/3 | [gitlab-ptt](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Retain legacy alphanumeric body, not upstream hexadecimal-only body; keep boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `gitlab_runner` | U | 7/3 | [retained baseline, not a license clearance](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py); [gitlab-runner-authentication-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml); [Token prefixes](https://docs.gitlab.com/security/tokens/#token-prefixes) | Union the retained legacy registration-prefix language with MIT-derived glrt- and 20+ ASCII body; preserve order and label. Modern branch is sourced; legacy branch is not cleared. **UNRESOLVED:** The pinned Gitleaks rule and reviewed vendor/archived token tables establish glrt-, not the legacy GR1348941 plus 20+ body expression. A modern MIT-derived alternative is added, but the retained legacy branch keeps the whole entry UNRESOLVED. | Adds modern glrt- detection without removing GR1348941. Whole entry remains unresolved because the legacy branch is unsourced. |
| `slack_webhook` | G | 7/2 | [slack-webhook-url](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Use existing HTTPS services T/B layout, literal dots, and unbounded team/channel lengths; no global 56-character upper bound. | No detection, span or pipeline behaviour change on the committed corpus. |
| `slack_bot_token` | G | 6/3 | [slack-bot-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Retain legacy separated 24-character final body and word boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `slack_user_token` | G | 7/3 | [slack-user-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Retain xoxp prefix, hexadecimal 32-character body and word boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `slack_app_token` | G | 6/3 | [slack-app-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Use ASCII digits and legacy length minima/final length; retain boundaries. | No detection, span or pipeline behaviour change on the committed corpus. |
| `discord_webhook` | D | 7/2 | [Execute Webhook; Webhook Structure](https://docs.discord.com/developers/resources/webhook#execute-webhook) | Written from ID/token route. Preserve HTTPS, legacy discordapp alias, numeric ID and legacy token alphabet; do not claim those exact length/alphabet restrictions are guaranteed by the vendor. | No detection, span or pipeline behaviour change on the committed corpus. |
| `discord_bot_token` | A | 6/3 | [tokenRe](https://github.com/google/osv-scalibr/blob/49ec7913b240c7073c2eda87acf298d6050991bb/veles/secrets/discordbottoken/detector.go) | Port the three-segment token structure with legacy prefix alternatives and 23+ first-body characters, 6/27 later segments, word boundaries and IGNORECASE. Omit MFA branch and nearby-keyword pairing; no narrowing of original prefixes or lengths. | No detection, span or pipeline behaviour change on the committed corpus. |
| `stripe_secret_key` | G | 7/3 | [stripe-access-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Keep test/live environments, legacy minimum 24 and no maximum; substitute word boundaries for upstream delimiter consumption. | No detection, span or pipeline behaviour change on the committed corpus. |
| `stripe_pub_key` | D | 7/3 | [Publishable keys](https://docs.stripe.com/keys#publishable-keys) | Written from documented test/live publishable prefixes. Retain 24+ alphanumeric body and boundaries as local compatibility heuristics, not vendor-guaranteed lengths. Public identifier redaction is not reclassified. | No detection, span or pipeline behaviour change on the committed corpus. |
| `twilio_api_key` | G | 6/3 | [twilio-api-key](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Keep word boundaries; global IGNORECASE remains in effect. | No detection, span or pipeline behaviour change on the committed corpus. |
| `twilio_account_sid` | D | 6/3 | [Account properties: sid](https://www.twilio.com/docs/iam/api/account#account-properties) | Written from AC + 32 hexadecimal format. Use word rather than whole-string anchors for scanning logs; retain global IGNORECASE and existing identifier label. | No detection, span or pipeline behaviour change on the committed corpus. |
| `npm_token` | G | 6/3 | [npm-access-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Replace consumed trailing delimiter with legacy word boundary; retain IGNORECASE; omit entropy/allowlists. | No detection, span or pipeline behaviour change on the committed corpus. |
| `pypi_token` | G | 7/3 | [pypi-upload-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml); [Using an API token](https://docs.pypi.org/publishing/publishing-to-pypi/#using-an-api-token) | Generalize the MIT macaroon-prefix core using the vendor-documented pypi- prefix. Keep the unbounded 50+ ASCII body and word boundaries so the narrower upstream prefix/1000-character ceiling cannot reduce existing coverage. Body thresholds are local heuristics, not vendor format guarantees. | No detection, span or pipeline behaviour change on the committed corpus. |
| `digitalocean_pat` | G | 6/3 | [digitalocean-pat](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Replace consumed trailing delimiter with legacy word boundary; retain IGNORECASE. | No detection, span or pipeline behaviour change on the committed corpus. |
| `sendgrid_api_key` | G | 6/3 | [sendgrid-api-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Split upstream 66-character body at legacy dot position, retain legacy alphabet and boundaries; global IGNORECASE replaces inline Go flag. | No detection, span or pipeline behaviour change on the committed corpus. |
| `sentry_dsn` | D | 7/2 | [The Parts of the Data Source Name (DSN)](https://docs.sentry.io/concepts/key-terms/dsn-explainer/#the-parts-of-the-data-source-name-dsn) | Written from protocol/public-key/host/project DSN components. Retain 32-hex and hosted ingest-domain policies; add HTTP to HTTPS. Does not claim complete support for self-hosted DSNs or optional secret fields. | Adds HTTP hosted-ingest DSNs; HTTPS and legacy host/key restrictions retained. |
| `postgres_uri` | D | 7/2 | [3.2.1. User Information](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1); [32.1.1.2. Connection URIs](https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS) | Written from userinfo plus postgres/postgresql schemes. Retain nonempty username/password, host and word database component. Legacy broad negated classes, including malformed whitespace, are deliberate over-redaction policy rather than RFC compliance. | No detection, span or pipeline behaviour change on the committed corpus. |
| `mysql_uri` | D | 6/2 | [3.2.1. User Information](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1); [6.2.5. Connecting Using URI-Like Connection Strings](https://dev.mysql.com/doc/refman/8.4/en/connecting-using-uri-or-key-value-pairs.html#connecting-using-uri) | Written from userinfo plus mysql scheme. Retain nonempty username/password, host and word database component; mysqlx is outside existing scope. Legacy broad negated classes are compatibility over-redaction, not RFC compliance. | No detection, span or pipeline behaviour change on the committed corpus. |
| `mongodb_uri` | D | 7/2 | [3.2.1. User Information](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1); [Connection String Formats](https://www.mongodb.com/docs/manual/reference/connection-string/) | Written from userinfo plus mongodb/mongodb+srv. Retain broad legacy component classes. Extend slash-separated credential-bearing continuation so greedy host capture cannot strand the second URI credential tail. This can consume additional path-like material. | Extends a match through slash-separated subsequent credential-bearing authority material. Fixes repeated-URI tail leakage while retaining every baseline-covered character; may redact more path-like content. |
| `redis_uri` | D | 6/2 | [3.2.1. User Information](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1); [Host, port, password, and database](https://redis.io/docs/latest/develop/tools/cli/#host-port-password-and-database) | Written from userinfo plus redis. Retain broad legacy component classes. Extend slash-separated credential-bearing continuation so greedy host capture cannot strand the second URI credential tail. rediss and password-only URLs remain outside the established detector scope. | Extends a match through slash-separated subsequent credential-bearing authority material. Fixes repeated-URI tail leakage while retaining every baseline-covered character; may redact more path-like content. |
| `jwt` | D | 8/2 | [3. JSON Web Token (JWT) Overview](https://www.rfc-editor.org/rfc/rfc7519#section-3); [3.1. JWS Compact Serialization Overview](https://www.rfc-editor.org/rfc/rfc7515#section-3.1) | Written from compact-JWS segmentation and base64url alphabet. Keep eyJ prefix heuristics, zero-length permitted body fragments and legacy extra signature characters + / .; no JSON/signature validation and no new JWE coverage. Gitleaks jwt minimum lengths would lose baseline cases. | No detection, span or pipeline behaviour change on the committed corpus. |
| `bearer_token` | D | 7/3 | [2.1. Authorization Request Header Field](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) | Written from b64token grammar. Retain leading boundary and broad legacy whitespace; consume ~ + / and trailing padding rather than stop at a final word boundary. No issuer or cryptographic validation. | Adds RFC b64token ~ + / and trailing =; fixes partial-redaction tail leakage, broadens accepted alphabet and ending characters. |
| `basic_auth` | D | 9/2 | [2. The Basic Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617#section-2); [4. Base 64 Encoding](https://www.rfc-editor.org/rfc/rfc4648#section-4) | Written from Basic plus Base64 grammar. Retain broad legacy whitespace and permissive body/padding lengths; remove terminal word boundary so / + and = tails redact completely. Does not validate decoded user:password. | Consumes terminal Base64 symbol runs and padding; fixes partial-redaction leakage and broadens ending-character acceptance. |
| `private_key_content` | D | 7/2 | [2. General Considerations](https://www.rfc-editor.org/rfc/rfc7468#section-2) | Written from RFC encapsulation and Base64-like body. Preserve non-key/certificate blocks, mismatched labels, nonempty bodies and broad whitespace/non-hyphen label policy; deliberately not an RFC-validating parser. Gitleaks private-key alone would drop existing coverage. | No detection, span or pipeline behaviour change on the committed corpus. |
| `private_key` | G | 14/2 | [private-key](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Use upstream header only (existing header-only redaction); retain separate legacy full-content rule. Broadens header algorithm names. | First-pass change retained: accepts additional 0-100-character algorithm fields from the MIT header grammar, including synthetic FAKE; potential increased header false positives. |
| `password_field` | U | 7/2 | [retained baseline, not a license clearance](https://github.com/matijazezelj/sib-k8s/blob/c4c1e112de41afb027c5afaad919864f28d5d3aa/analyzer/src/obfuscator.py) | None. Existing expression retained byte-for-byte; no removal, disabling or reclassification. **UNRESOLVED:** Custom alias list, assignment delimiters, quoting and 8-character threshold have no verified licensed implementation or public format specification. Existing expression retained, not relabeled as spec-derived. | No detection, span or pipeline behaviour change on the committed corpus. |
| `telegram_bot_token` | G | 6/2 | [telegram-bot-api-token](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml) | Remove assignment context and required A first character, retain legacy ID lengths and word boundaries; global IGNORECASE. | No detection, span or pipeline behaviour change on the committed corpus. |
| `generic_token_field` | F | 7/3 | [analyzer/src/obfuscator.py: generic_token_field addition](https://github.com/matijazezelj/sib-k8s/commit/ce00ebe61dc88d59f1182a217aad64450a35a423) | Unchanged repository-added catch-all; preserve Kubernetes Secret names and specific-rule precedence. | No detection, span or pipeline behaviour change on the committed corpus. |

## Remaining unresolved decisions

- **aws_session_token**: AWS STS Credentials documents SessionToken only as an opaque string, not the two legacy encoded prefixes or alphabet. No applicable pinned licensed rule established. Keep the legacy prefix coverage UNRESOLVED; fix terminal padding/symbol leakage without claiming provenance resolution.
- **aws_mws_key**: Amazon Pay documents an amzn.mws example, but it does not establish the UUID-shaped suffix used here. No matching pinned licensed rule established. Exact legacy expression retained rather than infer a token specification from an example.
- **gitlab_runner**: The pinned Gitleaks rule and reviewed vendor/archived token tables establish glrt-, not the legacy GR1348941 plus 20+ body expression. A modern MIT-derived alternative is added, but the retained legacy branch keeps the whole entry UNRESOLVED.
- **password_field**: Custom alias list, assignment delimiters, quoting and 8-character threshold have no verified licensed implementation or public format specification. Existing expression retained, not relabeled as spec-derived.


## Accepted false-positive trade-offs

These are engineering recommendations, **not owner approval**. Each of the 18 changed
matrix observations is reviewed individually below. “Accept” means proposed acceptance
for the security-maintenance release; the two URI rows remain **OWNER DECISION REQUIRED**.
Examples are benign descriptions/runtime constructions, not issued credentials.

| Observation | Old → new behaviour | Concrete benign/false-positive example | Assessment and proposed decision |
|---|---|---|---|
| azure_storage_key / positive | Standalone padded key missed → complete redaction | Base64 encoding of 64 zero bytes | Indistinguishable from account-key shape; accept conservative redaction. |
| azure_storage_key / lower-case | Lowercase padded key missed → complete redaction | 86 lowercase letters followed by `==` in a codec test | Same fixed-size shape; accept. |
| azure_storage_key / upper-case | Uppercase padded key missed → complete redaction | 86 uppercase letters followed by `==` in a codec test | Same fixed-size shape; accept. |
| azure_storage_key / quoted-boundary | Quoted padded key missed → value redacted, quotes retained | Quoted Base64 fixture in a log | Narrow value-shaped over-redaction; accept. |
| azure_storage_key / repeated | Both padded keys missed → both redacted | Two Base64 sample blobs | Two bounded values, not surrounding prose; accept. |
| azure_storage_key / generic-overlap | Generic TOKEN label → specific AZURE-STORAGE label | `token=` plus Base64 test blob | Value was already hidden; accept label specificity, no rule reclassification. |
| mongodb_uri / repeated | First greedy match stopped inside next URI → consumes next credential authority | Runtime join of a sample MongoDB URI and `/reference:chapter@example/path` | Can consume benign path/log text because legacy component classes permit whitespace. **Do not accept automatically: owner decision required.** Retain fix pending review rather than silently restore leakage. |
| redis_uri / repeated | First greedy match stopped inside next URI → consumes next credential authority | Runtime join of a sample Redis URI and `/reference:chapter@example/path` | Same broad path/log over-redaction concern. **Owner decision required.** |
| aws_session_token / padding | Terminal `=` retained → padding consumed | Synthetic encoded-prefix sample ending in `=` | Extra consumed material limited to token alphabet; accept, provenance remains unresolved. |
| gitlab_runner / modern-prefix | Modern token missed → glrt- value redacted | Documentation sample built from `glrt-` plus 20 letters | Modern authentication-token-shaped text; accept. Old branch retained. |
| basic_auth / padding | Base64 padding retained → complete value consumed | Documentation `Basic` plus Base64 test user/password | Authentication syntax, including fake examples, should be hidden; accept. |
| private_key / new-algorithm | Unknown algorithm header missed → header redacted | Tutorial header for an invented algorithm, constructed at runtime | Header-only match is bounded, no arbitrary body consumption; accept. Full PEM bodies handled separately. |
| aws_session_token / session-symbol-tail | Trailing `/+=` left behind → consumed | Encoded-prefix test sample with punctuation tail | Token-alphabet continuation; accept. |
| azure_sas_token / version-first | Version-first SAS missed → query through signature redacted | `sv=2026-01-01&sp=r&sig=EXAMPLE` | Requires SAS version and signature names, but can match public examples; accept. Query parameters after signature may remain and are not claimed secret-free. |
| sentry_dsn / http-protocol | HTTP DSN missed → redacted | HTTP DSN in public SDK documentation | Same credential-shaped DSN as HTTPS; accept. |
| basic_auth / basic-symbol-tail | Terminal `/+` retained → consumed | Fake Basic sample ending in `/+` | Both are Base64 characters; accept. |
| bearer_token / b64token-alphabet | Stopped at RFC alphabet characters → complete value consumed | `Bearer example~public/sample+text==` | Auth-scheme-prefixed text, including examples, should be hidden; accept. |
| basic_auth / rfc-user-pass | Encoded user/password padding retained → consumed | Base64 of a synthetic non-secret user/password | Correct RFC7617 padding; accept. |

No fixture-based reduction was introduced. These examples do not establish exhaustive
precision or bounded runtime on adversarial inputs. MongoDB/Redis broadening is a specific
remaining release gate, not silently approved as harmless.

## Outbound provider boundary (security-maintenance evidence)

`analyzer.py:analyze_alert` calls `obfuscate_alert`, builds the analysis prompt, then
`get_provider().analyze`. `llm.py` sends Ollama `/api/generate`, OpenAI-compatible
`/chat/completions` under the configured base URL, or Anthropic `/v1/messages`.
Configuration uses `ANALYZER_LLM_PROVIDER`, `ANALYZER_OLLAMA_URL`,
`ANALYZER_OPENAI_BASE_URL` and `ANALYZER_OBFUSCATION_LEVEL`. Anthropic's SDK supports
`ANTHROPIC_BASE_URL` (used only to redirect the test to loopback); no analyzer-specific
Anthropic base-URL setting exists. Provider API keys are intentionally sent to their
configured provider as authentication; they are not audit-event credentials.

The Helm setting `analysis.obfuscation.level` selects minimal/standard/paranoid;
standard is the default. **All three are intended to redact secrets**. Minimal leaves
non-secret identifying information; standard additionally hashes IP/email/ARN data;
paranoid additionally hashes identifiers/URLs. No level is an intentional secret-leak mode.

`tests/test_outbound_payload.py` runs the real analyzer and all three real provider
clients against a stdlib HTTP server bound to 127.0.0.1. Socket connections to any other
address are rejected. Each provider/level sends 284 realistic synthetic alert variants
covering all 41 patterns, with secrets in output, nested context and command lists.
The 41 primary cases also stress raw rule names, preserved fields and dictionary keys.
Full request bodies, headers and paths/query strings are captured in memory and scanned
as raw and decoded JSON (including system prompts and any arguments). No tool/function
arguments are currently sent; any future fields are included by recursive traversal.
Only redacted findings, lengths and digests are saved, never request bodies.

This test found an additional **metadata/key bypass**: rule names came from the raw alert,
preserved fields skipped redaction, and JSON keys were not scanned. The outbound boundary
now recursively redacts secrets in keys and values before serialization/prompt construction,
without changing the original alert or local result/cache semantics. Identical redacted keys
can collide in the prompt dictionary (loss of analytic context, not secret disclosure).
This boundary change is additional to the 18 regex-matrix observations above.

Baseline main results, per provider: minimal **54/284** leaking requests; standard
**51/284**; paranoid **51/284**. All 41 patterns leak in the metadata/key stress cases.
Remediated: **0/284 at each level for each provider**. Across providers, 2,556 requests
per revision. These counts use full-value/eight-character-window disclosure, not the
separate character-origin test that also catches one-character padding leaks. Fixed
replacement-label word coincidences are exempted as documented above; no secret prefix
is deliberately retained. The corpus is evidence, not a DLP guarantee.

## Reproduction and notices

Use an isolated Python 3.11 venv with unchanged `analyzer/requirements.txt` and pytest:

```sh
python -I analyzer/tests/secret_pattern_matrix.py --check
python -I -m pytest -q analyzer/tests
```

The matrix reads the pinned baseline module from local Git history; tests need no network.
For the baseline run, use a detached worktree at the baseline SHA, copy the new tests and
matrix/provenance JSON there, and run `SECRET_PATTERN_PHASE=before python -I -m pytest -q
analyzer/tests`. The flag chooses recorded expectations, not the implementation. All 380
first-pass cases retain their exact texts and expected booleans. The PR body contains exact
commands/output and CI status.

Root `LICENSE` and `rules/k8s_audit_rules*.yaml` remain byte-identical to baseline, preserving
Falco SPDX/copyright notices. No tag, release or merge is performed. Not merged; v0.1.1 not
released — awaiting owner review.
