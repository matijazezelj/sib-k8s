# OSV-SCALIBR derived-expression attribution

Copyright 2026 Google LLC

Selected expressions derive from Google OSV-SCALIBR, pinned at
`49ec7913b240c7073c2eda87acf298d6050991bb`:

- `veles/secrets/gcpoauth2client/detector.go`: `clientIDRe` and `clientSecretRe`,
  adapted for `google_oauth_id` and `google_oauth_secret`.
- `veles/secrets/discordbottoken/detector.go`: the three-segment branch of
  `tokenRe`, adapted for `discord_bot_token`.

Source: https://github.com/google/osv-scalibr/tree/49ec7913b240c7073c2eda87acf298d6050991bb

These source files are licensed under the Apache License, Version 2.0.
The complete pinned upstream LICENSE (including its additional, separately
scoped notices) is reproduced in [LICENSE](LICENSE). No upstream NOTICE file
was present in the pinned tree. A second exact license copy under
`analyzer/src/third_party/osv-scalibr/LICENSE` travels with the Docker source
copy; copyright, source pin and modification notice are also in the module.

**Modified for SIB-K8s:** token cores are ported to Python, pairing/context
requirements are omitted, global IGNORECASE and legacy word boundaries remain,
and existing prefix/body-length policies are retained. The Discord MFA branch
is not adopted. Upstream maxima are not used to truncate existing coverage.
The precise adaptations appear in `docs/SECRET-PATTERNS.md` and the provenance
JSON. These are modified expressions, not unchanged upstream detectors.

This notice does not relicense unrelated first-party code or resolve the
provenance of expressions marked UNRESOLVED. Historical-code visibility and
compatibility adaptations preclude any clean-room claim.
