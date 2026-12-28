# Gitleaks attribution

Selected secret-redaction expressions in `analyzer/src/obfuscator.py` are adapted
from Gitleaks at commit `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`.

Copyright (c) 2019 Zachary Rice. Licensed under MIT; the complete upstream
notice is in [LICENSE](LICENSE).

Source: https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/config/gitleaks.toml

[Per-pattern source IDs and adaptations](../../docs/SECRET-PATTERNS.md)
distinguish these expressions from retained, unresolved legacy expressions.
Gitleaks entropy thresholds, allowlists, keyword prefilters and validation are
not used: this is case-insensitive log redaction, not the Gitleaks scanner.
No claim is made that historical provenance has been cleared or that this
work is clean-room. No license terms of unrelated files are changed.
