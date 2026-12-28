"""Data obfuscation module for privacy-preserving analysis.

Selected SECRET_PATTERNS expressions derive from Gitleaks (MIT).
Per-pattern scope and adaptations: docs/SECRET-PATTERNS.md.
The following upstream notice applies to those derived expressions;
retained UNRESOLVED legacy expressions are not cleared by this notice.
It is embedded here so source-only/container copies retain attribution.

MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

OSV-SCALIBR-derived google_oauth_id, google_oauth_secret, discord_bot_token:
Copyright 2026 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this material except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied. See the License for the specific language
governing permissions and limitations under the License.
Source: google/osv-scalibr commit 49ec7913b240c7073c2eda87acf298d6050991bb.
Modified for SIB-K8s: Python token cores, no pairing/context requirements,
legacy prefix/length/boundary policy and IGNORECASE; Discord MFA branch omitted.
Complete license: third_party/osv-scalibr/LICENSE (also bundled next to this
module under src/third_party/osv-scalibr/LICENSE for analyzer container copies).
"""

import hashlib
import re
import secrets
from typing import Any, Dict, Optional

from .config import ObfuscationLevel, settings


class Obfuscator:
    """Obfuscates sensitive data based on configured level."""

    # Compiled patterns for network identifiers and Kubernetes resources
    PATTERNS = {
        # IP addresses
        "ipv4": re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
        "ipv6": re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'),

        # Kubernetes resources
        "namespace": re.compile(r'(?:namespace|\bns)["\s]*[:=]["\s]*([a-z0-9-]+)', re.IGNORECASE),
        "pod_name": re.compile(r'pod["\s]*[:=]["\s]*([a-z0-9-]+)', re.IGNORECASE),
        "container_name": re.compile(r'container["\s]*[:=]["\s]*([a-z0-9-]+)', re.IGNORECASE),
        "service_account": re.compile(r'serviceAccount["\s]*[:=]["\s]*([a-z0-9-]+)', re.IGNORECASE),

        # User information
        "email": re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
        "username": re.compile(r'(?:user|username)["\s]*[:=]["\s]*([^\s"\',;()=]+)', re.IGNORECASE),

        # Paths and URLs
        "file_path": re.compile(r'(?:/[a-zA-Z0-9_.-]+)+'),
        "url": re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+'),

        # AWS/Cloud specific
        "aws_account": re.compile(r'\b\d{12}\b'),
        "aws_arn": re.compile(r'arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[a-zA-Z0-9/_-]+'),
    }

    # Secret patterns ordered from most to least specific (avoids false-positive overlap).
    # Gitleaks MIT / OSV-SCALIBR Apache-2.0 rules, cited formats, and UNRESOLVED
    # legacy coverage. Status and source evidence for all 41 entries are in
    # docs/SECRET-PATTERNS.md; full upstream notice:
    # third_party/gitleaks/LICENSE. Historical TruffleHog attribution is recorded
    # in that document, not asserted as the source of the replacements.
    SECRET_PATTERNS = [
        # AWS — specific prefixes first
        ("aws_access_key",       r'\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b', "AWS-KEY"),
        ("aws_session_token",  r'\b(?:FwoGZXIvYXdzE|IQoJb3JpZ2lu)[A-Za-z0-9/+=]+', "AWS-SESSION"),
        ("aws_mws_key",        r'\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', "AWS-MWS"),
        # GCP
        # Written from IAM identity format; API key core derives from Gitleaks.
        ("gcp_service_account", r'\b[a-z0-9-]+@(?:[a-z0-9-]+\.iam\.gserviceaccount\.com)\b', "GCP-SERVICE-ACCOUNT"),
        ("google_api_key",     r'\bAIza[A-Za-z0-9_-]{35}\b', "GOOGLE-API"),
        # OSV-SCALIBR Apache-2.0 token cores, adapted for legacy lengths/boundaries.
        ("google_oauth_id",    r'\b[0-9]+-[a-zA-Z0-9_]{32}\.apps\.googleusercontent\.com\b', "GOOGLE-OAUTH"),
        ("google_oauth_secret", r'\bGOCSPX-[a-zA-Z0-9_-]{28}\b', "GOOGLE-SECRET"),
        # Azure
        ("azure_storage_key",  r'\b[A-Za-z0-9+/]{86}==', "AZURE-STORAGE"),
        ("azure_sas_token",    r'\b(?:sig=[A-Za-z0-9%]+&se=[0-9]+&[A-Za-z0-9&=%]+\b|sv=[0-9]{4}-[0-9]{2}-[0-9]{2}&(?:[A-Za-z][A-Za-z0-9]*=[A-Za-z0-9%:.+_~-]*&)*sig=[A-Za-z0-9%+/=]+)', "AZURE-SAS"),
        # GitHub
        ("github_fine_grained",  r'\bgithub_pat_[0-9a-zA-Z]{22}_[0-9a-zA-Z]{59}\b', "GITHUB-TOKEN"),
        ("github_pat",           r'\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[0-9a-zA-Z]{36,}\b', "GITHUB-TOKEN"),
        # GitLab
        ("gitlab_pat",           r'\bglpat-[0-9a-zA-Z_-]{20,}\b', "GITLAB-TOKEN"),
        ("gitlab_pipeline",      r'\bglptt-[0-9a-zA-Z]{40}\b', "GITLAB-PIPELINE"),
        # Legacy registration-prefix provenance remains UNRESOLVED. The added
        # modern-prefix branch derives from Gitleaks gitlab-runner-authentication-token.
        ("gitlab_runner",      r'\b(?:GR1348941[A-Za-z0-9_-]{20,}|glrt-[0-9A-Za-z_-]{20,})\b', "GITLAB-RUNNER"),
        # Slack
        ("slack_webhook",        r'https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}', "SLACK-WEBHOOK"),
        ("slack_bot_token",      r'\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24}\b', "SLACK-BOT"),
        ("slack_user_token",     r'\bxoxp-(?:[0-9]{10,13}-){3}[0-9a-f]{32}\b', "SLACK-USER"),
        ("slack_app_token",      r'\bxapp-[0-9]-[0-9A-Z]{10,}-[0-9]{10,}-[0-9a-zA-Z]{64}\b', "SLACK-APP"),
        # Discord
        ("discord_webhook",    r'https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+', "DISCORD-WEBHOOK"),
        ("discord_bot_token",  r'\b(?:MTA|MTE|MTI|OT|Nj|Nz|OD)[0-9A-Za-z]{23,}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27}\b', "DISCORD-BOT"),
        # Stripe
        ("stripe_secret_key",    r'\b(?:sk|rk)_(?:test|live)_[0-9a-zA-Z]{24,}\b', "STRIPE-SECRET"),
        ("stripe_pub_key",     r'\bpk_(?:test|live)_[A-Za-z0-9]{24,}\b', "STRIPE-KEY"),
        # Twilio
        ("twilio_api_key",       r'\bSK[0-9a-fA-F]{32}\b', "TWILIO-KEY"),
        ("twilio_account_sid", r'\bAC[0-9a-fA-F]{32}\b', "TWILIO-SID"),
        # Package managers
        ("npm_token",            r'\bnpm_[a-z0-9]{36}\b', "NPM-TOKEN"),
        # Gitleaks PyPI core generalized using PyPI's documented pypi- prefix;
        # preserve the legacy unbounded 50+ body rather than require a macaroon prefix.
        ("pypi_token",         r'\bpypi-[A-Za-z0-9_-]{50,}\b', "PYPI-TOKEN"),
        # DigitalOcean
        ("digitalocean_pat",     r'\bdop_v1_[0-9a-f]{64}\b', "DO-TOKEN"),
        # Sendgrid
        ("sendgrid_api_key",     r'\bSG\.[a-z0-9_-]{22}\.[a-z0-9_-]{43}\b', "SENDGRID-KEY"),
        # Sentry
        ("sentry_dsn",         r'https?://[0-9a-f]{32}@[a-z0-9]+\.ingest\.sentry\.io/[0-9]+', "SENTRY-DSN"),
        # Written from RFC 3986 userinfo + vendor schemes. Deliberately retain
        # legacy permissive component alphabets (these are redactors, not parsers).
        ("postgres_uri",       r'postgres(?:ql)?://(?:[^:]+:[^@]+)@[^/]+/\w+', "DB-POSTGRES"),
        ("mysql_uri",          r'mysql://(?:[^:]+:[^@]+)@[^/]+/\w+', "DB-MYSQL"),
        ("mongodb_uri",        r'mongodb(?:\+srv)?://(?:[^:]+:[^@]+)@[^/]+(?:/+[^:]+:[^@]+@[^/]+)*', "DB-MONGODB"),
        ("redis_uri",          r'redis://(?:[^:]+:[^@]+)@[^/]+(?:/+[^:]+:[^@]+@[^/]+)*', "DB-REDIS"),
        # RFC 7519 compact-JWS shape; permissive legacy alphabet retained.
        ("jwt",                r'\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_./+-]*\b', "JWT"),
        # RFC 6750 b64token and RFC 7617 Base64, including terminal padding.
        ("bearer_token",       r'\bBearer\s+[A-Za-z0-9._~+/-]+=*', "BEARER-TOKEN"),
        ("basic_auth",         r'\bBasic\s+[A-Za-z0-9+/]+=*', "BASIC-AUTH"),
        # RFC 7468 envelopes; keep non-key blocks and lax labels for compatibility.
        ("private_key_content", r'-----BEGIN(?:[^-]+)-----[A-Za-z0-9\s+/=]+-----END(?:[^-]+)-----', "PRIVATE-KEY"),
        ("private_key",          r'-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----', "PRIVATE-KEY"),
        # Password fields
        ("password_field",     r'(password|passwd|pwd|secret_key|auth_key|private_key|encryption_key)[=:]\s*["\']?[^\s"\']{8,}["\']?', "PASSWORD"),
        # Telegram
        ("telegram_bot_token",   r'\b[0-9]{8,10}:[a-z0-9_-]{35}\b', "TELEGRAM-BOT"),
        # Generic key/token fields. Bare "secret" is left out on purpose: Falco's audit
        # rules print Kubernetes Secret names as secret=<name>, which analysis needs.
        ("generic_token_field", r'(api[_-]?key|token|client[_-]?secret)["\']?\s*[=:]\s*["\']?[^\s"\'\[,;&)}]{8,}["\']?', "TOKEN"),
    ]
    
    # Fields that should always be preserved for analysis (structural metadata, not content)
    PRESERVE_FIELDS = {
        "rule", "priority", "time", "source",
        "output_fields.evt.type", "output_fields.syscall.type",
        "output_fields.ka.verb", "output_fields.ka.target.resource",
    }
    
    # Structured fields that hold a name, hashed at the paranoid level.
    NAME_FIELDS = {
        "ka.user.name": "user-", "user.name": "user-", "user.loginname": "user-",
        "ka.target.namespace": "ns-", "k8s.ns.name": "ns-",
        "k8s.pod.name": "pod-", "container.name": "ctr-", "container.id": "ctr-",
        "ka.target.name": "name-", "ka.resp.name": "name-", "ka.req.configmap.name": "name-",
        "ka.req.binding.role": "name-", "ka.req.binding.subjects": "name-",
        "k8s.node.name": "node-", "evt.hostname": "node-", "hostname": "node-",
    }

    # Names that only appear inside request URIs and RBAC authorization reasons.
    URI_NAMES = re.compile(r'/namespaces/([^/?\s"]+)(?:/[^/?\s"]+/([^/?\s"]+))?')
    RBAC_NAMES = re.compile(r'\b(?:RoleBinding|ClusterRoleBinding|Role|ClusterRole|User|Group|ServiceAccount) "([^"]+)"')

    HASHED = re.compile(r'(?:^|:)(?:user|ns|pod|ctr|name|node|ip|ip6|email)-[0-9a-f]{12}(?![\w-])')

    # Well-known names that identify nobody and that analysis depends on.
    BUILTIN_NAMES = {
        "kube-system", "kube-public", "kube-node-lease", "default",
        "root", "cluster-admin", "host", "<NA>", "N/A", "",
    }

    def __init__(self, level: Optional[ObfuscationLevel] = None):
        """Initialize obfuscator with specified level."""
        self.level = level or settings.obfuscation_level
        self._hash_salt = self._generate_salt()

    def _generate_salt(self) -> str:
        """Generate a salt for hashing, random so hashes can't be reversed by guessing inputs."""
        return secrets.token_hex(16)

    def _hash_value(self, value: str, prefix: str = "") -> str:
        """Create a consistent hash for a value."""
        hash_input = f"{self._hash_salt}:{value}"
        hash_value = hashlib.sha256(hash_input.encode()).hexdigest()[:12]
        return f"{prefix}{hash_value}"

    def _obfuscate_secrets(self, text: str) -> str:
        """Redact secrets and credentials. Always applied regardless of level."""
        for _name, pattern, label in self.SECRET_PATTERNS:
            try:
                text = re.sub(pattern, f"[REDACTED-{label}]", text, flags=re.IGNORECASE)
            except re.error:
                pass
        return text

    def _hash_name(self, name: str, prefix: str) -> str:
        """Hash a name, keeping built-in names and the shape of Kubernetes identities."""
        if name in self.BUILTIN_NAMES:
            return name
        if name.startswith("system:serviceaccount:"):
            namespace, _, account = name[len("system:serviceaccount:"):].partition(":")
            return (f"system:serviceaccount:{self._hash_name(namespace, 'ns-')}"
                    f":{self._hash_name(account, 'user-')}")
        if name.startswith("system:node:"):
            return f"system:node:{self._hash_name(name[len('system:node:'):], 'node-')}"
        if name.startswith(("system:", "kubeadm:")):
            return name
        return self._hash_value(name, prefix)

    def _hash_labelled(self, match: "re.Match[str]", prefix: str) -> str:
        """Hash the name in a `label=name` match, unless it is already hashed."""
        name = match.group(1)
        if self.HASHED.search(name):
            return match.group(0)
        label = match.group(0)[:match.start(1) - match.start(0)]
        return label + self._hash_name(name, prefix)

    def _collect_names(self, data: Dict[str, Any]) -> Dict[str, str]:
        """Map every name found in structured fields to its replacement."""
        names: Dict[str, str] = {}
        for key, value in data.items():
            if isinstance(value, str):
                for namespace, name in self.URI_NAMES.findall(value):
                    names.setdefault(namespace, self._hash_name(namespace, "ns-"))
                    names.setdefault(name, self._hash_name(name, "name-"))
                for quoted in self.RBAC_NAMES.findall(value):
                    # Service accounts are quoted as "name/namespace"
                    for name in quoted.split("/"):
                        names.setdefault(name, self._hash_name(name, "name-"))
            if isinstance(value, dict):
                names.update(self._collect_names(value))
            elif key in self.NAME_FIELDS:
                for name in value if isinstance(value, list) else [value]:
                    if not isinstance(name, str):
                        continue
                    names[name] = self._hash_name(name, self.NAME_FIELDS[key])
                    if name.startswith("system:serviceaccount:"):
                        namespace, _, account = name[len("system:serviceaccount:"):].partition(":")
                        names.setdefault(namespace, self._hash_name(namespace, "ns-"))
                        names.setdefault(account, self._hash_name(account, "user-"))
                    elif name.startswith("system:node:"):
                        node = name[len("system:node:"):]
                        names.setdefault(node, self._hash_name(node, "node-"))
        return {name: new for name, new in names.items() if name != new}

    def _replace_names(self, data: Any, names: Dict[str, str], path: str = "") -> Any:
        """Replace known names wherever they appear, except in preserved fields."""
        if path in self.PRESERVE_FIELDS:
            return data
        if isinstance(data, dict):
            return {k: self._replace_names(v, names, f"{path}.{k}" if path else k)
                    for k, v in data.items()}
        if isinstance(data, list):
            return [self._replace_names(item, names, path) for item in data]
        if isinstance(data, str) and names:
            # Longest first, so a name never matches inside a longer one.
            pattern = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
            # A name can also follow a URL-encoded character, as in "metadata.name%3Dweb-1".
            start = r"(?:(?<![\w-])|(?<=%[0-9A-Fa-f]{2}))"
            return re.sub(rf"{start}(?:{pattern})(?![\w-])", lambda m: names[m.group(0)], data)
        return data

    def _obfuscate_minimal(self, text: str) -> str:
        """Minimal obfuscation - only secrets and tokens."""
        return self._obfuscate_secrets(text)
    
    def _obfuscate_standard(self, text: str) -> str:
        """Standard obfuscation - secrets, IPs, and identifiable info."""
        text = self._obfuscate_secrets(text)
        
        # Hash IP addresses
        text = self.PATTERNS["ipv4"].sub(
            lambda m: self._hash_value(m.group(0), "ip-"), text
        )
        text = self.PATTERNS["ipv6"].sub(
            lambda m: self._hash_value(m.group(0), "ip6-"), text
        )
        
        # Hash emails
        text = self.PATTERNS["email"].sub(
            lambda m: self._hash_value(m.group(0), "email-") + "@redacted.local", text
        )
        
        # Hash AWS ARNs but preserve structure
        def obfuscate_arn(match):
            arn = match.group(0)
            parts = arn.split(":")
            if len(parts) >= 6:
                parts[4] = self._hash_value(parts[4], "")[:12]  # Account ID
                parts[5] = self._hash_value(parts[5], "res-")  # Resource
            return ":".join(parts)
        
        text = self.PATTERNS["aws_arn"].sub(obfuscate_arn, text)
        
        return text
    
    def _obfuscate_paranoid(self, text: str) -> str:
        """Paranoid obfuscation - all identifiable information."""
        text = self._obfuscate_standard(text)
        
        for key, prefix in (
            ("namespace", "ns-"), ("pod_name", "pod-"),
            ("container_name", "ctr-"), ("username", "user-"),
        ):
            text = self.PATTERNS[key].sub(
                lambda m: self._hash_labelled(m, prefix), text
            )
        
        # Obfuscate URLs (preserve protocol and structure)
        def obfuscate_url(match):
            url = match.group(0)
            if "://" in url:
                proto, rest = url.split("://", 1)
                return f"{proto}://{self._hash_value(rest, 'host-')}.local"
            return url
        
        text = self.PATTERNS["url"].sub(obfuscate_url, text)
        
        return text
    
    def obfuscate_text(self, text: str) -> str:
        """Obfuscate text based on configured level."""
        if self.level == ObfuscationLevel.MINIMAL:
            return self._obfuscate_minimal(text)
        elif self.level == ObfuscationLevel.STANDARD:
            return self._obfuscate_standard(text)
        elif self.level == ObfuscationLevel.PARANOID:
            return self._obfuscate_paranoid(text)
        return text
    
    def obfuscate_dict(self, data: Dict[str, Any], path: str = "") -> Dict[str, Any]:
        """Recursively obfuscate dictionary values."""
        result = {}
        
        for key, value in data.items():
            current_path = f"{path}.{key}" if path else key
            
            # Check if this field should be preserved
            if current_path in self.PRESERVE_FIELDS:
                result[key] = value
                continue
            
            if isinstance(value, str):
                result[key] = self.obfuscate_text(value)
            elif isinstance(value, dict):
                result[key] = self.obfuscate_dict(value, current_path)
            elif isinstance(value, list):
                result[key] = [
                    self.obfuscate_dict(item, current_path) if isinstance(item, dict)
                    else self.obfuscate_text(item) if isinstance(item, str)
                    else item
                    for item in value
                ]
            else:
                result[key] = value
        
        return result
    
    def obfuscate_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Obfuscate a Falco alert while preserving analysis-critical fields."""
        if self.level == ObfuscationLevel.PARANOID:
            # Before the text patterns run, so names are matched whole.
            alert = self._replace_names(alert, self._collect_names(alert))
        return self.obfuscate_dict(alert)


# Global obfuscator instance
obfuscator = Obfuscator()
