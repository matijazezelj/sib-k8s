"""Synthetic, non-issued fixtures. Assemble token-shaped values only at runtime.

These intentionally repetitive values are not credentials; never contact providers.
Expected describes intended whole-value redaction, not observed baseline behaviour.
"""


def cases():
    import base64
    import json

    def b64url(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    a = "A"
    z = "0"
    # Each row has a positive and a format-specific near-miss negative.
    pairs = {
        "aws_access_key": ("AKIA" + a * 16, "AKIA" + a * 15),
        "aws_session_token": ("FwoGZXIvYXdzE" + a * 20, "FwoGZXIvYXdz" + "!"),
        "aws_mws_key": ("amzn.mws." + "-".join([z * 8, z * 4, z * 4, z * 4, z * 12]), "amzn.mws." + z * 32),
        "gcp_service_account": ("fake@fake-project.iam.gserviceaccount.com", "fake@fake-project.iam.example.invalid"),
        "google_api_key": ("AIza" + a * 35, "AIza" + a * 34),
        "google_oauth_id": ("0-" + a * 32 + ".apps.googleusercontent.com", "0-" + a * 31 + ".apps.googleusercontent.com"),
        "google_oauth_secret": ("GOCspx-" + a * 28, "GOCspx-" + a * 27),
        "azure_storage_key": (a * 86 + "==", a * 85 + "=="),
        "azure_sas_token": ("sig=" + a * 10 + "&se=0&sp=r", "sig=" + a * 10 + "&se=X&sp=r"),
        "github_fine_grained": ("github_pat_" + a * 22 + "_" + a * 59, "github_pat_" + a * 21 + "_" + a * 59),
        "github_pat": ("ghp_" + a * 36, "ghp_" + a * 35),
        "gitlab_pat": ("glpat-" + a * 20, "glpat-" + a * 19),
        "gitlab_pipeline": ("glptt-" + a * 40, "glptt-" + a * 39),
        "gitlab_runner": ("GR1348941" + a * 20, "GR1348941" + a * 19),
        "slack_webhook": ("https://hooks.slack.com/services/" + "T" + z * 8 + "/B" + z * 8 + "/" + a * 24, "https://hooks.slack.com/services/" + "T" + z * 8 + "/B" + z * 8 + "/" + a * 23),
        "slack_bot_token": ("xoxb-" + z * 10 + "-" + z * 10 + "-" + a * 24, "xoxb-" + z * 9 + "-" + z * 10 + "-" + a * 24),
        "slack_user_token": ("xoxp-" + (z * 10 + "-") * 3 + z * 32, "xoxp-" + (z * 10 + "-") * 3 + z * 31),
        "slack_app_token": ("xapp-0-" + a * 10 + "-" + z * 10 + "-" + a * 64, "xapp-0-" + a * 9 + "-" + z * 10 + "-" + a * 64),
        "discord_webhook": ("https://discord.com/api/webhooks/0/" + "FAKE", "https://discord.com/api/webhooks/not-a-number/FAKE"),
        "discord_bot_token": ("MTA" + a * 23 + "." + a * 6 + "." + a * 27, "MTA" + a * 23 + "." + a * 5 + "." + a * 27),
        "stripe_secret_key": ("sk_test_" + a * 24, "sk_test_" + a * 23),
        "stripe_pub_key": ("pk_test_" + a * 24, "pk_test_" + a * 23),
        "twilio_api_key": ("SK" + z * 32, "SK" + z * 31),
        "twilio_account_sid": ("AC" + z * 32, "AC" + z * 31),
        "npm_token": ("npm_" + a * 36, "npm_" + a * 35),
        "pypi_token": ("pypi-" + a * 50, "pypi-" + a * 49),
        "digitalocean_pat": ("dop_v1_" + z * 64, "dop_v1_" + z * 63),
        "sendgrid_api_key": ("SG." + a * 22 + "." + a * 43, "SG." + a * 21 + "." + a * 43),
        "sentry_dsn": ("https://" + z * 32 + "@fake.ingest.sentry.io/0", "https://" + z * 31 + "@fake.ingest.sentry.io/0"),
        "postgres_uri": ("postgres://fake:" + "NOT_A_PASSWORD" + "@db.invalid/fake", "postgres://db.invalid/fake"),
        "mysql_uri": ("mysql://fake:" + "NOT_A_PASSWORD" + "@db.invalid/fake", "mysql://db.invalid/fake"),
        "mongodb_uri": ("mongodb://fake:" + "NOT_A_PASSWORD" + "@db.invalid", "mongodb://db.invalid"),
        "redis_uri": ("redis://fake:" + "NOT_A_PASSWORD" + "@db.invalid", "redis://db.invalid"),
        "jwt": ("eyJ" + a * 8 + ".eyJ" + a * 8 + "." + a * 8, "eyJ" + a * 8 + ".notjson." + a * 8),
        "bearer_token": ("Bearer " + "FAKE_NOT_A_TOKEN", "Bearer !"),
        "basic_auth": ("Basic " + a * 8, "Basic !"),
        "private_key_content": ("-----BEGIN PRIVATE KEY-----\n" + a * 64 + "\n-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----"),
        "private_key": ("-----BEGIN " + "RSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----"),
        "password_field": ("password=" + "FAKE_NOT_A_PASSWORD", "password=short"),
        "telegram_bot_token": (z * 8 + ":" + a * 35, z * 7 + ":" + a * 35),
        "generic_token_field": ("api_key=" + "FAKE_NOT_A_TOKEN", "api_key=short"),
    }
    result = []

    def add(name, case, text, expected):
        result.append(dict(pattern=name, case=case, text=text, expected=expected))

    for name, (positive, negative) in pairs.items():
        add(name, "positive", positive, True)
        add(name, "near-miss", negative, False)
        add(name, "lower-case", positive.lower(), True)
        add(name, "upper-case", positive.upper(), True)
        add(name, "quoted-boundary", '"' + positive + '"', True)
        add(name, "negative-prose", "This is a synthetic audit event without credentials.", False)
        add(name, "repeated", positive + " ; " + positive, True)
        # Exercise sequential rule priority and generic field overlap separately.
        add(name, "generic-overlap", "token=" + positive, True)

    # Word-boundary checks for prefix-led patterns whose body cannot restart
    # inside the prefix. These are intentionally independent of the regexes.
    boundary_names = {
        "aws_access_key", "aws_mws_key", "google_api_key", "google_oauth_secret",
        "github_fine_grained", "github_pat", "gitlab_pat", "gitlab_pipeline",
        "gitlab_runner", "slack_bot_token", "slack_user_token", "slack_app_token",
        "discord_bot_token", "stripe_secret_key", "stripe_pub_key", "twilio_api_key",
        "twilio_account_sid", "npm_token", "pypi_token", "digitalocean_pat", "sendgrid_api_key",
    }
    for name in sorted(boundary_names):
        add(name, "embedded-prefix", "x" + pairs[name][0], False)

    # All pre-existing alternative prefixes retain their original label.
    for prefix in ("gho_", "ghu_", "ghs_", "ghr_"):
        add("github_pat", "prefix-" + prefix, prefix + a * 36, True)
    for algorithm in ("", "EC ", "DSA ", "OPENSSH ", "PGP ", "ENCRYPTED "):
        add("private_key", "header-" + (algorithm.strip() or "bare"),
            "-----BEGIN " + algorithm + "PRIVATE KEY-----", True)

    extras = {
        "aws_access_key": [("legacy-prefix", "AROA" + z * 16, True), ("embedded-word", "xAKIA" + a * 16 + "x", False)],
        "aws_session_token": [("padding", "IQoJb3JpZ2lu" + a * 20 + "==", True)],
        "azure_storage_key": [("legacy-following-word", a * 86 + "==x", True)],
        "github_pat": [("refresh-long", "ghr_" + a * 80, True)],
        "gitlab_pat": [("hyphen-body", "glpat-" + "-" * 19 + a, True)],
        "gitlab_runner": [("modern-prefix", "glrt-" + a * 20, True)],
        "slack_webhook": [("long-team", "https://hooks.slack.com/services/T" + z * 24 + "/B" + z * 24 + "/" + a * 24, True)],
        "slack_user_token": [("long-id", "xoxp-" + (z * 13 + "-") * 3 + z * 32, True)],
        "discord_webhook": [("legacy-domain", "https://discordapp.com/api/webhooks/0/FAKE", True)],
        "stripe_secret_key": [("restricted-live-long", "rk_live_" + a * 120, True)],
        "stripe_pub_key": [("live", "pk_live_" + a * 24, True)],
        "postgres_uri": [("long-scheme", "postgresql://fake:" + "NOT_A_PASSWORD" + "@db.invalid/fake", True)],
        "mongodb_uri": [("srv", "mongodb+srv://fake:" + "NOT_A_PASSWORD" + "@db.invalid", True)],
        "basic_auth": [("padding", "Basic " + a * 8 + "==", True)],
        "private_key_content": [("certificate-compatibility", "-----BEGIN CERTIFICATE-----\n" + a * 64 + "\n-----END CERTIFICATE-----", True)],
        "private_key": [("new-algorithm", "-----BEGIN " + "FAKE PRIVATE KEY-----", True), ("encrypted", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----", True)],
        "password_field": [("alias", "encryption_key: " + "FAKE_NOT_A_KEY", True)],
        "generic_token_field": [("json", '{"client_secret":"' + "FAKE_NOT_A_TOKEN" + '"}', True), ("k8s-name", "secret=db-credentials", False)],
    }
    for name, entries in extras.items():
        for case, text, expected in entries:
            add(name, case, text, expected)
    additional = {
        "aws_session_token": [("session-symbol-tail", "IQoJb3JpZ2lu" + a * 16 + "/" * 10 + "==", True)],
        "azure_sas_token": [("version-first", "sv=2023-11-03&se=2030-01-01T00%3A00%3A00Z&sp=r&sig=" + a * 20 + "%3D", True), ("missing-signature", "sv=2023-11-03&sp=r", False)],
        "sentry_dsn": [("http-protocol", "http://" + z * 32 + "@fake.ingest.sentry.io/0", True)],
        "basic_auth": [("basic-symbol-tail", "Basic " + a * 8 + "/" * 8 + "==", True)],
        "bearer_token": [("b64token-alphabet", "Bearer " + a * 8 + "~+/" + a * 12 + "==", True), ("invalid-first-symbol", "Bearer !" + a * 20, False)],
        "pypi_token": [("long-body", "pypi-" + a * 1100, True)],
        "jwt": [("url-safe", "eyJ" + a * 8 + "_-.eyJ" + a * 8 + "_-." + a * 8 + "_-" + a, True)],
    }
    for name, entries in additional.items():
        for case, text, expected in entries:
            add(name, case, text, expected)

    add("basic_auth", "rfc-user-pass", "Basic " + base64.b64encode(b"synthetic:fake-pass").decode(), True)
    add("jwt", "json-compact-jws", ".".join([
        b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()),
        b64url(json.dumps({"sub": "synthetic", "example": True}).encode()),
        b64url(b"NOT_A_SIGNATURE"),
    ]), True)

    # Identify original secret material independently of the regex under test.
    # Quotes, the token= wrapper, repeat separators and one boundary sentinel are
    # context, not secret material. No credential prefix is intentionally kept.
    for fixture in result:
        text, case = fixture["text"], fixture["case"]
        ranges = []
        if fixture["expected"]:
            ranges = [[0, len(text)]]
            if case == "quoted-boundary":
                ranges = [[1, len(text) - 1]]
            elif case == "generic-overlap":
                ranges = [[len("token="), len(text)]]
            elif case == "repeated":
                size = (len(text) - len(" ; ")) // 2
                ranges = [[0, size], [size + len(" ; "), len(text)]]
            elif case == "legacy-following-word":
                ranges = [[0, len(text) - 1]]
            elif case == "json":
                value = "FAKE_NOT_A_TOKEN"
                start = text.index(value)
                ranges = [[start, start + len(value)]]
        fixture["secret_ranges"] = ranges
    return result
