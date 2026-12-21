"""Per-rule test cases: true positives and near-miss decoys.

Every value here is FAKE. Values are generated from a fixed random seed at
import time, and provider prefixes are assembled with ``P(...)``, so no
token-shaped literal ever appears in the repository. That keeps GitHub push
protection, secret-scanning partner programs and RepoGuard's own self-scan
quiet, while the tests still see realistic strings at runtime.

The only literal "examples" are values the vendors themselves publish as
documentation examples (AWS's example access key ID, the jwt.io sample token).
"""

from __future__ import annotations

import random
import string

_rng = random.Random(20261221)

UPPER_NUM = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
B64URL = ALNUM + "-_"
HEX = "0123456789abcdef"


def rand(alphabet: str, n: int) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


def P(*parts: str) -> str:
    """Join parts; used so prefixes like sk_live_ never appear as one literal."""
    return "".join(parts)


def pem(kind: str, lines: int = 6) -> str:
    body = "\n".join(rand(B64, 64) for _ in range(lines))
    head = P("-----BEGIN ", kind, " PRIVATE", " KEY-----")
    tail = P("-----END ", kind, " PRIVATE", " KEY-----")
    return f"{head}\n{body}\n{tail}"


AWS_DOC_KEY_ID = P("AKIA", "IOSFODNN7EXAMPLE")
AWS_DOC_SECRET = P("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY")
JWT_IO_SAMPLE = P(
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
)

# rule_id -> {"positive": [text, ...], "decoy": [text, ...]}
CASES: dict[str, dict[str, list[str]]] = {
    "aws-access-key-id": {
        "positive": [
            f'aws_access_key_id = "{AWS_DOC_KEY_ID}"',
            f"export AWS_ACCESS_KEY_ID={P('ASIA', rand(UPPER_NUM, 16))}",
        ],
        "decoy": [
            f'id = "{AWS_DOC_KEY_ID[:-1]}"',  # 19 chars: one short
            "prefix = 'AKIA' + suffix",
            f"x = {P('akia', rand(string.ascii_lowercase, 16))}",  # lowercase
        ],
    },
    "aws-secret-access-key": {
        "positive": [
            f'aws_secret_access_key = "{AWS_DOC_SECRET}"',
            f"AWS_SECRET_KEY: {rand(B64, 40)}",
        ],
        "decoy": [
            'aws_secret_access_key = "${AWS_SECRET_ACCESS_KEY}"',
            'aws_secret_access_key = "' + "a" * 40 + '"',
            f"aws_region = {rand(B64, 40)}",
        ],
    },
    "github-pat": {
        "positive": [f"GITHUB_TOKEN={P('ghp', '_', rand(ALNUM, 36))}"],
        "decoy": [P("see ghp", "_abc123 in docs"), P("ghp", "_", "x" * 36)],
    },
    "github-oauth-token": {
        "positive": [f"Authorization: Bearer {P('gho', '_', rand(ALNUM, 36))}"],
        "decoy": [P("gho", "_", rand(ALNUM, 20)), P("gho", "_", "0" * 36)],
    },
    "github-app-token": {
        "positive": [
            f"installation = '{P('ghs', '_', rand(ALNUM, 36))}'",
            f"refresh={P('ghr', '_', rand(ALNUM, 36))}",
        ],
        "decoy": [P("ghz", "_", rand(ALNUM, 36)), P("ghs", "_", rand(ALNUM, 12))],
    },
    "github-fine-grained-pat": {
        "positive": [f"pat: {P('github', '_pat_', rand(ALNUM, 22), '_', rand(ALNUM, 59))}"],
        "decoy": [
            P("github", "_pat_", rand(ALNUM, 22), "_", rand(ALNUM, 10)),
            "the github_pat_ prefix marks fine-grained tokens",
        ],
    },
    "stripe-live-key": {
        "positive": [
            f"Stripe.api = '{P('sk', '_live_', rand(ALNUM, 24))}'",
            P("rk", "_live_", rand(ALNUM, 34)),
        ],
        "decoy": [
            f"Stripe.setup('{P('sk', '_test_', rand(ALNUM, 24))}')",  # test-mode key
            f"stripe_publishable = '{P('pk', '_live_', rand(ALNUM, 24))}'",
            P("sk", "_live_", "short"),
        ],
    },
    "slack-token": {
        "positive": [
            P("SLACK_BOT=", "xoxb", "-", rand("0123456789", 12), "-",
              rand("0123456789", 13), "-", rand(ALNUM, 24)),
            P("xoxp", "-", rand("0123456789", 11), "-", rand("0123456789", 12), "-",
              rand("0123456789", 12), "-", rand(HEX, 32)),
        ],
        "decoy": [P("xoxb", "-not-a-real-token"), P("xoxz", "-", rand("0123456789", 12),
                                                     "-", rand(ALNUM, 24))],
    },
    "slack-webhook": {
        "positive": [
            P("url: https://hooks.slack.com/services/T", rand(UPPER_NUM, 8), "/B",
              rand(UPPER_NUM, 8), "/", rand(ALNUM, 24)),
        ],
        "decoy": [
            P("https://hooks.slack.com/services/T00000000/B00000000/", "X" * 24),
            "post to https://hooks.slack.com/services/ for alerts",
        ],
    },
    "google-api-key": {
        "positive": [f"const MAPS = '{P('AIza', 'Sy', rand(B64URL, 33))}';"],
        "decoy": [P("AIza", rand(ALNUM, 20)), P("AIza", "Sy", "X" * 33)],
    },
    "openai-api-key": {
        "positive": [
            f"OPENAI_API_KEY={P('sk', '-proj-', rand(B64URL, 120))}",
            f"client = OpenAI(api='{P('sk', '-', rand(ALNUM, 48))}')",
        ],
        "decoy": [
            P("sk", "-", "x" * 40),
            "pip install scikit-learn  # aka sk-learn",
            "task-management-configuration-loader-module-v2",
        ],
    },
    "private-key": {
        "positive": [pem("RSA"), pem("OPENSSH"), pem("EC")],
        "decoy": [
            P("-----BEGIN RSA PRIVATE", " KEY-----\n...\n-----END RSA PRIVATE", " KEY-----"),
            "-----BEGIN PUBLIC KEY-----\n" + rand(B64, 64) + "\n-----END PUBLIC KEY-----",
        ],
    },
    "jwt": {
        "positive": [f"Authorization: Bearer {JWT_IO_SAMPLE}"],
        "decoy": [
            "header = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "unsigned = eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0In0.",
        ],
    },
    "database-url-password": {
        "positive": [
            f"DATABASE_URL=postgres://app:{rand(ALNUM, 18)}@db.internal:5432/app",
            f'MONGO = "mongodb+srv://svc:{rand(ALNUM, 22)}@cluster0.mongodb.net/prod"',
        ],
        "decoy": [
            "DATABASE_URL=postgres://user:password@localhost/db",
            "DATABASE_URL=postgres://localhost:5432/mydb",
            "url = mysql://root:${DB_PASSWORD}@db/app",
        ],
    },
    "generic-secret": {
        "positive": [
            f'api_key = "{rand(HEX, 32)}"',
            f"SECRET_TOKEN: {rand(B64, 40)}",
            f'"client_secret": "{rand(ALNUM, 24)}"',
        ],
        "decoy": [
            'api_key = "your-api-key-here"',
            'password = "changeme"',
            'token = os.environ["GITHUB_TOKEN"]',
            "secret_key = settings.DJANGO_SECRET_KEY",
            'cache_key = "user_profile_cache_v2"',
            'session_token = "123e4567-e89b-12d3-a456-426614174000"',
            "password = '********************'",
        ],
    },
}
