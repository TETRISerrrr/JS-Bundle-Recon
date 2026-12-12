"""Поиск потенциальных секретов и безопасное скрытие их значений."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .utils import line_number

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(
        r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"
    ),
    "aws_secret_access_key": re.compile(
        r"(?i)(?:aws[_-]?)?(?:secret[_-]?)?access[_-]?key"
        r"(?:[_-]?id)?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']"
    ),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "google_oauth_token": re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}\b"),
    "openai_api_key": re.compile(r"\bsk-(?:proj-)?(?!ant-)[A-Za-z0-9_-]{24,}\b"),
    "anthropic_api_key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    "npm_access_token": re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    "huggingface_token": re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    "telegram_bot_token": re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"),
    "discord_bot_token": re.compile(
        r"\b[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b"
    ),
    "shopify_access_token": re.compile(r"\bshpat_[a-fA-F0-9]{32}\b"),
    "digitalocean_token": re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "slack_webhook": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "github_fine_grained_token": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "stripe_secret_key": re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    "stripe_restricted_key": re.compile(r"\brk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    "square_access_token": re.compile(r"\bsq0atp-[0-9A-Za-z_-]{20,}\b"),
    "sendgrid_api_key": re.compile(r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{20,}\b"),
    "mailgun_api_key": re.compile(r"\bkey-[0-9A-Za-z]{32}\b"),
    "twilio_account_sid": re.compile(r"\bAC[0-9a-fA-F]{32}\b"),
    "twilio_api_key": re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    "jwt": re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    ),
    "bearer_token": re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{20,}={0,2})"),
    "basic_auth_url": re.compile(r"\bhttps?://[^\s/:@]+:[^\s/@]+@[^\s<>\"']+"),
    "database_url_credentials": re.compile(
        r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|"
        r"amqps?|ftp)://[^\s/:@]+:[^\s/@]+@[^\s<>\"']+"
    ),
    "private_key_marker": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
    ),
}

GENERIC_SECRET_RE = re.compile(
    r"(?i)(?P<key>(?<![A-Za-z0-9_$])[\"\']?(?:api[_-]?key|api[_-]?secret|"
    r"api[_-]?token|client[_-]?secret|"
    r"secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"bearer[_-]?token|authorization|cookie|session[_-]?id|access[_-]?key|"
    r"private[_-]?key|password|passwd|secret|token)[\"']?)"
    r"\s*[:=]\s*(?P<quote>[\"'])(?P<value>[^\"'\r\n]{8,500})(?P=quote)"
)

VARIABLE_SECRET_RE = re.compile(
    r"(?is)\b(?:const|let|var)\s+"
    r"(?P<key>[A-Za-z_$][\w$]*(?:api[_-]?key|api[_-]?secret|"
    r"client[_-]?secret|secret(?:[_-]?key)?|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|bearer[_-]?token|authorization|"
    r"cookie|session[_-]?id|access[_-]?key|private[_-]?key|"
    r"password|passwd|token)[\w$]*)"
    r"\s*=\s*(?P<quote>[\"'`])(?P<value>[^\"'`\r\n]{8,500})(?P=quote)"
)

SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:api[_-]?key|api[_-]?secret|api[_-]?token|client[_-]?secret|secret(?:[_-]?key)?|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|"
    r"authorization|cookie|session[_-]?id|access[_-]?key|private[_-]?key|"
    r"password|passwd|credential|(?:^|[_$])token(?:$|[_$]))"
)

SECRET_PLACEHOLDERS = {
    "undefined", "null", "none", "false", "true", "changeme", "change_me",
    "your_api_key", "your-api-key", "your_secret", "your-secret",
    "your_token", "your-token", "example", "placeholder", "replace_me",
    "replace-this", "password", "secret", "token", "<secret>", "<token>",
}

def plausible_secret_value(value: str) -> bool:
    value = value.strip()
    if len(value) < 8 or len(value) > 500:
        return False
    lowered = value.lower().strip()
    if lowered in SECRET_PLACEHOLDERS:
        return False
    if re.fullmatch(r"[xX*._-]{8,}", value):
        return False
    if re.search(r"\$\{[^}]*\}|<[^>]+>", value):
        return False
    if lowered.startswith(("http://", "https://", "//", "/")):
        return False
    if lowered in {"development", "production", "staging", "localhost"}:
        return False
    return True


def safe_sensitive_property_value(key: str, value: str) -> bool:
    """Filter well-known protocol/config values that are not credentials."""
    key_lower = key.lower().replace("_", "-")
    value_lower = value.strip().lower()
    safe_modes = {"same-origin", "include", "omit"}
    return key_lower in {"credential", "credentials"} and value_lower in safe_modes


def mask_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "…" + value[-4:]


def secret_record(
    kind: str,
    value: str,
    source: str,
    line: int,
    show: bool,
    confidence: str,
) -> dict[str, Any]:
    value = value.strip()
    return {
        "type": kind,
        "value": value if show else mask_secret(value),
        "redacted": not show,
        "fingerprint": hashlib.sha256(
            value.encode("utf-8", errors="ignore")
        ).hexdigest()[:12],
        "source": source,
        "line": line,
        "confidence": confidence,
    }


def scan_secrets(text: str, source: str, show: bool) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(
        kind: str,
        value: str,
        offset: int,
        confidence: str,
        validate: bool = True,
    ) -> None:
        clean = value.strip()
        if not clean or (validate and not plausible_secret_value(clean)):
            return
        fingerprint = hashlib.sha256(
            clean.encode("utf-8", errors="ignore")
        ).hexdigest()[:12]
        key = fingerprint
        if key in seen:
            return
        seen.add(key)
        found.append(
            secret_record(
                kind,
                clean,
                source,
                line_number(text, offset),
                show,
                confidence,
            )
        )

    for kind, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            add(kind, value, match.start(), "high", validate=False)

    for pattern in (GENERIC_SECRET_RE, VARIABLE_SECRET_RE):
        for match in pattern.finditer(text):
            key_name = match.group("key").strip("\\\"'")
            value = match.group("value")
            add(
                f"assignment:{key_name.lower()}",
                value,
                match.start(),
                "medium",
            )
    return found
