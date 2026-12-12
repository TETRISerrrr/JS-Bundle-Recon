"""Небольшие общие функции: URL, пути, шаблоны и номера строк."""
from __future__ import annotations

import re
from pathlib import Path
from html import unescape
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

from .config import HTTP_METHODS, MIME_PATH_RE, STATIC_SUFFIXES

def normalize_method(value: str | None) -> str:
    if not value:
        return "UNKNOWN"

    method = value.upper()
    return method if method in HTTP_METHODS else "UNKNOWN"


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path or "/",
            "",
            parsed.query,
            "",
        )
    )


def is_valid_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        return False


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def template_value(value: str) -> str:
    value = unescape(value.strip())
    decoded = unquote(value)
    if any(char in decoded for char in "<>\"'\\"):
        return ""
    return value


def plausible_page_path(path: str) -> bool:
    decoded = unquote(path)
    if any(char in decoded for char in "<>\"'\\{}"):
        return False
    if MIME_PATH_RE.fullmatch(decoded.lstrip("/")):
        return False
    clean = decoded.split("?", 1)[0].split("#", 1)[0].strip("/")
    if not clean:
        return True
    segments = [part for part in clean.split("/") if part]
    if len(segments) == 1 and len(segments[0]) <= 3:
        return False
    if any(len(part) == 0 for part in segments):
        return False
    return True


def get_base_host(base_url: str | None) -> str | None:
    if not base_url:
        return None
    try:
        return (urlparse(base_url).hostname or "").lower() or None
    except ValueError:
        return None


def restore_dynamic_tokens(value: str, original: str) -> str:
    tokens = re.findall(r"\$\{[^}]*\}|\$[A-Za-z_$][\w$]*", original)
    for token in tokens:
        value = value.replace("RECON_VALUE", token, 1)
    return value


def resolve_candidate(value: str, base_url: str | None) -> tuple[str, str, str | None]:
    value = template_value(value)
    if not value:
        return "", "", None
    replaced = re.sub(r"\$\{[^}]*\}", "RECON_VALUE", value)
    replaced = re.sub(r"\$[A-Za-z_$][\w$]*", "RECON_VALUE", replaced)
    absolute = urljoin(base_url, replaced) if base_url else replaced
    try:
        parsed = urlparse(absolute)
    except ValueError:
        return "", "", None
    path = parsed.path or "/"
    query = parsed.query
    normalized_path = path + (f"?{query}" if query else "")
    return value, normalized_path, parsed.hostname.lower() if parsed.hostname else None


def host_matches(host: str, domains: set[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def query_parameter_names(query: str) -> list[str]:
    # A placeholder occupying the whole key means the key is not statically
    # knowable; do not publish the internal RECON_VALUE sentinel as a parameter.
    names = {
        key
        for key, _ in parse_qsl(query, keep_blank_values=True)
        if "RECON_VALUE" not in key
    }
    return sorted(names, key=str.lower)


def redact_url_query(value: str) -> str:
    try:
        parsed = urlparse(value)
        sensitive = re.compile(
            r"(?i)(token|secret|password|passwd|auth|api[_-]?key|signature|"
            r"session|cookie|credential|assertion|otp|(?:^|[_-])code(?:$|[_-]))"
        )
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        safe_query = [
            (key, "[REDACTED]" if sensitive.search(key) else item)
            for key, item in pairs
        ]
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                urlencode(safe_query, doseq=True, safe="[]:@,!$'()*;+-._~{}"),
                "",
            )
        )
    except ValueError:
        return value


def contains_dynamic_template(value: str) -> bool:
    decoded = unquote(value)
    return bool(
        re.search(r"\$\{[^}]*\}|\$[A-Za-z_$][\w$]*", decoded)
    )


def has_dynamic_path_template(value: str) -> bool:
    try:
        path = urlparse(str(value)).path
    except ValueError:
        path = str(value).split("?", 1)[0].split("#", 1)[0]
    return contains_dynamic_template(path)


def is_demo_source(source: str) -> bool:
    normalized = source.lower().replace("\\", "/")
    try:
        path = urlparse(normalized.split("::", 1)[0].split("#", 1)[0]).path
    except ValueError:
        path = normalized
    return (
        "/demo/" in path
        or path.endswith("/demo")
        or "fake-api" in path
        or ".mock." in path
        or path.endswith("-mock.js")
    )


def external_resource_type(host: str, path: str, detection: str) -> str:
    lowered_host = host.lower()
    lowered_path = path.lower()
    suffix = Path(lowered_path).suffix
    if lowered_host == "fonts.googleapis.com":
        return "stylesheet" if lowered_path.startswith(("/css", "/css2")) else "font_service"
    if lowered_host == "fonts.gstatic.com":
        return "font" if suffix in {".woff", ".woff2", ".ttf", ".otf", ".eot"} else "font_service"
    if suffix in STATIC_SUFFIXES:
        return STATIC_SUFFIXES[suffix]
    return {
        "runtime_script": "javascript",
        "runtime_stylesheet": "stylesheet",
        "runtime_image": "image",
        "runtime_font": "font",
        "runtime_media": "media",
        "runtime_manifest": "data",
        "html_script_src": "javascript",
        "css_import": "stylesheet",
    }.get(detection, "external")


def combine_base_url(base: str | None, endpoint: str | None) -> str | None:
    """Join an API prefix and endpoint without dropping query/fragment data."""
    if not endpoint:
        return endpoint
    if not base or re.match(r"(?i)^(?:https?:)?//", endpoint):
        return endpoint
    if endpoint.startswith(("data:", "blob:")):
        return endpoint

    base_parsed = urlparse(base)
    endpoint_parsed = urlparse(endpoint)
    base_path = base_parsed.path.rstrip("/")
    endpoint_path = endpoint_parsed.path or endpoint

    if base_parsed.scheme and base_parsed.netloc:
        if base_path and (
            endpoint_path == base_path
            or endpoint_path.startswith(base_path + "/")
        ):
            combined_path = endpoint_path
        else:
            combined_path = base_path + "/" + endpoint_path.lstrip("/")
        return urlunparse((
            base_parsed.scheme,
            base_parsed.netloc,
            combined_path or "/",
            endpoint_parsed.params,
            endpoint_parsed.query,
            endpoint_parsed.fragment,
        ))

    if base_path and (
        endpoint_path == base_path
        or endpoint_path.startswith(base_path + "/")
    ):
        combined_path = endpoint_path
    else:
        combined_path = base_path + "/" + endpoint_path.lstrip("/")
    # urlunparse is important here: concatenating only the path silently
    # discarded query strings such as ?tenant=${value} in the old version.
    return urlunparse((
        "",
        "",
        combined_path or "/",
        endpoint_parsed.params,
        endpoint_parsed.query,
        endpoint_parsed.fragment,
    ))
