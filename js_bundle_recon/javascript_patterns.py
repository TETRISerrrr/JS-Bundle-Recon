"""Регулярные выражения для сетевых вызовов и строковых шаблонов JS."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .config import HAVE_ESPRIMA
from .security import SENSITIVE_NAME_RE, plausible_secret_value, safe_sensitive_property_value
from .classification import classify_candidate
from .javascript_ast import get_node_name, parse_esprima_tree, static_js_value
from .javascript_flow import javascript_base_path_values
from .utils import combine_base_url, line_number, normalize_method

def extract_fetch_options(text: str, url_end: int, max_length: int = 3000) -> str:
    tail_start = url_end + 1
    comma_match = re.match(r"\s*,\s*\{", text[tail_start:])
    if not comma_match:
        return ""

    open_pos = tail_start + comma_match.end() - 1
    depth = 0
    quote: str | None = None
    escaped = False
    index = open_pos
    limit = min(len(text), open_pos + max_length)

    while index < limit:
        char = text[index]
        next_char = text[index + 1] if index + 1 < limit else ""

        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue

        if char in {"'", '"', "`"}:
            quote = char
            index += 1
            continue
        if char == "/" and next_char == "/":
            newline = text.find("\n", index + 2, limit)
            index = limit if newline < 0 else newline + 1
            continue
        if char == "/" and next_char == "*":
            closing = text.find("*/", index + 2, limit)
            index = limit if closing < 0 else closing + 2
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:index]
        index += 1
    return ""


def regex_call_candidates(
    text: str,
    source: str,
    base_url: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    constant_pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
        r"\s*=\s*([\"'`])(.*?)\2"
    )
    constants = {
        match.group(1): match.group(3)
        for match in constant_pattern.finditer(text)
    }
    object_pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{([^{}]{0,12000})\}"
    )
    object_property_pattern = re.compile(
        r"(?is)(?:^|[,\n])\s*(?:([A-Za-z_$][\w$]*)|[\"']([^\"']+)[\"'])\s*:\s*([\"'`])(.*?)\3"
    )
    for object_match in object_pattern.finditer(text):
        object_name, body = object_match.groups()
        for property_match in object_property_pattern.finditer(body):
            property_name = property_match.group(1) or property_match.group(2)
            property_value = property_match.group(4)
            constants[f"{object_name}.{property_name}"] = property_value

    def expand_value(value: str) -> str:
        for _ in range(5):
            expanded = re.sub(
                r"\$\{([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\}",
                lambda match: constants.get(match.group(1), match.group(0)),
                value,
            )
            if expanded == value:
                break
            value = expanded
        return value

    expression_pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,500})"
    )
    for _ in range(4):
        changed = False
        for expression_match in expression_pattern.finditer(text):
            variable_name, expression = expression_match.groups()
            if "+" not in expression:
                continue
            parts = re.findall(
                r"[\"'`](.*?)[\"'`]|([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)",
                expression,
            )
            resolved_parts: list[str] = []
            valid = True
            for literal, identifier in parts:
                if literal:
                    resolved_parts.append(literal)
                elif identifier in constants:
                    resolved_parts.append(constants[identifier])
                else:
                    valid = False
                    break
            if valid and resolved_parts:
                resolved_value = "".join(resolved_parts)
                if constants.get(variable_name) != resolved_value:
                    constants[variable_name] = resolved_value
                    changed = True
        if not changed:
            break

    client_bases: dict[str, str] = {}
    defaults_pattern = re.compile(
        r"(?is)\b(?P<client>[A-Za-z_$][\w$]*)\s*\.\s*defaults"
        r"\s*\.\s*baseURL\s*=\s*(?P<q>[\"'`])(?P<base>.*?)(?P=q)"
    )
    for match in defaults_pattern.finditer(text):
        client_bases[match.group("client")] = expand_value(match.group("base"))

    create_pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+(?P<client>[A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:axios|[A-Za-z_$][\w$]*(?:api|client|http|service|request)[\w$]*)"
        r"\s*\.\s*create\s*\(\s*\{(?P<options>[^{}]{0,1600})\}"
    )
    for match in create_pattern.finditer(text):
        base_match = re.search(
            r"(?is)\bbaseURL\s*:\s*"
            r"(?:(?P<q>[\"'`])(?P<quoted>.*?)(?P=q)|"
            r"(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*))",
            match.group("options"),
        )
        if not base_match:
            continue
        base_value = base_match.group("quoted") or constants.get(base_match.group("name"), "")
        if base_value:
            client_bases[match.group("client")] = expand_value(base_value)

    patterns: list[tuple[re.Pattern[str], str]] = [
        (
            re.compile(
                r"(?is)(?<![\w$])(?:window\s*\.\s*|globalThis\s*\.\s*)?"
                r"fetch\s*\(\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)"
                r"(?:\s*,\s*\{(?P<opts>[^{}]{0,600})\})?"
            ),
            "fetch",
        ),
        (
            re.compile(
                r"(?is)(?<![\w$])(?P<client>axios|"
                r"[\w$]*(?:api|client|http|service|request)[\w$]*)"
                r"\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)"
                r"\s*\(\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)"
            ),
            "axios_or_client",
        ),
        (
            re.compile(
                r"(?is)\b[\w$]*(?:xhr|xmlhttprequest|request)[\w$]*"
                r"\s*\.\s*open\s*\(\s*(?P<qm>[\"'`])"
                r"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?P=qm)"
                r"\s*,\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)"
            ),
            "xhr_open",
        ),
        (
            re.compile(
                r"(?is)(?<![\w$])(?:\$|jQuery)\s*\.\s*"
                r"(?P<method>get|post|put|patch|delete)\s*\(\s*"
                r"(?P<q>[\"'`])(?P<url>.*?)(?P=q)"
            ),
            "jquery_method",
        ),
        (
            re.compile(
                r"(?is)(?<![\w$])(?:window\s*\.\s*)?navigator\s*\.\s*"
                r"sendBeacon\s*\(\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)"
            ),
            "send_beacon",
        ),
    ]
    for pattern, detector in patterns:
        for match in pattern.finditer(text):
            value = expand_value(match.group("url"))
            method = match.groupdict().get("method", "UNKNOWN")
            if detector == "send_beacon":
                method = "POST"
            elif detector == "fetch":
                options = extract_fetch_options(text, match.end("url"))
                if not options:
                    options = match.groupdict().get("opts") or ""
                method_match = re.search(
                    r"(?i)\bmethod\s*:\s*[\"']"
                    r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
                    options,
                )
                method_defined = bool(re.search(r"(?i)\bmethod\s*:", options))
                if method_match:
                    method = normalize_method(method_match.group(1))
                else:
                    method = "UNKNOWN" if method_defined else "GET"
            elif method != "UNKNOWN":
                method = method.upper()
            client_name = match.groupdict().get("client")
            if client_name and client_name in client_bases:
                value = combine_base_url(client_bases[client_name], value)
            category, record = classify_candidate(
                value,
                source,
                line_number(text, match.start()),
                base_url,
                detector,
                method,
                detector != "fetch",
            )
            if (
                category in {"api_endpoints", "api_base_urls", "network_requests", "dynamic_assets"}
                and record
            ):
                found.append((category, record))
    identifier_patterns = [
        (
            re.compile(
                r"(?is)(?<![\w$])fetch\s*\(\s*"
                r"(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*"
                r"(?:,\s*\{(?P<opts>[^{}]{0,600})\})?"
            ),
            "fetch",
        ),
        (
            re.compile(
                r"(?is)(?<![\w$])(?P<client>axios|"
                r"[\w$]*(?:api|client|http|service|request)[\w$]*)"
                r"\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)"
                r"\s*\(\s*(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"
            ),
            "axios_or_client",
        ),
    ]
    for pattern, detector in identifier_patterns:
        for match in pattern.finditer(text):
            value = expand_value(constants.get(match.group("name"), ""))
            if not value:
                continue
            method = match.groupdict().get("method", "UNKNOWN")
            if detector == "fetch":
                options = extract_fetch_options(text, match.end("name"))
                if not options:
                    options = match.groupdict().get("opts") or ""
                method_match = re.search(
                    r"(?i)\bmethod\s*:\s*[\"'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
                    options,
                )
                method = normalize_method(method_match.group(1)) if method_match else (
                    "UNKNOWN" if re.search(r"(?i)\bmethod\s*:", options) else "GET"
                )
            else:
                method = method.upper()
                client_name = match.groupdict().get("client")
                if client_name and client_name in client_bases:
                    value = combine_base_url(client_bases[client_name], value)
            category, record = classify_candidate(
                value,
                source,
                line_number(text, match.start()),
                base_url,
                detector,
                method,
                detector != "fetch",
            )
            if category in {"api_endpoints", "api_base_urls", "network_requests", "dynamic_assets"} and record:
                found.append((category, record))

    ajax_pattern = re.compile(
        r"(?is)(?<![\w$])(?:\$|jQuery)\s*\.\s*ajax"
        r"\s*\(\s*\{(?P<opts>[^{}]{0,1200})\}"
    )
    for match in ajax_pattern.finditer(text):
        options = match.group("opts")
        url_match = re.search(
            r"(?is)\burl\s*:\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)",
            options,
        )
        if not url_match:
            continue
        method_match = re.search(
            r"(?i)\b(?:method|type)\s*:\s*[\"']"
            r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
            options,
        )
        method = method_match.group(1).upper() if method_match else "UNKNOWN"
        category, record = classify_candidate(
            expand_value(url_match.group("url")),
            source,
            line_number(text, match.start()),
            base_url,
            "jquery_ajax",
            method,
            True,
        )
        if (
            category in {"api_endpoints", "network_requests", "dynamic_assets"}
            and record
        ):
            found.append((category, record))
    config_pattern = re.compile(
        r"(?is)(?<![\w$])(?:axios|[\w$]*(?:api|client|http|service|request)[\w$]*)"
        r"\s*\(\s*\{(?P<opts>[^{}]{0,1200})\}"
    )
    for match in config_pattern.finditer(text):
        options = match.group("opts")
        url_match = re.search(
            r"(?is)\burl\s*:\s*(?P<q>[\"'`])(?P<url>.*?)(?P=q)",
            options,
        )
        if not url_match:
            continue
        method_match = re.search(
            r"(?i)\bmethod\s*:\s*[\"']"
            r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
            options,
        )
        method = method_match.group(1).upper() if method_match else "UNKNOWN"
        category, record = classify_candidate(
            expand_value(url_match.group("url")),
            source,
            line_number(text, match.start()),
            base_url,
            "client_config",
            method,
            True,
        )
        if (
            category in {"api_endpoints", "network_requests", "dynamic_assets"}
            and record
        ):
            found.append((category, record))
    return found


def scan_ast_strings(
    text: str,
    source: str,
) -> tuple[list[dict[str, Any]], list[tuple[str, int, str]]]:
    secrets: list[dict[str, Any]] = []
    candidates: list[tuple[str, int, str]] = []
    if not HAVE_ESPRIMA:
        return secrets, candidates

    tree = parse_esprima_tree(text)
    if tree is None:
        return secrets, candidates

    nodes: list[Any] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if isinstance(node, list):
            stack.extend(reversed(node))
            continue
        if not hasattr(node, "type"):
            continue
        nodes.append(node)
        for attr in getattr(node, "__dict__", {}).values():
            if isinstance(attr, list):
                stack.extend(reversed(attr))
            elif hasattr(attr, "type"):
                stack.append(attr)

    constants: dict[str, str] = {}
    for _ in range(4):
        changed = False
        for node in nodes:
            if getattr(node, "type", "") == "VariableDeclarator":
                name = getattr(getattr(node, "id", None), "name", None)
                value = static_js_value(getattr(node, "init", None), constants)
                if name and value is not None and constants.get(name) != value:
                    constants[name] = value
                    changed = True
            elif getattr(node, "type", "") == "AssignmentExpression":
                name = get_node_name(getattr(node, "left", None))
                value = static_js_value(getattr(node, "right", None), constants)
                if name and value is not None and constants.get(name) != value:
                    constants[name] = value
                    changed = True
        if not changed:
            break

    base_path_values = javascript_base_path_values(text)
    seen_secret_values: set[tuple[str, str]] = set()

    def add_ast_secret(kind: str, value: str, line: int) -> None:
        if not plausible_secret_value(value):
            return
        fingerprint = hashlib.sha256(
            value.encode("utf-8", errors="ignore")
        ).hexdigest()[:12]
        key = (kind, fingerprint)
        if key in seen_secret_values:
            return
        seen_secret_values.add(key)
        secrets.append({
            "type": kind,
            "value": value,
            "redacted": False,
            "fingerprint": fingerprint,
            "source": source,
            "line": line,
            "confidence": "medium",
            "_raw": True,
        })

    for node in nodes:
        node_type = getattr(node, "type", "")
        loc = getattr(node, "loc", None)
        line = getattr(getattr(loc, "start", None), "line", 1)

        if node_type == "Literal" and isinstance(getattr(node, "value", None), str):
            value = node.value
            is_url = value.startswith(
                ("/", "./", "../", "http://", "https://", "//")
            )
            if value not in base_path_values and is_url:
                candidates.append((value, line, "ast_string"))

        elif node_type == "TemplateLiteral":
            value = static_js_value(node, constants)
            is_url = value and value.startswith(
                ("/", "./", "../", "http://", "https://", "//")
            )
            if is_url and value not in base_path_values:
                candidates.append((value, line, "ast_template"))

        elif node_type == "VariableDeclarator":
            name = getattr(getattr(node, "id", None), "name", "")
            value = static_js_value(getattr(node, "init", None), constants)
            if name and SENSITIVE_NAME_RE.search(name) and value:
                add_ast_secret(f"ast_variable:{name.lower()}", value, line)

        elif node_type == "AssignmentExpression":
            name = get_node_name(getattr(node, "left", None))
            value = static_js_value(getattr(node, "right", None), constants)
            final_name = name.rsplit(".", 1)[-1] if name else ""
            if final_name and SENSITIVE_NAME_RE.search(final_name) and value:
                add_ast_secret(f"ast_assignment:{final_name.lower()}", value, line)

        elif node_type == "Property":
            key_node = getattr(node, "key", None)
            key = getattr(key_node, "name", None)
            if key is None:
                key = getattr(key_node, "value", None)
            value = static_js_value(getattr(node, "value", None), constants)
            if (
                isinstance(key, str)
                and SENSITIVE_NAME_RE.search(key)
                and value
                and not safe_sensitive_property_value(key, value)
            ):
                add_ast_secret(f"ast_property:{key.lower()}", value, line)

    return secrets, candidates
