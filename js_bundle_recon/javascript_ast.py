"""AST-анализ JavaScript: разбор дерева и поиск вызовов сетевых функций."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from .config import HAVE_ESPRIMA, esprima

def get_node_name(node: Any) -> str:
    if node is None:
        return ""
    node_type = getattr(node, "type", "")
    if node_type == "Identifier":
        return str(getattr(node, "name", ""))
    if node_type == "ThisExpression":
        return "this"
    if node_type == "MemberExpression":
        obj = get_node_name(getattr(node, "object", None))
        prop_node = getattr(node, "property", None)
        prop = getattr(prop_node, "name", None)
        if prop is None:
            prop = getattr(prop_node, "value", None)
        return f"{obj}.{prop}" if obj and prop else obj
    return ""


def ast_child_nodes(node: Any) -> list[Any]:
    children: list[Any] = []
    if node is None or not hasattr(node, "__dict__"):
        return children
    for value in node.__dict__.values():
        if isinstance(value, list):
            children.extend(item for item in value if hasattr(item, "type"))
        elif hasattr(value, "type"):
            children.append(value)
    return children


def ast_contains_identifier(node: Any, name: str) -> bool:
    stack = [node]
    while stack:
        current = stack.pop()
        if current is None or not hasattr(current, "type"):
            continue
        if (
            getattr(current, "type", "") == "Identifier"
            and getattr(current, "name", None) == name
        ):
            return True
        stack.extend(ast_child_nodes(current))
    return False


def ast_function_parameter_name(node: Any) -> str | None:
    node_type = getattr(node, "type", "")
    if node_type == "Identifier":
        return str(getattr(node, "name", "")) or None
    if node_type in {"AssignmentPattern", "RestElement"}:
        return ast_function_parameter_name(
            getattr(node, "left", None) or getattr(node, "argument", None)
        )
    return None


def static_js_value(
    node: Any,
    constants: dict[str, str],
    depth: int = 0,
) -> str | None:
    if node is None or depth > 12:
        return None

    node_type = getattr(node, "type", "")
    if node_type == "Literal" and isinstance(getattr(node, "value", None), str):
        return node.value
    if node_type == "Identifier":
        return constants.get(getattr(node, "name", ""))
    if node_type in {"ParenthesizedExpression", "ChainExpression", "TSAsExpression"}:
        return static_js_value(getattr(node, "expression", None), constants, depth + 1)
    if node_type == "AssignmentExpression":
        return static_js_value(getattr(node, "right", None), constants, depth + 1)
    if node_type == "MemberExpression":
        return constants.get(get_node_name(node))
    if node_type == "NewExpression":
        callee_name = get_node_name(getattr(node, "callee", None)).lower()
        args = getattr(node, "arguments", []) or []
        first = static_js_value(args[0], constants, depth + 1) if args else None
        if callee_name in {"request", "window.request"}:
            return first
        if callee_name in {"url", "window.url"} and first:
            base = static_js_value(args[1], constants, depth + 1) if len(args) > 1 else None
            if base:
                return urljoin(base, first)
            return first
    if node_type == "TemplateLiteral":
        quasis = getattr(node, "quasis", []) or []
        expressions = getattr(node, "expressions", []) or []
        parts: list[str] = []
        for index, quasi in enumerate(quasis):
            value = getattr(getattr(quasi, "value", None), "cooked", None)
            raw = getattr(getattr(quasi, "value", None), "raw", "")
            parts.append(value if isinstance(value, str) else str(raw))
            if index < len(expressions):
                expression = expressions[index]
                resolved = static_js_value(expression, constants, depth + 1)
                if resolved is not None:
                    parts.append(resolved)
                else:
                    parts.append("${" + (get_node_name(expression) or "value") + "}")
        return "".join(parts)
    if node_type == "BinaryExpression" and getattr(node, "operator", None) == "+":
        left_node = getattr(node, "left", None)
        right_node = getattr(node, "right", None)
        left = static_js_value(left_node, constants, depth + 1)
        right = static_js_value(right_node, constants, depth + 1)
        if left is not None and right is not None:
            return left + right
        if left is not None:
            return left + "${" + (get_node_name(right_node) or "value") + "}"
        if right is not None:
            return "${" + (get_node_name(left_node) or "value") + "}" + right
    if node_type == "ConditionalExpression":
        consequent = static_js_value(
            getattr(node, "consequent", None), constants, depth + 1
        )
        alternate = static_js_value(
            getattr(node, "alternate", None), constants, depth + 1
        )
        if consequent and consequent == alternate:
            return consequent
    return None


def object_property_node(
    node: Any,
    name: str,
    object_constants: dict[str, Any] | None = None,
) -> Any:
    if getattr(node, "type", "") == "Identifier" and object_constants:
        node = object_constants.get(getattr(node, "name", ""), node)
    if getattr(node, "type", "") != "ObjectExpression":
        return None
    for prop in getattr(node, "properties", []) or []:
        key_node = getattr(prop, "key", None)
        key = getattr(key_node, "name", None)
        if key is None:
            key = getattr(key_node, "value", None)
        if str(key).lower() == name.lower():
            return getattr(prop, "value", None)
    return None


def object_property_value(
    node: Any,
    name: str,
    constants: dict[str, str],
    object_constants: dict[str, Any] | None = None,
) -> str | None:
    value_node = object_property_node(node, name, object_constants)
    return static_js_value(value_node, constants)


def object_keys(
    node: Any,
    object_constants: dict[str, Any] | None = None,
    depth: int = 0,
) -> list[str]:
    if node is None or depth > 8:
        return []
    if getattr(node, "type", "") == "Identifier" and object_constants:
        node = object_constants.get(getattr(node, "name", ""), node)
    node_type = getattr(node, "type", "")
    if node_type in {"CallExpression", "NewExpression"}:
        callee = get_node_name(getattr(node, "callee", None)).lower()
        if (
            callee.endswith("json.stringify")
            or callee == "json.stringify"
            or callee.endswith("urlsearchparams")
            or callee.endswith("headers")
        ):
            args = getattr(node, "arguments", []) or []
            return object_keys(args[0], object_constants, depth + 1) if args else []
    if node_type not in {"ObjectExpression", "ObjectPattern"}:
        return []
    keys: set[str] = set()
    for prop in getattr(node, "properties", []) or []:
        key_node = getattr(prop, "key", None)
        key = getattr(key_node, "name", None)
        if key is None:
            key = getattr(key_node, "value", None)
        if isinstance(key, str) and re.fullmatch(r"[A-Za-z_$][\w$.-]{0,80}", key):
            keys.add(key)
    return sorted(keys, key=str.lower)


def request_metadata(
    headers_node: Any = None,
    body_node: Any = None,
    params_node: Any = None,
    object_constants: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    header_names = object_keys(headers_node, object_constants)
    body_fields = object_keys(body_node, object_constants)
    query_fields = object_keys(params_node, object_constants)
    if header_names:
        metadata["request_headers"] = header_names
    if body_fields:
        metadata["body_fields"] = body_fields
    if query_fields:
        metadata["query_params"] = sorted(
            set(query_fields), key=str.lower
        )
    return metadata


def sanitize_esprima_source(text: str) -> str:
    output: list[str] = []
    index = 0
    length = len(text)
    state = "code"
    quote = ""
    while index < length:
        char = text[index]
        next_char = text[index + 1] if index + 1 < length else ""
        next_two = text[index + 2] if index + 2 < length else ""

        if state == "line_comment":
            output.append(char)
            if char == "\n":
                state = "code"
            index += 1
            continue
        if state == "block_comment":
            output.append(char)
            if char == "*" and next_char == "/":
                output.append("/")
                index += 2
                state = "code"
            else:
                index += 1
            continue
        if state == "string":
            output.append(char)
            if char == "\\" and index + 1 < length:
                output.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                state = "code"
            index += 1
            continue

        if char == "/" and next_char == "/":
            output.extend(("/", "/"))
            index += 2
            state = "line_comment"
            continue
        if char == "/" and next_char == "*":
            output.extend(("/", "*"))
            index += 2
            state = "block_comment"
            continue
        if char in {"'", '"', "`"}:
            quote = char
            output.append(char)
            index += 1
            state = "string"
            continue

        if text.startswith("?.(", index):
            output.append("(")
            index += 3
            continue
        if text.startswith("?.[", index):
            output.append("[")
            index += 3
            continue
        if text.startswith("?.", index):
            output.append(".")
            index += 2
            continue
        if text.startswith("??=", index):
            output.append("=")
            index += 3
            continue
        if text.startswith("??", index):
            output.append("||")
            index += 2
            continue
        if char.isdigit():
            end = index + 1
            while end < length and (text[end].isdigit() or text[end] == "_"):
                end += 1
            if end < length and text[end] == "n":
                end += 1
            number = text[index:end].replace("_", "")
            if number.endswith("n"):
                number = number[:-1]
            output.append(number)
            index = end
            continue

        output.append(char)
        index += 1

    return "".join(output)


def parse_esprima_tree(text: str) -> Any | None:
    if not HAVE_ESPRIMA:
        return None
    parser_options = {"tolerant": True, "jsx": True, "loc": True}
    variants = [text]
    sanitized = sanitize_esprima_source(text)
    if sanitized != text:
        variants.append(sanitized)
    for candidate in variants:
        for parser in (esprima.parseScript, esprima.parseModule):
            try:
                return parser(candidate, parser_options)
            except Exception:
                continue
    return None


def add_nested_object_constants(
    node: Any,
    prefix: str,
    constants: dict[str, str],
    object_constants: dict[str, Any],
    depth: int = 0,
) -> None:
    if node is None or depth > 8 or getattr(node, "type", "") != "ObjectExpression":
        return
    object_constants[prefix] = node
    for prop in getattr(node, "properties", []) or []:
        key_node = getattr(prop, "key", None)
        key = getattr(key_node, "name", None)
        if key is None:
            key = getattr(key_node, "value", None)
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_$][\w$.-]{0,100}", key):
            continue
        value_node = getattr(prop, "value", None)
        qualified_name = f"{prefix}.{key}"
        if getattr(value_node, "type", "") == "ObjectExpression":
            add_nested_object_constants(
                value_node, qualified_name, constants, object_constants, depth + 1
            )
        else:
            value = static_js_value(value_node, constants)
            if value is not None:
                constants[qualified_name] = value
