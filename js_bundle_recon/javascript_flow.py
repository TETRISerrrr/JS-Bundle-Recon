"""Восстановление API-путей через helper-функции и локальные переменные."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from .config import API_HINT_RE, HAVE_ESPRIMA, HTTP_METHODS
from .classification import classify_candidate
from .javascript_ast import ast_child_nodes, get_node_name, parse_esprima_tree, static_js_value
from .utils import (
    combine_base_url, contains_dynamic_template, line_number, redact_url_query,
)

def javascript_base_path_values(text: str) -> set[str]:
    pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+"
        r"(?P<name>[A-Za-z_$][\w$]*(?:base(?:url)?|root|prefix)[\w$]*)"
        r"\s*=\s*(?P<quote>[\"'`])(?P<value>[^\"'`\r\n]{2,300})(?P=quote)"
    )
    return {
        match.group("value").strip()
        for match in pattern.finditer(text)
        if match.group("value").strip().startswith("/")
    }


def _js_matching_delimiter(text: str, start: int, opening: str, closing: str) -> int:
    """Find a matching JS delimiter while ignoring strings and comments."""
    depth = 0
    state = "code"
    quote = ""
    index = start
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                index += 1
        elif state == "quoted":
            if char == "\\":
                index += 1
            elif char == quote:
                state = "code"
        elif state == "template":
            if char == "\\":
                index += 1
            elif char == "`":
                state = "code"
        else:
            if char == "/" and nxt == "/":
                state = "line_comment"
                index += 1
            elif char == "/" and nxt == "*":
                state = "block_comment"
                index += 1
            elif char in "'\"":
                state = "quoted"
                quote = char
            elif char == "`":
                state = "template"
            elif char == opening:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    return index
        index += 1
    return -1


def _js_split_top_level(text: str, delimiter: str = ",") -> list[str]:
    """Split a JS argument list without splitting nested expressions."""
    parts: list[str] = []
    start = 0
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    state = "code"
    quote = ""
    index = 0
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                index += 1
        elif state == "quoted":
            if char == "\\":
                index += 1
            elif char == quote:
                state = "code"
        elif state == "template":
            if char == "\\":
                index += 1
            elif char == "`":
                state = "code"
        else:
            if char == "/" and nxt == "/":
                state = "line_comment"
                index += 1
            elif char == "/" and nxt == "*":
                state = "block_comment"
                index += 1
            elif char in "'\"":
                state = "quoted"
                quote = char
            elif char == "`":
                state = "template"
            elif char in "([{":
                stack.append(char)
            elif char in ")]}":
                if stack and stack[-1] == pairs[char]:
                    stack.pop()
            elif char == delimiter and not stack:
                parts.append(text[start:index].strip())
                start = index + 1
        index += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _js_function_bodies(text: str) -> list[dict[str, Any]]:
    """Collect named function declarations and simple named arrow functions."""
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    declaration = re.compile(
        r"\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{"
    )
    for match in declaration.finditer(text):
        brace = match.end() - 1
        end = _js_matching_delimiter(text, brace, "{", "}")
        if end < 0:
            continue
        found.append({
            "name": match.group(1),
            "body": text[brace + 1:end],
            "start": match.start(),
            "body_start": brace + 1,
            "end": end,
            "kind": "function",
        })
        seen.add((match.group(1), match.start()))

    arrow = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
        r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*"
    )
    for match in arrow.finditer(text):
        name = match.group(1)
        pos = match.end()
        if pos < len(text) and text[pos] == "{":
            end = _js_matching_delimiter(text, pos, "{", "}")
            if end < 0:
                continue
            body = text[pos + 1:end]
            body_start = pos + 1
        else:
            # An expression-bodied arrow ends at the first top-level comma,
            # semicolon, or line break.
            tail = text[pos:]
            parts = _js_split_top_level(tail.replace("\n", "\u0000", 1), ",")
            stop_candidates = [x for x in (tail.find(";"), tail.find("\n")) if x >= 0]
            end = pos + min(stop_candidates) if stop_candidates else len(text)
            body = text[pos:end].strip()
            body_start = pos
        if (name, match.start()) not in seen:
            found.append({
                "name": name,
                "body": body,
                "start": match.start(),
                "body_start": body_start,
                "end": end,
                "kind": "arrow",
            })
    found.sort(key=lambda item: item["start"])
    return found


def _js_literal_prefix(expression: str) -> str | None:
    """Resolve the literal prefix of a request-path expression."""
    value = expression.strip()
    match = re.match(r"(?s)^(['\"`])((?:\\.|[\s\S])*?)\1", value)
    if not match:
        return None
    prefix = match.group(2)
    # A leading template literal may contain interpolation. Keep it as a
    # template marker rather than evaluating any expression.
    prefix = prefix.replace("\\/", "/")
    remainder = value[match.end():].strip()
    if remainder.startswith("+"):
        prefix += "${value}"
    return prefix


def static_api_helper_candidates(
    text: str,
    source: str,
    base_url: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    """Recover endpoint paths and preserve per-callsite method evidence."""
    api_match = re.search(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['\"`])"
        r"(?P<base>[^'\"`\r\n]{2,240})\2",
        text,
    )
    if not api_match:
        return []
    api_base_name = api_match.group(1)
    api_base = api_match.group("base").strip()
    if not api_base.startswith("/") or not API_HINT_RE.search(api_base):
        return []

    fetch_pattern = re.compile(
        rf"\bfetch\s*\(\s*{re.escape(api_base_name)}\s*\+\s*"
        r"([A-Za-z_$][\w$]*)\b"
    )
    fetch_match = fetch_pattern.search(text)
    if not fetch_match:
        return []
    path_parameter = fetch_match.group(1)
    call_wrapper = next(
        (item for item in _js_function_bodies(text) if item["name"] == "call"),
        None,
    )
    if not call_wrapper:
        return []
    call_params_match = re.search(
        r"\bfunction\s+call\s*\(\s*([A-Za-z_$][\w$]*)",
        text[call_wrapper["start"]:call_wrapper["body_start"]],
    )
    if not call_params_match or call_params_match.group(1) != path_parameter:
        return []
    if not re.search(
        r"\bmethod\s*:\s*[A-Za-z_$][\w$]*\.method\s*\|\|\s*['\"]GET['\"]",
        call_wrapper["body"],
    ):
        return []

    functions = _js_function_bodies(text)

    # Use Esprima's return-expression structure when available. The regex-only
    # fallback below intentionally remains available, but it cannot distinguish
    # a conditional query suffix from a dynamic path suffix (for example:
    # return 'me' + (tenant ? '?tenant=' + encodeURIComponent(tenant) : '')).
    helper_ast_tree = parse_esprima_tree(text) if HAVE_ESPRIMA else None
    ast_helper_return_cache: dict[str, list[str]] = {}

    def ast_helper_return_routes(helper_name: str) -> list[str]:
        if helper_name in ast_helper_return_cache:
            return ast_helper_return_cache[helper_name]
        tree = helper_ast_tree
        if tree is None:
            ast_helper_return_cache[helper_name] = []
            return []

        function_types = {
            "FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"
        }

        def expression_routes(node: Any, depth: int = 0) -> list[str]:
            if node is None or depth > 12:
                return []
            node_type = getattr(node, "type", "")
            if node_type == "Literal":
                value = getattr(node, "value", None)
                return [value] if isinstance(value, str) else []
            if node_type in {"ParenthesizedExpression", "ChainExpression", "TSAsExpression"}:
                return expression_routes(getattr(node, "expression", None), depth + 1)
            if node_type == "Identifier":
                return []
            if node_type == "TemplateLiteral":
                quasis = getattr(node, "quasis", []) or []
                expressions = getattr(node, "expressions", []) or []
                values = [""]
                for index, quasi in enumerate(quasis):
                    cooked = getattr(getattr(quasi, "value", None), "cooked", None)
                    raw = getattr(getattr(quasi, "value", None), "raw", "")
                    literal = cooked if isinstance(cooked, str) else str(raw)
                    values = [value + literal for value in values]
                    if index < len(expressions):
                        expr = expressions[index]
                        expr_values = expression_routes(expr, depth + 1)
                        if not expr_values:
                            expr_values = ["${" + (get_node_name(expr) or "value") + "}"]
                        values = [left + right for left in values[:8] for right in expr_values[:8]][:16]
                return list(dict.fromkeys(values))
            if node_type == "BinaryExpression" and getattr(node, "operator", None) == "+":
                left_node = getattr(node, "left", None)
                right_node = getattr(node, "right", None)
                left_values = expression_routes(left_node, depth + 1)
                right_values = expression_routes(right_node, depth + 1)
                if left_values and right_values:
                    return list(dict.fromkeys(
                        left + right for left in left_values[:8] for right in right_values[:8]
                    ))[:16]
                if left_values:
                    return list(dict.fromkeys(
                        value + "${value}" for value in left_values
                    ))[:16]
                if right_values:
                    return list(dict.fromkeys(
                        "${value}" + value for value in right_values
                    ))[:16]
                return []
            if node_type in {"ConditionalExpression", "LogicalExpression"}:
                values = expression_routes(getattr(node, "consequent", None), depth + 1)
                if node_type == "LogicalExpression":
                    values = expression_routes(getattr(node, "left", None), depth + 1)
                values += expression_routes(getattr(node, "alternate", None), depth + 1) if node_type == "ConditionalExpression" else expression_routes(getattr(node, "right", None), depth + 1)
                return list(dict.fromkeys(values))[:16]
            if node_type == "SequenceExpression":
                expressions = getattr(node, "expressions", []) or []
                return expression_routes(expressions[-1], depth + 1) if expressions else []
            if node_type == "CallExpression":
                callee_name = get_node_name(getattr(node, "callee", None)).lower()
                args = getattr(node, "arguments", []) or []
                if callee_name.endswith(".tostring") or callee_name == "tostring":
                    return ["${value}"]
                if callee_name.endswith("encodeuricomponent") or callee_name.endswith("encodeuri"):
                    arg_name = get_node_name(args[0]) if args else ""
                    return ["${" + (arg_name or "value") + "}"]
                return []
            value = static_js_value(node, {})
            return [value] if isinstance(value, str) else []

        found_routes: list[str] = []
        stack = [tree]
        while stack:
            node = stack.pop()
            if node is None or not hasattr(node, "type"):
                continue
            node_type = getattr(node, "type", "")
            node_name = get_node_name(getattr(node, "id", None)) if node_type in function_types else ""
            if node_type in function_types and node_name == helper_name:
                body = getattr(node, "body", None)
                body_stack = [body] if body is not None else []
                while body_stack:
                    current = body_stack.pop()
                    if current is None or not hasattr(current, "type"):
                        continue
                    current_type = getattr(current, "type", "")
                    if current is not body and current_type in function_types:
                        continue
                    if current_type == "ReturnStatement":
                        found_routes.extend(expression_routes(getattr(current, "argument", None)))
                        continue
                    body_stack.extend(ast_child_nodes(current))
            stack.extend(ast_child_nodes(node))
        routes = list(dict.fromkeys(
            route.strip() for route in found_routes
            if isinstance(route, str) and route.strip()
        ))[:16]
        ast_helper_return_cache[helper_name] = routes
        return routes

    helper_routes: dict[str, list[tuple[str, int]]] = {}
    for function in functions:
        name = str(function["name"])
        if not (name.lower().startswith("path") or name.lower().endswith("path")):
            continue
        call_count = len(re.findall(rf"\b{re.escape(name)}\s*\(", text))
        if call_count < (2 if function["kind"] == "function" else 1):
            continue
        return_pattern = re.compile(
            r"\breturn\s*(?:\(?\s*)?(['\"`])((?:\\.|[\s\S])*?)\1"
        )
        return_body = str(function["body"])
        return_matches = list(return_pattern.finditer(return_body))
        if function["kind"] == "arrow" and not return_matches:
            expression_literal = re.match(r"\s*(['\"`])((?:\\.|[\s\S])*?)\1", return_body)
            if expression_literal:
                return_matches = [expression_literal]
        values: list[tuple[str, int]] = []
        ast_routes = ast_helper_return_routes(name)
        if ast_routes:
            # Collapse optional-query alternatives that target the same endpoint
            # (e.g. `me` and `me?tenant=${tenant}`) to the richer query template.
            # This avoids duplicating a single callsite for each conditional arm.
            best_route_by_path: dict[str, str] = {}
            for route in ast_routes:
                try:
                    parsed_route = urlparse(route)
                    route_path = parsed_route.path or route.split("?", 1)[0]
                    query_count = len(parse_qsl(parsed_route.query, keep_blank_values=True))
                    score = (int(bool(parsed_route.query)), query_count, len(parsed_route.query), len(route))
                except ValueError:
                    route_path = route
                    score = (0, 0, 0, len(route))
                previous = best_route_by_path.get(route_path)
                if previous is None:
                    best_route_by_path[route_path] = route
                else:
                    previous_parsed = urlparse(previous)
                    previous_score = (
                        int(bool(previous_parsed.query)),
                        len(parse_qsl(previous_parsed.query, keep_blank_values=True)),
                        len(previous_parsed.query),
                        len(previous),
                    )
                    if score > previous_score:
                        best_route_by_path[route_path] = route
            ast_routes = list(best_route_by_path.values())
            # Keep the source line at the helper's return expression for auditability.
            return_offset_match = re.search(r"\breturn\b", return_body)
            return_offset = return_offset_match.start() if return_offset_match else 0
            return_line = line_number(
                text, int(function["body_start"]) + return_offset
            )
            values = [(route, return_line) for route in ast_routes]
        for match in ([] if ast_routes else return_matches):
            route = match.group(2).strip().replace("\\/", "/")
            # Preserve a dynamic suffix after a literal prefix, e.g.
            # return 'notes?tenant=' + encodeURIComponent(tenantId).
            if return_body[match.end():].lstrip().startswith("+"):
                tail = return_body[match.end():]
                # Prefer a literal query-key suffix when the helper conditionally
                # appends one, e.g. 'me' + (tenant ? '?tenant=' + encode(...) : '').
                # This keeps the dynamic component in the query instead of
                # misclassifying /me${value} as a dynamic path template.
                query_suffix = re.search(
                    r"([\"'`])([?&][A-Za-z0-9_.~-]+=[^\"'`]*?)\1", tail
                )
                if query_suffix:
                    route += query_suffix.group(2) + "${value}"
                else:
                    route += "${value}"
            if (
                not route
                or len(route) > 240
                or route.startswith(("http://", "https://", "//", "data:", "blob:"))
                or not re.fullmatch(r"[A-Za-z0-9_$./?&=%:+{}-]+", route)
                or route in {"/", "./", "../"}
            ):
                continue
            absolute_offset = int(function["body_start"]) + match.start(2)
            values.append((route, line_number(text, absolute_offset)))
        if values:
            helper_routes[name] = list(dict.fromkeys(values))

    # Query parameters may be assembled in a shared helper such as
    # scopeQuery() / periodParams(), then serialized by a path* helper.
    functions_by_name: dict[str, list[dict[str, Any]]] = {}
    direct_query_params: dict[str, set[str]] = {}
    for function in functions:
        function_name = str(function["name"])
        functions_by_name.setdefault(function_name, []).append(function)
        body = str(function["body"])
        keys = {
            match.group(2)
            for match in re.finditer(
                r"\.(?:set|append)\s*\(\s*(['\"])([^'\"]+)\1",
                body,
            )
        }
        if keys:
            direct_query_params.setdefault(function_name, set()).update(keys)

    def query_params_for_function(function_name: str, seen: set[str] | None = None) -> set[str]:
        visited = set(seen or ())
        if function_name in visited or len(visited) >= 8:
            return set()
        visited.add(function_name)
        params = set(direct_query_params.get(function_name, set()))
        for function in functions_by_name.get(function_name, []):
            body = str(function["body"])
            called_names = set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", body))
            for called_name in called_names.intersection(functions_by_name):
                if called_name not in visited:
                    params.update(query_params_for_function(called_name, visited))
        return params

    helper_query_params: dict[str, list[str]] = {}
    for helper_name in helper_routes:
        params = query_params_for_function(helper_name)
        if params:
            helper_query_params[helper_name] = sorted(params, key=str.lower)

    def methods_for_call(wrapper_name: str, args: list[str]) -> list[str]:
        if wrapper_name != "call":
            return ["GET"]
        options = args[1] if len(args) > 1 else ""
        method_values = [value.upper() for _, value in re.findall(
            r"\bmethod\s*:\s*(['\"])([A-Za-z]+)\1", options
        )]
        if not method_values and re.search(r"\bmethod\s*:", options):
            # A variable/computed method is not safe to guess as GET.
            return ["UNKNOWN"]
        methods = list(dict.fromkeys(method_values)) or ["GET"]
        if method_values and re.search(r"\?\s*\{", options) and re.search(
            r":\s*\{\s*\}\s*$", options, re.S
        ):
            methods = list(dict.fromkeys(methods + ["GET"]))
        return [method for method in methods if method in HTTP_METHODS] or ["UNKNOWN"]

    # Map path-helper calls to their real outer wrapper callsites. This avoids
    # assigning a method based only on the helper's declaration line.
    helper_callsites: dict[str, list[dict[str, Any]]] = {
        name: [] for name in helper_routes
    }
    for wrapper_name in ("call", "getFresh", "fill"):
        for match in re.finditer(rf"\b{wrapper_name}\s*\(", text):
            prefix = text[max(0, match.start() - 24):match.start()]
            if re.search(r"function\s+$", prefix):
                continue
            open_pos = match.end() - 1
            close_pos = _js_matching_delimiter(text, open_pos, "(", ")")
            if close_pos < 0:
                continue
            args = _js_split_top_level(text[open_pos + 1:close_pos])
            route_index = 1 if wrapper_name == "fill" else 0
            if route_index >= len(args):
                continue
            helper_match = re.fullmatch(
                r"\s*([A-Za-z_$][\w$]*)\s*\(\s*\)\s*", args[route_index]
            )
            if not helper_match:
                continue
            helper_name = helper_match.group(1)
            if helper_name not in helper_callsites:
                continue
            for method in methods_for_call(wrapper_name, args):
                helper_callsites[helper_name].append({
                    "line": line_number(text, match.start()),
                    "method": method,
                    "wrapper": wrapper_name,
                    "helper": helper_name,
                    "association_quality": "static_helper_function_flow",
                })

    # Follow helper-return values through local aliases and ordinary function
    # parameters, e.g. pathPurchaseItem() -> local `path` -> call(path), or
    # paidReturnPath() -> `mePath` -> `initialMePath` -> call(initialMePath).
    # This remains conservative: only named variables and known wrapper calls
    # are linked; arbitrary string/data transformations are not evaluated.
    wrapper_names = {"call", "getFresh", "fill"}
    functions_by_name: dict[str, list[dict[str, Any]]] = {}
    for function in functions:
        functions_by_name.setdefault(str(function["name"]), []).append(function)

    def function_parameters(function: dict[str, Any]) -> list[str]:
        header = text[int(function["start"]):int(function["body_start"])]
        match = re.search(r"(?:function\s+[A-Za-z_$][\w$]*|(?:const|let|var)\s+[A-Za-z_$][\w$]*)\s*\((.*?)\)", header, re.S)
        if not match:
            return []
        names: list[str] = []
        for item in _js_split_top_level(match.group(1)):
            param_match = re.match(r"\s*([A-Za-z_$][\w$]*)", item)
            if param_match:
                names.append(param_match.group(1))
            else:
                names.append("")
        return names

    def split_js_assignment(expression: str) -> tuple[str, str] | None:
        stack: list[str] = []
        pairs = {")": "(", "]": "[", "}": "{"}
        quote = ""
        state = "code"
        index = 0
        while index < len(expression):
            char = expression[index]
            nxt = expression[index + 1] if index + 1 < len(expression) else ""
            if state in {"single", "double", "template"}:
                if char == "\\":
                    index += 2
                    continue
                if (state == "single" and char == "'") or (state == "double" and char == '"') or (state == "template" and char == "`"):
                    state = "code"
            else:
                if char == "'":
                    state = "single"
                elif char == '"':
                    state = "double"
                elif char == "`":
                    state = "template"
                elif char in "([{":
                    stack.append(char)
                elif char in ")]}":
                    if stack and stack[-1] == pairs[char]:
                        stack.pop()
                elif char == "=" and not stack:
                    prev = expression[index - 1] if index else ""
                    if nxt != "=" and prev not in "=!<>" and nxt != ">":
                        return expression[:index].strip(), expression[index + 1:].strip()
            index += 1
        return None

    def body_without_nested_functions(function: dict[str, Any]) -> str:
        body = str(function["body"])
        absolute_start = int(function["body_start"])
        chars = list(body)
        for child in functions:
            child_start = int(child["start"])
            child_end = int(child["end"])
            if child_start <= int(function["start"]) or child_start < absolute_start or child_end > int(function["end"]):
                continue
            rel_start = max(0, child_start - absolute_start)
            rel_end = min(len(chars), child_end - absolute_start + 1)
            for pos in range(rel_start, rel_end):
                if chars[pos] not in "\r\n":
                    chars[pos] = " "
        return "".join(chars)

    def identifier_names(expression: str) -> set[str]:
        return set(re.findall(r"(?<![A-Za-z0-9_$])[A-Za-z_$][\w$]*(?![A-Za-z0-9_$])", expression))

    def collect_tainted_locals(
        function: dict[str, Any],
        seed_names: set[str],
        helper_name: str,
    ) -> set[str]:
        body = body_without_nested_functions(function)
        tainted = set(seed_names)
        declaration_pattern = re.compile(r"\b(?:const|let|var)\s+([^;]+);", re.S)
        declarations: list[tuple[str, str]] = []
        for declaration in declaration_pattern.finditer(body):
            for declarator in _js_split_top_level(declaration.group(1)):
                assignment = split_js_assignment(declarator)
                if not assignment:
                    continue
                left, right = assignment
                left_match = re.fullmatch(r"[A-Za-z_$][\w$]*", left.strip())
                if left_match:
                    declarations.append((left.strip(), right))
        helper_call = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(helper_name)}\s*\(\s*\)")
        for name, right in declarations:
            if helper_call.search(right):
                tainted.add(name)
        for _ in range(min(8, len(declarations) + 1)):
            changed = False
            for name, right in declarations:
                if name not in tainted and identifier_names(right).intersection(tainted):
                    tainted.add(name)
                    changed = True
            if not changed:
                break
        return tainted

    def append_indirect_callsites(helper_name: str, helper_offset: int) -> None:
        containing = [
            function for function in functions
            if int(function["body_start"]) <= helper_offset <= int(function["end"])
        ]
        if not containing:
            return
        root_function = min(containing, key=lambda item: int(item["end"]) - int(item["start"]))
        queue: list[tuple[dict[str, Any], set[str], int]] = [(root_function, set(), 0)]
        visited: set[tuple[str, tuple[str, ...]]] = set()
        while queue:
            function, seed_names, depth = queue.pop(0)
            if depth > 4:
                continue
            function_name = str(function["name"])
            state_key = (function_name, tuple(sorted(seed_names)))
            if state_key in visited:
                continue
            visited.add(state_key)
            body = body_without_nested_functions(function)
            tainted = collect_tainted_locals(function, seed_names, helper_name)
            body_start = int(function["body_start"])

            for wrapper_name in wrapper_names:
                for wrapper_match in re.finditer(rf"\b{wrapper_name}\s*\(", body):
                    prefix = body[max(0, wrapper_match.start() - 32):wrapper_match.start()]
                    if re.search(r"function\s+$", prefix):
                        continue
                    open_pos = wrapper_match.end() - 1
                    close_pos = _js_matching_delimiter(body, open_pos, "(", ")")
                    if close_pos < 0:
                        continue
                    args = _js_split_top_level(body[open_pos + 1:close_pos])
                    route_index = 1 if wrapper_name == "fill" else 0
                    if route_index >= len(args) or not identifier_names(args[route_index]).intersection(tainted):
                        continue
                    call_line = line_number(text, body_start + wrapper_match.start())
                    for method in methods_for_call(wrapper_name, args):
                        helper_callsites[helper_name].append({
                            "line": call_line,
                            "method": method,
                            "wrapper": wrapper_name,
                            "helper": helper_name,
                            "association_quality": (
                                "local_variable_data_flow" if depth == 0
                                else "interprocedural_parameter_data_flow"
                            ),
                        })

            if depth >= 4:
                continue
            # Propagate a tainted argument into a known function's matching
            # parameter, then inspect that function for its network wrapper.
            for callee_name, callee_functions in functions_by_name.items():
                if callee_name in wrapper_names:
                    continue
                call_pattern = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(callee_name)}\s*\(")
                for call_match in call_pattern.finditer(body):
                    prefix = body[max(0, call_match.start() - 24):call_match.start()]
                    if re.search(r"function\s+$", prefix):
                        continue
                    open_pos = call_match.end() - 1
                    close_pos = _js_matching_delimiter(body, open_pos, "(", ")")
                    if close_pos < 0:
                        continue
                    args = _js_split_top_level(body[open_pos + 1:close_pos])
                    for callee_function in callee_functions:
                        params = function_parameters(callee_function)
                        if not params:
                            continue
                        child_seed = {
                            params[index]
                            for index, argument in enumerate(args[:len(params)])
                            if params[index] and identifier_names(argument).intersection(tainted)
                        }
                        if child_seed:
                            queue.append((callee_function, child_seed, depth + 1))

    for helper_name in helper_routes:
        # Existing direct-wrapper callsites already have exact source lines.
        helper_pattern = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(helper_name)}\s*\(\s*\)")
        for helper_match in helper_pattern.finditer(text):
            if any(site["line"] == line_number(text, helper_match.start()) for site in helper_callsites[helper_name]):
                continue
            append_indirect_callsites(helper_name, helper_match.start())
            # One helper declaration can be called in several functions; keep
            # searching all references rather than stopping at the first one.

    results: list[tuple[str, dict[str, Any]]] = []

    def add_route(
        route_value: str,
        line: int,
        method: str,
        evidence_kind: str,
        call_name: str,
        callsite: dict[str, Any] | None = None,
        definition_line: int | None = None,
    ) -> None:
        route_value = route_value.strip()
        if not route_value:
            return
        combined = combine_base_url(api_base, route_value)
        if not combined:
            return
        try:
            parsed_combined = urlparse(combined)
        except ValueError:
            return
        dynamic_path = bool(re.search(r"\$\{[^}]+\}|RECON_VALUE", parsed_combined.path))
        dynamic_query = bool(
            re.search(r"\$\{[^}]*\}|\$[A-Za-z_$][\w$]*|RECON_VALUE", unquote(parsed_combined.query))
        )
        category, record = classify_candidate(
            combined, source, line, base_url, "client_request", method, True
        )
        if not record:
            return
        if dynamic_path:
            category = "api_route_candidates"
            record["candidate_type"] = "dynamic_api_path_template"
            record["verification_status"] = "statically_linked_template"
            record["confidence"] = "medium"
        else:
            category = "api_endpoints"
            record["verification_status"] = "statically_linked"
            record["confidence"] = "medium"
        if dynamic_query:
            record["dynamic_query_template"] = True
        if call_name in helper_query_params:
            record["query_params"] = sorted(
                set(record.get("query_params", [])) | set(helper_query_params[call_name]),
                key=str.lower,
            )
        record["detected_by"] = sorted(
            set(record.get("detected_by", [])) | {"static_helper_flow"}
        )
        record["association_quality"] = evidence_kind
        record["evidence"] = "api_path_flows_to_shared_fetch_wrapper"
        record["evidence_strength"] = evidence_kind
        record["static_call_evidence"] = {
            "api_base_variable": api_base_name,
            "fetch_path_parameter": path_parameter,
            "wrapper": call_name,
            "method": method,
            "route_expression": redact_url_query(route_value),
            "association_quality": evidence_kind,
        }
        if definition_line is not None:
            record["static_call_evidence"]["definition_line"] = int(definition_line)
        if callsite:
            site = {
                "source": source,
                "line": int(callsite["line"]),
                "method": method,
                "wrapper": str(callsite.get("wrapper") or call_name),
                "route_expression": redact_url_query(route_value),
                "association_quality": evidence_kind,
            }
            if definition_line is not None:
                site["definition_line"] = int(definition_line)
            if callsite.get("helper"):
                site["helper"] = str(callsite["helper"])
            record["callsites"] = [site]
            record["line"] = int(callsite["line"])
        results.append((category, record))

    def helper_reference_locations(helper_name: str) -> list[dict[str, Any]]:
        """Locate references that were not resolved to a shared-wrapper callsite."""
        pattern = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(helper_name)}(?![A-Za-z0-9_$])")
        definition_offsets: set[int] = set()
        for function in functions:
            if str(function.get("name")) != helper_name:
                continue
            declaration_region = text[int(function["start"]):int(function["body_start"])]
            declaration_match = pattern.search(declaration_region)
            if declaration_match:
                definition_offsets.add(int(function["start"]) + declaration_match.start())

        references: list[dict[str, Any]] = []
        seen_references: set[tuple[int, str]] = set()
        for match in pattern.finditer(text):
            if match.start() in definition_offsets:
                continue
            tail = text[match.end():]
            reference_kind = "call_expression" if re.match(r"\s*\(", tail) else "function_value_reference"
            line = line_number(text, match.start())
            key = (line, reference_kind)
            if key in seen_references:
                continue
            seen_references.add(key)
            references.append({"line": line, "kind": reference_kind})
        return references

    def unresolved_helper_candidate(
        helper_name: str,
        route_value: str,
        definition_line: int,
    ) -> None:
        """Keep an unlinked helper visible without claiming a proven endpoint.

        A route-helper declaration can be referenced through a lookup table or
        callback and still have no statically-resolved call into call/getFresh/fill.
        In that case the definition is useful reconnaissance evidence, but it is
        not enough to label the route as a statically-linked API endpoint.
        """
        combined = combine_base_url(api_base, route_value)
        if not combined:
            return
        category, record = classify_candidate(
            combined, source, definition_line, base_url, "client_request", "UNKNOWN", True
        )
        if not record:
            return

        record["candidate_type"] = "unresolved_api_helper_definition"
        record["verification_status"] = "helper_reference_unresolved"
        record["confidence"] = "low"
        record["association_quality"] = "unresolved_helper_definition"
        record["evidence"] = "api_path_helper_definition_without_resolved_callsite"
        record["evidence_strength"] = "helper_definition_only"
        record["detected_by"] = sorted(
            set(record.get("detected_by", [])) | {"static_helper_definition"}
        )
        record.pop("static_call_evidence", None)
        record.pop("callsites", None)
        reference_locations = helper_reference_locations(helper_name)
        record["helper_definition_evidence"] = {
            "helper": helper_name,
            "definition_line": int(definition_line),
            "api_base_variable": api_base_name,
            "fetch_path_parameter": path_parameter,
            "resolution": "no_callsite_resolved_to_shared_wrapper",
            "references": reference_locations,
        }
        if helper_name in helper_query_params:
            record["query_params"] = sorted(
                set(record.get("query_params", [])) | set(helper_query_params[helper_name]),
                key=str.lower,
            )
        if contains_dynamic_template(route_value):
            parsed_route = urlparse(route_value)
            if contains_dynamic_template(parsed_route.query):
                record["dynamic_query_template"] = True
        results.append(("api_route_candidates", record))

    for helper_name, routes in helper_routes.items():
        sites = helper_callsites.get(helper_name, [])
        for route, definition_line in routes:
            if sites:
                for site in sites:
                    add_route(
                        route,
                        int(site["line"]),
                        str(site["method"]),
                        str(site.get("association_quality") or "static_helper_function_flow"),
                        helper_name,
                        site,
                        definition_line,
                    )
            else:
                # A helper declaration/reference without a resolved shared-wrapper
                # callsite is a candidate only. Do not fabricate GET or claim a
                # statically-linked endpoint from the helper definition line.
                unresolved_helper_candidate(helper_name, route, definition_line)

    # Direct call(...) invocations: capture the method and each callsite.
    for match in re.finditer(r"\bcall\s*\(", text):
        prefix = text[max(0, match.start() - 20):match.start()]
        if re.search(r"function\s+$", prefix):
            continue
        open_pos = match.end() - 1
        close_pos = _js_matching_delimiter(text, open_pos, "(", ")")
        if close_pos < 0:
            continue
        args = _js_split_top_level(text[open_pos + 1:close_pos])
        if not args:
            continue
        route_expr = args[0].strip()
        route_prefix = _js_literal_prefix(route_expr)
        if route_prefix is None:
            # Helper-call routes are handled once through helper_callsites above.
            continue
        for method in methods_for_call("call", args):
            call_line = line_number(text, match.start())
            add_route(
                route_prefix,
                call_line,
                method,
                "direct_call_argument_flow",
                "call",
                {"line": call_line, "method": method, "wrapper": "call"},
            )

    # Literal paths passed directly into getFresh(path) or fill(id, path, ...).
    for wrapper_name in ("getFresh", "fill"):
        for match in re.finditer(rf"\b{wrapper_name}\s*\(", text):
            prefix = text[max(0, match.start() - 24):match.start()]
            if re.search(r"function\s+$", prefix):
                continue
            open_pos = match.end() - 1
            close_pos = _js_matching_delimiter(text, open_pos, "(", ")")
            if close_pos < 0:
                continue
            args = _js_split_top_level(text[open_pos + 1:close_pos])
            route_index = 1 if wrapper_name == "fill" else 0
            if route_index >= len(args):
                continue
            route_expr = args[route_index].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*\s*\(\s*\)", route_expr):
                # Helper-call routes were already recorded with callsite data.
                continue
            route_prefix = _js_literal_prefix(route_expr)
            if route_prefix is None:
                continue
            call_line = line_number(text, match.start())
            add_route(
                route_prefix,
                call_line,
                "GET",
                "direct_wrapper_argument_flow",
                wrapper_name,
                {"line": call_line, "method": "GET", "wrapper": wrapper_name},
            )

    return results
