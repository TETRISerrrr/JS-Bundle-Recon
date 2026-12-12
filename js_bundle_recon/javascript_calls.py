"""Распознавание fetch/axios и пользовательских API-обёрток в AST."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from .config import API_CLIENT_RE, API_HINT_RE, API_HOST_RE, HAVE_ESPRIMA, HTTP_METHODS
from .classification import classify_candidate
from .javascript_ast import (
    add_nested_object_constants, ast_child_nodes, ast_contains_identifier,
    ast_function_parameter_name, get_node_name, object_keys, object_property_node,
    object_property_value, parse_esprima_tree, request_metadata, static_js_value,
)
from .utils import (
    combine_base_url, contains_dynamic_template, has_dynamic_path_template,
    normalize_method, redact_url_query,
)

def ast_call_candidates(
    text: str,
    source: str,
    base_url: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    if not HAVE_ESPRIMA:
        return []

    tree = parse_esprima_tree(text)
    if tree is None:
        return []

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
    object_constants: dict[str, Any] = {}
    for _ in range(4):
        changed = False
        for node in nodes:
            node_type = getattr(node, "type", "")
            if node_type == "VariableDeclarator":
                identifier = getattr(node, "id", None)
                name = getattr(identifier, "name", None)
                init = getattr(node, "init", None)
                if not name:
                    continue
                object_init = init
                if getattr(init, "type", "") == "CallExpression":
                    factory_name = get_node_name(getattr(init, "callee", None)).lower()
                    factory_args = getattr(init, "arguments", []) or []
                    if factory_name in {"object.freeze", "object.seal", "object.preventextensions"} and factory_args:
                        object_init = factory_args[0]
                if getattr(object_init, "type", "") == "ObjectExpression":
                    add_nested_object_constants(
                        object_init, name, constants, object_constants
                    )
                    changed = True
                value = static_js_value(init, constants)
                if value is not None and constants.get(name) != value:
                    constants[name] = value
                    changed = True
            elif node_type == "AssignmentExpression":
                left = get_node_name(getattr(node, "left", None))
                value = static_js_value(getattr(node, "right", None), constants)
                if left and value is not None and constants.get(left) != value:
                    constants[left] = value
                    changed = True
        if not changed:
            break

    xhr_variables: set[str] = set()
    for node in nodes:
        if getattr(node, "type", "") != "VariableDeclarator":
            continue
        variable_name = getattr(getattr(node, "id", None), "name", None)
        init = getattr(node, "init", None)
        if not variable_name or getattr(init, "type", "") != "NewExpression":
            continue
        constructor_name = get_node_name(getattr(init, "callee", None)).lower()
        if constructor_name.endswith("xmlhttprequest"):
            xhr_variables.add(variable_name)

    xhr_headers: dict[str, set[str]] = {}
    xhr_bodies: dict[str, list[str]] = {}
    for node in nodes:
        if getattr(node, "type", "") != "CallExpression":
            continue
        callee_name = get_node_name(getattr(node, "callee", None))
        parts = callee_name.split(".")
        if len(parts) < 2:
            continue
        object_name = ".".join(parts[:-1])
        prop = parts[-1].lower()
        if object_name not in xhr_variables:
            continue
        args = getattr(node, "arguments", []) or []
        if prop == "setrequestheader" and args:
            header_name = static_js_value(args[0], constants)
            if header_name:
                xhr_headers.setdefault(object_name, set()).add(header_name)
        elif prop == "send" and args:
            xhr_bodies.setdefault(object_name, []).extend(
                object_keys(args[0], object_constants)
            )

    expression_pattern = re.compile(
        r"(?is)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,500})"
    )
    for _ in range(4):
        changed = False
        for expression_match in expression_pattern.finditer(text):
            variable_name, expression = expression_match.groups()
            if "+" not in expression:
                continue
            parts = re.findall(r"[\"'`](.*?)[\"'`]|([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)", expression)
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
    for node in nodes:
        if getattr(node, "type", "") == "AssignmentExpression":
            left_name = get_node_name(getattr(node, "left", None))
            if left_name and left_name.lower().endswith(".defaults.baseurl"):
                base_value = static_js_value(getattr(node, "right", None), constants)
                client_name = re.sub(
                    r"\.defaults\.baseurl$", "", left_name, flags=re.I
                )
                if base_value and client_name:
                    client_bases[client_name] = base_value
        if getattr(node, "type", "") != "VariableDeclarator":
            continue
        name = getattr(getattr(node, "id", None), "name", None)
        init = getattr(node, "init", None)
        if not name or getattr(init, "type", "") != "CallExpression":
            continue
        callee_name = get_node_name(getattr(init, "callee", None)).lower()
        args = getattr(init, "arguments", []) or []
        is_client_factory = (
            callee_name.endswith(".create")
            or callee_name.endswith("createclient")
        )
        if not args or not is_client_factory:
            continue
        base = object_property_value(
            args[0], "baseURL", constants, object_constants
        )
        if not base:
            base = object_property_value(
                args[0], "baseUrl", constants, object_constants
            )
        if base:
            client_bases[name] = base

    found: list[tuple[str, dict[str, Any]]] = []
    for node in nodes:
        if getattr(node, "type", "") != "CallExpression":
            continue
        callee = getattr(node, "callee", None)
        callee_name = get_node_name(callee)
        lower_name = callee_name.lower()
        parts = callee_name.split(".")
        prop = parts[-1].lower() if parts else ""
        object_name = ".".join(parts[:-1]) if len(parts) > 1 else ""
        args = getattr(node, "arguments", []) or []
        url_value: str | None = None
        method = "UNKNOWN"
        detector = "ast_call"
        forced_api = False
        headers_node = None
        body_node = None
        params_node = None
        metadata_headers: list[str] = []
        metadata_body: list[str] = []
        client_base = client_bases.get(object_name)

        if prop == "fetch" or lower_name == "fetch":
            if args:
                url_value = static_js_value(args[0], constants)
                config = args[1] if len(args) > 1 else None
                method_node = object_property_node(config, "method", object_constants)
                method_value = static_js_value(method_node, constants)
                method = normalize_method(method_value) if method_value else (
                    normalize_method(static_js_value(
                        getattr(method_node, "right", None), constants
                    ))
                    if method_node is not None
                    and getattr(method_node, "type", "") == "LogicalExpression"
                    and getattr(method_node, "operator", "") == "||"
                    and static_js_value(getattr(method_node, "right", None), constants)
                    else ("UNKNOWN" if method_node is not None else "GET")
                )
                headers_node = object_property_node(config, "headers", object_constants)
                body_node = object_property_node(config, "body", object_constants)
                detector = "fetch"

        elif prop.upper() in HTTP_METHODS and (
            API_CLIENT_RE.search(object_name) or client_base
        ):
            if args:
                url_value = static_js_value(args[0], constants)
                method = prop.upper()
                detector = "axios_or_client"
                forced_api = True
                if method in {"GET", "HEAD", "OPTIONS"}:
                    config = args[1] if len(args) > 1 else None
                    headers_node = object_property_node(config, "headers", object_constants)
                    params_node = object_property_node(config, "params", object_constants)
                else:
                    body_node = args[1] if len(args) > 1 else None
                    config = args[2] if len(args) > 2 else None
                    headers_node = object_property_node(config, "headers", object_constants)
                    params_node = object_property_node(config, "params", object_constants)
                request_base = (
                    object_property_value(config, "baseURL", constants, object_constants)
                    or object_property_value(config, "baseUrl", constants, object_constants)
                    or client_base
                )
                if request_base:
                    url_value = combine_base_url(request_base, url_value)

        elif prop == "open" and (
            object_name in xhr_variables
            or re.search(r"(?i)(xhr|xmlhttprequest|request)", object_name)
        ):
            if len(args) >= 2:
                method = normalize_method(static_js_value(args[0], constants))
                url_value = static_js_value(args[1], constants)
                detector = "xhr_open"
                forced_api = True
                if object_name in xhr_variables:
                    metadata_headers = sorted(xhr_headers.get(object_name, set()))
                    metadata_body = sorted(set(xhr_bodies.get(object_name, [])))
                else:
                    metadata_headers = []
                    metadata_body = []

        elif prop == "ajax" and re.search(r"(?i)(^|\.)(\$|jquery)$", object_name):
            if args:
                config = args[0]
                url_value = object_property_value(
                    config, "url", constants, object_constants
                )
                method_value = (
                    object_property_value(config, "method", constants, object_constants)
                    or object_property_value(config, "type", constants, object_constants)
                )
                method = normalize_method(method_value)
                headers_node = object_property_node(config, "headers", object_constants)
                body_node = object_property_node(config, "data", object_constants)
                detector = "jquery_ajax"
                forced_api = bool(url_value)

        elif prop == "request" and (
            API_CLIENT_RE.search(object_name) or client_base
        ):
            if args:
                config = args[0]
                url_value = object_property_value(
                    config, "url", constants, object_constants
                )
                if not url_value:
                    url_value = object_property_value(
                        config, "baseURL", constants, object_constants
                    )
                method = normalize_method(
                    object_property_value(config, "method", constants, object_constants)
                )
                headers_node = object_property_node(config, "headers", object_constants)
                body_node = (
                    object_property_node(config, "data", object_constants)
                    or object_property_node(config, "body", object_constants)
                )
                params_node = object_property_node(config, "params", object_constants)
                detector = "client_request"
                forced_api = bool(url_value)
                request_base = (
                    object_property_value(config, "baseURL", constants, object_constants)
                    or object_property_value(config, "baseUrl", constants, object_constants)
                    or client_base
                )
                if request_base:
                    url_value = combine_base_url(request_base, url_value)

        elif lower_name in {"axios", "request", "http.request", "api.request"}:
            if args:
                config = args[0]
                url_value = object_property_value(
                    config, "url", constants, object_constants
                )
                if not url_value:
                    url_value = object_property_value(
                        config, "baseURL", constants, object_constants
                    )
                method = normalize_method(
                    object_property_value(config, "method", constants, object_constants)
                )
                headers_node = object_property_node(config, "headers", object_constants)
                body_node = (
                    object_property_node(config, "data", object_constants)
                    or object_property_node(config, "body", object_constants)
                )
                params_node = object_property_node(config, "params", object_constants)
                detector = "client_config"
                forced_api = bool(url_value)
                request_base = object_property_value(
                    config, "baseURL", constants, object_constants
                ) or object_property_value(config, "baseUrl", constants, object_constants)
                if request_base and url_value:
                    url_value = combine_base_url(request_base, url_value)

        elif lower_name in {"navigator.sendbeacon", "window.navigator.sendbeacon"}:
            if args:
                url_value = static_js_value(args[0], constants)
                body_node = args[1] if len(args) > 1 else None
                method = "POST"
                detector = "send_beacon"

        if not url_value:
            continue

        metadata = request_metadata(
            headers_node,
            body_node,
            params_node,
            object_constants,
        )
        if metadata_headers:
            metadata["request_headers"] = sorted(
                set(metadata.get("request_headers", [])) | set(metadata_headers),
                key=str.lower,
            )
        if metadata_body:
            metadata["body_fields"] = sorted(
                set(metadata.get("body_fields", [])) | set(metadata_body),
                key=str.lower,
            )
        loc = getattr(node, "loc", None)
        line = getattr(getattr(loc, "start", None), "line", 1)
        category, record = classify_candidate(
            url_value,
            source,
            line,
            base_url,
            detector,
            method,
            forced_api,
        )
        if category in {"api_endpoints", "api_base_urls", "network_requests", "dynamic_assets"} and record:
            existing_query = set(record.get("query_params", []))
            metadata_query = set(metadata.pop("query_params", []))
            record.update(metadata)
            combined_query = existing_query | metadata_query
            if combined_query:
                record["query_params"] = sorted(combined_query, key=str.lower)
            record["ast_call_evidence"] = {
                "callee": callee_name or "fetch",
                "line": int(line),
                "method": normalize_method(method),
                "url_argument": redact_url_query(url_value),
                "association_quality": "direct_ast_call_argument",
            }
            record["callsites"] = [{
                "source": source,
                "line": int(line),
                "method": normalize_method(method),
                "wrapper": callee_name or "fetch",
                "route_expression": redact_url_query(url_value),
                "association_quality": "direct_ast_call_argument",
            }]
            if category == "api_endpoints":
                record["association_quality"] = "direct_ast_call_argument"
                if has_dynamic_path_template(url_value):
                    category = "api_route_candidates"
                    record["verification_status"] = "static_request_template"
                    record["candidate_type"] = "api_url_template"
                    record["confidence"] = "medium"
                    record["evidence"] = "ast_network_call_url_template"
                    record["evidence_strength"] = "direct_ast_call_argument_with_dynamic_path"
                else:
                    record["verification_status"] = "static_call_argument"
                    record["evidence"] = "ast_network_call_url_argument"
                    record["evidence_strength"] = "direct_ast_call_argument"
            found.append((category, record))

    found.extend(
        ast_wrapper_call_candidates(
            nodes, constants, object_constants, client_bases, source, base_url
        )
    )
    return found


def ast_wrapper_call_candidates(
    nodes: list[Any],
    constants: dict[str, str],
    object_constants: dict[str, Any],
    client_bases: dict[str, str],
    source: str,
    base_url: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    function_nodes: list[tuple[str, Any]] = []
    function_types = {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
    for node in nodes:
        node_type = getattr(node, "type", "")
        if node_type == "FunctionDeclaration":
            name = getattr(getattr(node, "id", None), "name", None)
            if name:
                function_nodes.append((str(name), node))
        elif node_type == "VariableDeclarator":
            name = getattr(getattr(node, "id", None), "name", None)
            init = getattr(node, "init", None)
            if name and getattr(init, "type", "") in {
                "FunctionExpression", "ArrowFunctionExpression"
            }:
                function_nodes.append((str(name), init))
            elif name and getattr(init, "type", "") == "ObjectExpression":
                object_stack = [(str(name), init, 0)]
                while object_stack:
                    object_name, object_node, object_depth = object_stack.pop()
                    if object_depth > 3:
                        continue
                    for prop_node in getattr(object_node, "properties", []) or []:
                        key_node = getattr(prop_node, "key", None)
                        key_name = get_node_name(key_node)
                        if not key_name:
                            key_value = getattr(key_node, "value", None)
                            key_name = str(key_value) if isinstance(key_value, str) else ""
                        if not key_name or not re.fullmatch(r"[A-Za-z_$][\w$.-]{0,100}", key_name):
                            continue
                        value_node = getattr(prop_node, "value", None)
                        value_type = getattr(value_node, "type", "")
                        qualified_name = f"{object_name}.{key_name}"
                        if value_type in {"FunctionExpression", "ArrowFunctionExpression"}:
                            function_nodes.append((qualified_name, value_node))
                        elif value_type == "ObjectExpression":
                            object_stack.append((qualified_name, value_node, object_depth + 1))
        elif node_type == "ClassDeclaration" or node_type == "ClassExpression":
            class_name = getattr(getattr(node, "id", None), "name", None)
            for method_node in getattr(getattr(node, "body", None), "body", []) or []:
                if getattr(method_node, "type", "") != "MethodDefinition":
                    continue
                key_node = getattr(method_node, "key", None)
                method_name = getattr(key_node, "name", None)
                if method_name is None:
                    method_name = getattr(key_node, "value", None)
                method_value = getattr(method_node, "value", None)
                if isinstance(method_name, str) and getattr(method_value, "type", "") in function_types:
                    function_nodes.append((f"this.{method_name}", method_value))
                    if class_name:
                        function_nodes.append((f"{class_name}.{method_name}", method_value))
        elif node_type == "MethodDefinition":
            key_node = getattr(node, "key", None)
            method_name = getattr(key_node, "name", None)
            if method_name is None:
                method_name = getattr(key_node, "value", None)
            method_value = getattr(node, "value", None)
            if isinstance(method_name, str) and getattr(method_value, "type", "") in function_types:
                candidate_name = f"this.{method_name}"
                if not any(name == candidate_name and existing is method_value for name, existing in function_nodes):
                    function_nodes.append((candidate_name, method_value))
        elif node_type == "AssignmentExpression":
            name = get_node_name(getattr(node, "left", None))
            init = getattr(node, "right", None)
            if name and getattr(init, "type", "") in {
                "FunctionExpression", "ArrowFunctionExpression"
            }:
                function_nodes.append((name, init))
            elif name and getattr(init, "type", "") == "ObjectExpression":
                object_stack = [(name, init, 0)]
                while object_stack:
                    object_name, object_node, object_depth = object_stack.pop()
                    if object_depth > 3:
                        continue
                    for prop_node in getattr(object_node, "properties", []) or []:
                        key_node = getattr(prop_node, "key", None)
                        key_name = get_node_name(key_node)
                        if not key_name:
                            key_value = getattr(key_node, "value", None)
                            key_name = str(key_value) if isinstance(key_value, str) else ""
                        if not key_name:
                            continue
                        value_node = getattr(prop_node, "value", None)
                        value_type = getattr(value_node, "type", "")
                        qualified_name = f"{object_name}.{key_name}"
                        if value_type in function_types:
                            function_nodes.append((qualified_name, value_node))
                        elif value_type == "ObjectExpression":
                            object_stack.append((qualified_name, value_node, object_depth + 1))

    # Resolve static route strings returned by helper functions such as
    # pathOverview() -> "overview?" + query.toString().  Keep dynamic query
    # portions as placeholders, but preserve the concrete endpoint path.
    function_return_values: dict[str, list[str]] = {}

    def resolve_route_expression(node: Any, depth: int = 0) -> list[str]:
        if node is None or depth > 10:
            return []
        node_type = getattr(node, "type", "")
        if node_type == "CallExpression":
            callee_name = get_node_name(getattr(node, "callee", None))
            values = function_return_values.get(callee_name, [])
            if values:
                return values[:12]
        if node_type == "ConditionalExpression":
            values = resolve_route_expression(getattr(node, "consequent", None), depth + 1)
            values += resolve_route_expression(getattr(node, "alternate", None), depth + 1)
            return list(dict.fromkeys(values))[:12]
        if node_type == "SequenceExpression":
            expressions = getattr(node, "expressions", []) or []
            return resolve_route_expression(expressions[-1], depth + 1) if expressions else []
        if node_type == "BinaryExpression" and getattr(node, "operator", None) == "+":
            left_node = getattr(node, "left", None)
            right_node = getattr(node, "right", None)
            left_values = resolve_route_expression(left_node, depth + 1)
            right_values = resolve_route_expression(right_node, depth + 1)
            if left_values and right_values:
                return list(dict.fromkeys(
                    left + right
                    for left in left_values[:6]
                    for right in right_values[:6]
                ))[:12]
            if left_values:
                return list(dict.fromkeys(
                    value + "${value}" for value in left_values
                ))[:12]
            if right_values:
                return list(dict.fromkeys(
                    "${value}" + value for value in right_values
                ))[:12]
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
                    expression_values = resolve_route_expression(
                        expressions[index], depth + 1
                    )
                    if not expression_values:
                        expression_values = [
                            "${" + (get_node_name(expressions[index]) or "value") + "}"
                        ]
                    values = [
                        left + right
                        for left in values[:6]
                        for right in expression_values[:6]
                    ][:12]
            return list(dict.fromkeys(values))
        value = static_js_value(node, constants)
        return [value] if value else []

    def collect_function_returns(function_node: Any) -> list[str]:
        body = getattr(function_node, "body", None)
        if body is None:
            return []
        if getattr(body, "type", "") != "BlockStatement":
            return resolve_route_expression(body)
        values: list[str] = []
        stack = [body]
        while stack:
            current = stack.pop()
            if current is None or not hasattr(current, "type"):
                continue
            if current is not body and getattr(current, "type", "") in function_types:
                continue
            if getattr(current, "type", "") == "ReturnStatement":
                values.extend(resolve_route_expression(
                    getattr(current, "argument", None)
                ))
                continue
            stack.extend(ast_child_nodes(current))
        return list(dict.fromkeys(value for value in values if value))[:12]

    for _ in range(min(8, len(function_nodes) + 1)):
        changed_returns = False
        for function_name, function_node in function_nodes:
            values = collect_function_returns(function_node)
            if not values:
                continue
            current_values = function_return_values.setdefault(function_name, [])
            for value in values:
                if value not in current_values and len(current_values) < 12:
                    current_values.append(value)
                    changed_returns = True
        if not changed_returns:
            break

    def calls_in_function(function_node: Any) -> list[Any]:
        body = getattr(function_node, "body", None)
        if body is None:
            return []
        stack: list[tuple[Any, bool]] = [(body, True)]
        calls: list[Any] = []
        while stack:
            current, allow_function = stack.pop()
            if current is None or not hasattr(current, "type"):
                continue
            current_type = getattr(current, "type", "")
            if current is not body and current_type in function_types and not allow_function:
                continue
            if current_type == "CallExpression":
                calls.append(current)
                callee = getattr(current, "callee", None)
                while getattr(callee, "type", "") in {
                    "ParenthesizedExpression", "ChainExpression"
                }:
                    callee = getattr(callee, "expression", None)
                for arg in getattr(current, "arguments", []) or []:
                    stack.append((arg, False))
                # Include only immediately-invoked function expressions. Their
                # captured parameters flow synchronously into the network call.
                if getattr(callee, "type", "") in function_types:
                    stack.append((callee, True))
                else:
                    stack.extend((child, False) for child in ast_child_nodes(current))
                continue
            stack.extend((child, False) for child in ast_child_nodes(current))
        return calls

    wrappers: dict[str, list[dict[str, Any]]] = {}
    url_builder_specs: dict[str, list[dict[str, Any]]] = {}

    def local_object_bindings(function_node: Any) -> dict[str, Any]:
        """Return object-literal locals declared directly in this function."""
        result = dict(object_constants)
        body = getattr(function_node, "body", None)
        stack = [body] if body is not None else []
        while stack:
            current = stack.pop()
            if current is None or not hasattr(current, "type"):
                continue
            current_type = getattr(current, "type", "")
            if current is not body and current_type in function_types:
                continue
            if current_type == "VariableDeclarator":
                name = get_node_name(getattr(current, "id", None))
                init = getattr(current, "init", None)
                if name and getattr(init, "type", "") == "ObjectExpression":
                    result[name] = init
            stack.extend(ast_child_nodes(current))
        return result

    def method_source_parameter(method_node: Any, params: list[Any]) -> int | None:
        """Find the function parameter supplying a dynamic opts.method value."""
        if getattr(method_node, "type", "") != "LogicalExpression" or getattr(method_node, "operator", "") != "||":
            return None
        left = getattr(method_node, "left", None)
        if getattr(left, "type", "") != "MemberExpression":
            return None
        owner_name = get_node_name(getattr(left, "object", None))
        for param_index, param_node in enumerate(params):
            if ast_function_parameter_name(param_node) == owner_name:
                return param_index
        return None

    def resolve_method_argument(
        argument: Any,
        fallback: str,
        caller_params: dict[str, int] | None = None,
        local_objects: dict[str, Any] | None = None,
    ) -> tuple[str, int | None]:
        """Resolve method from an options argument, or propagate its parameter."""
        if argument is None:
            return normalize_method(fallback), None
        method_node = object_property_node(argument, "method", local_objects)
        if method_node is not None:
            value = static_js_value(method_node, constants)
            if value:
                return normalize_method(value), None
            if getattr(method_node, "type", "") == "LogicalExpression" and getattr(method_node, "operator", "") == "||":
                right_value = static_js_value(getattr(method_node, "right", None), constants)
                left = getattr(method_node, "left", None)
                owner_name = get_node_name(getattr(left, "object", None)) if getattr(left, "type", "") == "MemberExpression" else ""
                if caller_params and owner_name in caller_params:
                    return "UNKNOWN", caller_params[owner_name]
                if right_value:
                    return normalize_method(right_value), None
            return "UNKNOWN", None
        if getattr(argument, "type", "") == "ObjectExpression":
            has_spread = any(
                getattr(prop, "type", "") == "SpreadElement"
                for prop in (getattr(argument, "properties", []) or [])
            )
            if not has_spread:
                return normalize_method(fallback), None
        argument_name = get_node_name(argument)
        if caller_params and argument_name in caller_params:
            return "UNKNOWN", caller_params[argument_name]
        return "UNKNOWN", None

    def looks_like_api_base(value: str) -> bool:
        if not value:
            return False
        try:
            parsed = urlparse(
                value if re.match(r"(?i)^https?://", value)
                else "https://placeholder.invalid" + (value if value.startswith("/") else "/" + value)
            )
            host = (urlparse(value).hostname or "").lower()
        except ValueError:
            return False
        return bool(API_HINT_RE.search(parsed.path or "") or API_HOST_RE.search(host))

    for builder_name, builder_node in function_nodes:
        builder_params = getattr(builder_node, "params", []) or []
        builder_body = getattr(builder_node, "body", None)
        if not builder_params or builder_body is None:
            continue
        builder_stack = [builder_body]
        while builder_stack:
            current = builder_stack.pop()
            if current is None or not hasattr(current, "type"):
                continue
            if current is not builder_body and getattr(current, "type", "") in function_types:
                continue
            if getattr(current, "type", "") == "ReturnStatement":
                value = static_js_value(getattr(current, "argument", None), constants)
                if value and contains_dynamic_template(value):
                    for index, param_node in enumerate(builder_params):
                        param_name = ast_function_parameter_name(param_node)
                        if not param_name:
                            continue
                        marker = "${" + param_name + "}"
                        if marker not in value:
                            continue
                        prefix = value.split(marker, 1)[0]
                        if looks_like_api_base(prefix):
                            url_builder_specs.setdefault(builder_name, []).append({
                                "param_index": index,
                                "base_url": prefix,
                            })
            builder_stack.extend(ast_child_nodes(current))

    for function_name, function_node in function_nodes:
        params = getattr(function_node, "params", []) or []
        if not params:
            continue
        body = getattr(function_node, "body", None)
        body_calls = calls_in_function(function_node)
        function_objects = local_object_bindings(function_node)

        for call in body_calls:
            callee_name = get_node_name(getattr(call, "callee", None))
            lower_name = callee_name.lower()
            parts = callee_name.split(".")
            prop = parts[-1].lower() if parts else ""
            object_name = ".".join(parts[:-1]) if len(parts) > 1 else ""
            args = getattr(call, "arguments", []) or []
            url_node = None
            method = "UNKNOWN"
            call_method_param_index: int | None = None
            call_method_fallback = "GET"
            request_base = client_bases.get(object_name)

            if prop == "fetch" or lower_name == "fetch":
                if not args:
                    continue
                url_node = args[0]
                config = args[1] if len(args) > 1 else None
                method_node = object_property_node(config, "method", function_objects)
                method_value = static_js_value(method_node, constants)
                if method_value:
                    method = normalize_method(method_value)
                elif method_node is None:
                    method = "GET"
                else:
                    call_method_param_index = method_source_parameter(method_node, params)
                    fallback_value = static_js_value(
                        getattr(method_node, "right", None), constants
                    ) if getattr(method_node, "type", "") == "LogicalExpression" and getattr(method_node, "operator", "") == "||" else None
                    call_method_fallback = normalize_method(fallback_value) if fallback_value else "UNKNOWN"
                    method = "UNKNOWN"
            elif prop.upper() in HTTP_METHODS and (
                API_CLIENT_RE.search(object_name)
                or request_base
                or re.search(r"(?i)(^|\.)(\$|jquery)$", object_name)
            ):
                if not args:
                    continue
                url_node = args[0]
                method = prop.upper()
            elif prop == "open" and re.search(
                r"(?i)(xhr|xmlhttprequest|request)", object_name
            ):
                if len(args) < 2:
                    continue
                method = normalize_method(static_js_value(args[0], constants))
                url_node = args[1]
            elif prop == "ajax" and re.search(r"(?i)(^|\.)(\$|jquery)$", object_name):
                if not args:
                    continue
                config = args[0]
                url_node = object_property_node(config, "url", object_constants)
                method_value = (
                    object_property_value(config, "method", constants, object_constants)
                    or object_property_value(config, "type", constants, object_constants)
                )
                method = normalize_method(method_value)
            elif lower_name in {"axios", "request", "http.request", "api.request"}:
                if not args:
                    continue
                config = args[0]
                url_node = object_property_node(config, "url", object_constants)
                method_value = object_property_value(
                    config, "method", constants, object_constants
                )
                method = normalize_method(method_value)
                request_base = (
                    object_property_value(config, "baseURL", constants, object_constants)
                    or object_property_value(config, "baseUrl", constants, object_constants)
                    or request_base
                )
            elif lower_name in {"navigator.sendbeacon", "window.navigator.sendbeacon"}:
                if not args:
                    continue
                url_node = args[0]
                method = "POST"
            elif prop == "request" and (
                API_CLIENT_RE.search(object_name) or request_base
            ):
                if not args:
                    continue
                config = args[0]
                url_node = object_property_node(config, "url", object_constants)
                if url_node is None:
                    url_node = object_property_node(config, "baseURL", object_constants)
                method_value = object_property_value(
                    config, "method", constants, object_constants
                )
                method = normalize_method(method_value)
                request_base = (
                    object_property_value(config, "baseURL", constants, object_constants)
                    or object_property_value(config, "baseUrl", constants, object_constants)
                    or request_base
                )
            else:
                continue

            if url_node is None:
                continue
            url_template = static_js_value(url_node, constants) or ""
            for index, param_node in enumerate(params):
                param_name = ast_function_parameter_name(param_node)
                if not param_name or not ast_contains_identifier(url_node, param_name):
                    continue
                marker = "${" + param_name + "}"
                prefix = url_template.split(marker, 1)[0] if marker in url_template else ""
                api_base = request_base or (prefix if prefix and prefix != url_template else "")
                if not api_base and getattr(url_node, "type", "") == "CallExpression":
                    url_builder_name = get_node_name(getattr(url_node, "callee", None))
                    url_builder_args = getattr(url_node, "arguments", []) or []
                    for builder_spec in url_builder_specs.get(url_builder_name, []):
                        builder_index = int(builder_spec["param_index"])
                        if builder_index < len(url_builder_args) and ast_contains_identifier(
                            url_builder_args[builder_index], param_name
                        ):
                            api_base = str(builder_spec["base_url"])
                            break
                if not api_base and url_template and contains_dynamic_template(url_template):
                    first_dynamic = re.search(r"\$\{[^}]*\}|\$[A-Za-z_$][\w$]*", url_template)
                    if first_dynamic:
                        possible_prefix = url_template[:first_dynamic.start()]
                        if possible_prefix:
                            api_base = possible_prefix
                if not api_base:
                    for identifier_node in ast_child_nodes(url_node):
                        identifier_stack = [identifier_node]
                        while identifier_stack:
                            identifier = identifier_stack.pop()
                            if getattr(identifier, "type", "") == "Identifier":
                                constant_value = constants.get(str(getattr(identifier, "name", "")), "")
                                if constant_value:
                                    constant_parsed = urlparse(
                                        constant_value if re.match(r"(?i)^https?://", constant_value)
                                        else "https://placeholder.invalid" + (constant_value if constant_value.startswith("/") else "/" + constant_value)
                                    )
                                    if API_HINT_RE.search(constant_parsed.path or "") or API_HOST_RE.search((urlparse(constant_value).hostname or "").lower()):
                                        api_base = constant_value
                                        break
                            identifier_stack.extend(ast_child_nodes(identifier))
                        if api_base:
                            break
                is_api_base = looks_like_api_base(api_base)
                wrappers.setdefault(function_name, []).append({
                    "param_index": index,
                    "base_url": api_base if is_api_base else "",
                    "method": method,
                    "method_param_index": call_method_param_index,
                    "method_fallback": call_method_fallback,
                    "network_callee": callee_name or "fetch",
                    "function_line": int(getattr(getattr(getattr(function_node, "loc", None), "start", None), "line", 1)),
                })

    # Propagate network-wrapper summaries through ordinary helper functions.
    # Example: fetch(API + path) <- call(path) <- getFresh(path) <- fill(id, path).
    for _ in range(min(10, len(function_nodes) + 1)):
        changed_wrappers = False
        for function_name, function_node in function_nodes:
            params = getattr(function_node, "params", []) or []
            if not params:
                continue
            param_names = {
                ast_function_parameter_name(param): index
                for index, param in enumerate(params)
                if ast_function_parameter_name(param)
            }
            if not param_names:
                continue
            for call_node in calls_in_function(function_node):
                callee_name = get_node_name(getattr(call_node, "callee", None))
                summaries = wrappers.get(callee_name, [])
                if not summaries:
                    continue
                args = getattr(call_node, "arguments", []) or []
                for summary in summaries:
                    callee_index = int(summary.get("param_index", -1))
                    if callee_index < 0 or callee_index >= len(args):
                        continue
                    argument_name = get_node_name(args[callee_index])
                    if argument_name not in param_names:
                        continue
                    propagated = dict(summary)
                    propagated["param_index"] = param_names[argument_name]
                    source_method_index = summary.get("method_param_index")
                    if source_method_index is not None:
                        source_method_index = int(source_method_index)
                        method_argument = args[source_method_index] if source_method_index < len(args) else None
                        resolved_method, next_method_param = resolve_method_argument(
                            method_argument,
                            str(summary.get("method_fallback", "UNKNOWN")),
                            param_names,
                            local_object_bindings(function_node),
                        )
                        propagated["method"] = resolved_method
                        if next_method_param is None:
                            propagated.pop("method_param_index", None)
                            propagated.pop("method_fallback", None)
                        else:
                            propagated["method_param_index"] = next_method_param
                    chain = list(summary.get("wrapper_chain", [callee_name]))
                    propagated["wrapper_chain"] = [function_name] + chain
                    propagated["network_callee"] = summary.get(
                        "network_callee", "fetch"
                    )
                    signature = (
                        propagated["param_index"],
                        propagated.get("base_url", ""),
                        propagated.get("method", "UNKNOWN"),
                        tuple(propagated["wrapper_chain"]),
                    )
                    current = wrappers.setdefault(function_name, [])
                    existing = {
                        (
                            int(item.get("param_index", -1)),
                            item.get("base_url", ""),
                            item.get("method", "UNKNOWN"),
                            tuple(item.get("wrapper_chain", [function_name])),
                        )
                        for item in current
                    }
                    if signature not in existing:
                        current.append(propagated)
                        changed_wrappers = True
        if not changed_wrappers:
            break

    if not wrappers:
        return []

    class_instances: dict[str, str] = {}
    for node in nodes:
        if getattr(node, "type", "") != "VariableDeclarator":
            continue
        instance_name = getattr(getattr(node, "id", None), "name", None)
        initializer = getattr(node, "init", None)
        if not instance_name or getattr(initializer, "type", "") != "NewExpression":
            continue
        class_name = get_node_name(getattr(initializer, "callee", None))
        if class_name:
            class_instances[str(instance_name)] = class_name

    results: list[tuple[str, dict[str, Any]]] = []
    for node in nodes:
        if getattr(node, "type", "") != "CallExpression":
            continue
        callee_name = get_node_name(getattr(node, "callee", None))
        matched_wrapper_names = [callee_name] if callee_name in wrappers else []
        if not matched_wrapper_names and "." in callee_name:
            object_name, method_name = callee_name.rsplit(".", 1)
            instance_root = object_name.split(".", 1)[0]
            class_name = class_instances.get(instance_root)
            class_wrapper = f"{class_name}.{method_name}" if class_name else ""
            if class_wrapper and class_wrapper in wrappers:
                matched_wrapper_names = [class_wrapper]
        if not matched_wrapper_names:
            continue
        args = getattr(node, "arguments", []) or []
        loc = getattr(node, "loc", None)
        call_line = int(getattr(getattr(loc, "start", None), "line", 1))
        for matched_wrapper_name in matched_wrapper_names:
            for wrapper in wrappers[matched_wrapper_name]:
                index = int(wrapper["param_index"])
                if index >= len(args):
                    continue
                route_values = resolve_route_expression(args[index])
                if not route_values:
                    route_value = static_js_value(args[index], constants)
                    route_values = [route_value] if route_value else []
                if not route_values:
                    continue
                wrapper_base = str(wrapper.get("base_url", ""))
                wrapper_chain = list(wrapper.get("wrapper_chain", [matched_wrapper_name]))
                association = (
                    "direct_ast_parameter_data_flow"
                    if len(wrapper_chain) <= 1
                    else "interprocedural_parameter_data_flow"
                )
                effective_method = normalize_method(str(wrapper.get("method", "UNKNOWN")))
                method_index = wrapper.get("method_param_index")
                if method_index is not None:
                    method_index = int(method_index)
                    method_argument = args[method_index] if method_index < len(args) else None
                    effective_method, _ = resolve_method_argument(
                        method_argument,
                        str(wrapper.get("method_fallback", "UNKNOWN")),
                        None,
                        object_constants,
                    )
                elif index + 1 < len(args):
                    override_node = object_property_node(
                        args[index + 1], "method", object_constants
                    )
                    override_value = static_js_value(override_node, constants)
                    if override_value:
                        effective_method = normalize_method(override_value)
                    elif override_node is not None:
                        effective_method = "UNKNOWN"
                for route_value in route_values[:12]:
                    combined_url = (
                        combine_base_url(wrapper_base, route_value)
                        if wrapper_base else route_value
                    )
                    if not combined_url:
                        continue
                    try:
                        request_path = urlparse(combined_url).path or combined_url
                        request_host = (urlparse(combined_url).hostname or "").lower()
                    except ValueError:
                        continue
                    if not (
                        API_HINT_RE.search(request_path)
                        or API_HOST_RE.search(request_host)
                    ):
                        continue
                    category, record = classify_candidate(
                        combined_url,
                        source,
                        call_line,
                        base_url,
                        "client_request",
                        effective_method,
                        True,
                    )
                    if category != "api_endpoints" or not record:
                        continue
                    record["confidence"] = "medium"
                    record["association_quality"] = association
                    if has_dynamic_path_template(combined_url):
                        category = "api_route_candidates"
                        record["candidate_type"] = "api_url_template"
                        record["verification_status"] = "statically_linked_template"
                        record["evidence"] = "ast_wrapper_argument_flows_to_network_call_template"
                        record["evidence_strength"] = association + "_with_dynamic_path"
                    else:
                        record["verification_status"] = "statically_linked"
                        record["evidence"] = "ast_wrapper_argument_flows_to_network_call"
                        record["evidence_strength"] = association
                    record["ast_call_evidence"] = {
                        "wrapper": callee_name,
                        "wrapper_chain": wrapper_chain,
                        "network_callee": wrapper["network_callee"],
                        "function_line": wrapper["function_line"],
                        "call_line": call_line,
                        "argument_index": index,
                        "method": effective_method,
                        "route_argument": redact_url_query(route_value),
                        "association_quality": association,
                    }
                    record["callsites"] = [{
                        "source": source,
                        "line": call_line,
                        "method": effective_method,
                        "wrapper": callee_name,
                        "route_expression": redact_url_query(route_value),
                        "association_quality": association,
                    }]
                    if "RECON_VALUE" in urlparse(combined_url).query or contains_dynamic_template(urlparse(route_value).query):
                        record["dynamic_query_template"] = True
                    results.append((category, record))
    return results
