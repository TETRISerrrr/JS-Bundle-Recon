"""Объединение дублей, нормализация доказательств и подготовка отчёта."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlparse, urlunparse

from .config import API_HOST_RE, HTTP_METHODS

def merge_records(records: list[dict[str, Any]], category: str) -> list[dict[str, Any]]:
    url_categories = {
        "api_base_urls",
        "external_urls",
        "social_links",
        "external_resources",
        "dynamic_templates",
    }
    value_key = "url" if category in url_categories else "path"
    merged: dict[str, dict[str, Any]] = {}
    values: dict[str, str] = {}
    evidence: dict[str, dict[tuple[str, int], set[str]]] = {}
    evidence_context: dict[str, dict[tuple[str, int], str]] = {}
    contexts: dict[str, set[str]] = {}

    for item in records:
        value = str(item.get(value_key, ""))
        if not value:
            continue

        item_context = str(item.get("source_context") or "application")
        identity = value
        if category in {"api_endpoints", "api_base_urls", "api_route_candidates", "js_route_candidates"}:
            identity = f"{value}\x1f{item_context}"

        current = merged.get(identity)
        item_source = str(item.get("source", ""))
        item_line = int(item.get("line", 1))
        item_detections = set(item.get("detected_by", []))

        if current is None:
            current = dict(item)
            current["detected_by"] = sorted(item_detections)
            merged[identity] = current
            values[identity] = value
            evidence[identity] = {}
            evidence_context[identity] = {}
            contexts[identity] = set()

        contexts[identity].add(item_context)
        evidence_key = (item_source, item_line)
        evidence[identity].setdefault(evidence_key, set()).update(item_detections)
        if item_context == "demo_or_mock":
            evidence_context[identity][evidence_key] = "demo_or_mock"

        detections = set(current.get("detected_by", []))
        detections.update(item_detections)
        current["detected_by"] = sorted(detections)
        current["line"] = min(int(current.get("line", item_line)), item_line)

        incoming_callsites = item.get("callsites", [])
        if isinstance(incoming_callsites, list) and incoming_callsites:
            merged_callsites = current.setdefault("callsites", [])
            known_callsites = {
                (str(site.get("source", "")), int(site.get("line", 0)),
                 str(site.get("method", "UNKNOWN")), str(site.get("wrapper", "")),
                 str(site.get("route_expression", "")))
                for site in merged_callsites if isinstance(site, dict)
            }
            for site in incoming_callsites:
                if not isinstance(site, dict):
                    continue
                normalized_site = dict(site)
                normalized_site.setdefault("source", item_source)
                key = (
                    str(normalized_site.get("source", "")),
                    int(normalized_site.get("line", 0)),
                    str(normalized_site.get("method", "UNKNOWN")),
                    str(normalized_site.get("wrapper", "")),
                    str(normalized_site.get("route_expression", "")),
                )
                if key not in known_callsites:
                    known_callsites.add(key)
                    merged_callsites.append(normalized_site)

        if category in {"api_endpoints", "api_route_candidates", "network_requests", "dynamic_assets"}:
            methods = set(current.get("methods", []))
            methods.update(item.get("methods", []))
            methods.add(item.get("method", "UNKNOWN"))
            methods.discard("UNKNOWN")
            current["methods"] = sorted(methods) if methods else ["UNKNOWN"]
            current["method"] = (
                current["methods"][0]
                if len(current["methods"]) == 1
                else "MULTIPLE" if current["methods"] else "UNKNOWN"
            )
            if category == "api_endpoints":
                current["api_hint"] = bool(
                    current.get("api_hint") or item.get("api_hint")
                )
                query_params = set(current.get("query_params", []))
                query_params.update(item.get("query_params", []))
                current["query_params"] = sorted(query_params)
                confidence_order = {"low": 1, "medium": 2, "high": 3}
                old_confidence = current.get("confidence", "low")
                new_confidence = item.get("confidence", "low")
                if confidence_order.get(new_confidence, 0) > confidence_order.get(
                    old_confidence, 0
                ):
                    current["confidence"] = new_confidence
                if (
                    current.get("evidence") == "api_like_string"
                    and item.get("evidence") != "api_like_string"
                ):
                    current.pop("evidence", None)
                verification_order = {
                    "blocked_before_server": 0,
                    "static_request_template": 1,
                    "static_call_argument": 2,
                    "statically_linked": 2,
                    "observed_request": 3,
                    "observed": 4,
                }
                old_verification = current.get("verification_status", "")
                new_verification = item.get("verification_status", "")
                if verification_order.get(new_verification, 0) > verification_order.get(old_verification, 0):
                    current["verification_status"] = new_verification
                if item.get("evidence") in {
                    "runtime_json_response",
                    "runtime_api_request_observed",
                }:
                    current["evidence"] = item["evidence"]
                    current["evidence_strength"] = item.get("evidence_strength", "observed")
                elif not current.get("evidence") and item.get("evidence"):
                    current["evidence"] = item["evidence"]
                if item.get("evidence_strength") and not current.get("evidence_strength"):
                    current["evidence_strength"] = item["evidence_strength"]
                if item.get("ast_call_evidence") and not current.get("ast_call_evidence"):
                    current["ast_call_evidence"] = item["ast_call_evidence"]
                if item.get("response_status") is not None:
                    current["response_status"] = item["response_status"]
                if item.get("verification_status") and not current.get("verification_status"):
                    current["verification_status"] = item["verification_status"]
                if item.get("candidate_type") and not current.get("candidate_type"):
                    current["candidate_type"] = item["candidate_type"]
                if item.get("ast_call_evidence") and not current.get("ast_call_evidence"):
                    current["ast_call_evidence"] = item["ast_call_evidence"]
                if item.get("association_quality") == "direct_ast_parameter_data_flow":
                    current["association_quality"] = item["association_quality"]

        if category == "api_base_urls":
            observed_methods = set(current.get("observed_methods", []))
            observed_methods.update(item.get("observed_methods", []))
            if observed_methods:
                current["observed_methods"] = sorted(observed_methods)
            confidence_order = {"low": 1, "medium": 2, "high": 3}
            if confidence_order.get(item.get("confidence", "low"), 0) > confidence_order.get(
                current.get("confidence", "low"), 0
            ):
                current["confidence"] = item["confidence"]

        for metadata_key in (
            "request_headers",
            "body_fields",
            "query_params",
            "response_statuses",
            "response_content_types",
        ):
            combined = set(current.get(metadata_key, []))
            combined.update(item.get(metadata_key, []))
            if combined:
                if metadata_key == "response_statuses":
                    current[metadata_key] = sorted(combined)
                else:
                    current[metadata_key] = sorted(combined, key=str.lower)

        if item.get("runtime_observed"):
            current["runtime_observed"] = True
        if item.get("blocked_by_auditor"):
            current["blocked_by_auditor"] = True
        if item.get("resource_type") and not current.get("resource_type"):
            current["resource_type"] = item["resource_type"]
        if item.get("template_type"):
            current["template_type"] = item["template_type"]
        if item.get("platform"):
            current["platform"] = item["platform"]
        if item.get("dynamic"):
            current["dynamic"] = True

        if category in {"static_assets", "dynamic_assets"}:
            if current.get("asset_type") in {None, "unknown"} and item.get("asset_type"):
                current["asset_type"] = item["asset_type"]
        elif category == "external_resources":
            if current.get("resource_type") in {None, "external", "unknown"}:
                current["resource_type"] = item.get("resource_type", "external")

    result = list(merged.values())
    for identity, item in merged.items():
        if item.get("callsites"):
            unique_sites: dict[tuple[str, int, str, str, str], dict[str, Any]] = {}
            for site in item.get("callsites", []):
                if not isinstance(site, dict):
                    continue
                key = (
                    str(site.get("source", "")),
                    int(site.get("line", 0)),
                    str(site.get("method", "UNKNOWN")),
                    str(site.get("wrapper", "")),
                    str(site.get("route_expression", "")),
                )
                unique_sites.setdefault(key, site)
            item["callsites"] = sorted(
                unique_sites.values(),
                key=lambda site: (
                    str(site.get("source", "")), int(site.get("line", 0)),
                    str(site.get("method", "")), str(site.get("wrapper", "")),
                ),
            )
            if not item["callsites"]:
                item.pop("callsites", None)
        entries = []
        for (source, line), detectors in evidence[identity].items():
            entry = {
                "source": source,
                "line": line,
                "detected_by": sorted(detectors),
            }
            context = evidence_context[identity].get((source, line))
            if context:
                entry["source_context"] = context
            entries.append(entry)
        entries.sort(key=lambda entry: (entry["source"], entry["line"]))

        if len(entries) > 1:
            item["sources"] = entries
        else:
            item.pop("sources", None)
        if entries:
            item["source"] = entries[0]["source"]
            item["line"] = entries[0]["line"]

        item_contexts = contexts[identity]
        if category == "js_route_candidates":
            item["source_context"] = (
                "demo_or_mock" if item_contexts == {"demo_or_mock"} else "application"
            )
        elif item_contexts == {"demo_or_mock"}:
            item["source_context"] = "demo_or_mock"
        elif "demo_or_mock" in item_contexts:
            item["source_context"] = "mixed"
        else:
            item.pop("source_context", None)

    if category == "dynamic_assets":
        result = [
            item
            for item in result
            if not (
                str(item.get("path", "")).endswith(("-", "_"))
                and any(
                    other.get("source") == item.get("source")
                    and other.get("line") == item.get("line")
                    and str(other.get("path", "")).startswith(str(item.get("path", "")))
                    and len(str(other.get("path", ""))) > len(str(item.get("path", "")))
                    for other in result
                )
            )
        ]

    if category in {"api_endpoints", "api_base_urls", "network_requests", "dynamic_assets"}:
        result.sort(
            key=lambda item: (
                not item.get("api_hint", False),
                item.get("path", item.get("url", "")),
                item.get("source_context", ""),
            )
        )
    else:
        result.sort(key=lambda item: item.get(value_key, ""))
    return result


def deduplicate(
    collections: dict[str, list[dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    categories = (
        "api_endpoints",
        "api_base_urls",
        "api_route_candidates",
        "external_urls",
        "social_links",
        "external_resources",
        "static_assets",
        "dynamic_assets",
        "network_requests",
        "page_links",
        "js_route_candidates",
        "dynamic_templates",
    )
    result = {
        category: merge_records(collections.get(category, []), category)
        for category in categories
    }
    secret_map: dict[str, dict[str, Any]] = {}
    secret_evidence: dict[str, dict[tuple[str, int], str]] = {}
    secret_types: dict[str, set[str]] = {}
    for item in collections.get("secrets", []):
        fingerprint = str(item.get("fingerprint", ""))
        if not fingerprint:
            continue
        current = secret_map.get(fingerprint)
        if current is None:
            current = dict(item)
            secret_map[fingerprint] = current
            secret_evidence[fingerprint] = {}
            secret_types[fingerprint] = set()
        secret_types[fingerprint].add(str(item.get("type", "unknown")))
        source_name = str(item.get("source", ""))
        source_line = int(item.get("line", 1))
        secret_evidence[fingerprint][(source_name, source_line)] = str(
            item.get("confidence", "medium")
        )
        confidence_order = {"low": 1, "medium": 2, "high": 3}
        if confidence_order.get(item.get("confidence", "low"), 0) > confidence_order.get(
            current.get("confidence", "low"), 0
        ):
            current["confidence"] = item["confidence"]
            current["type"] = item.get("type", current.get("type", "unknown"))

    result["secrets"] = list(secret_map.values())
    for fingerprint, item in secret_map.items():
        types = sorted(secret_types[fingerprint])
        if len(types) > 1:
            item["detected_as"] = types
        entries = [
            {"source": source_name, "line": line, "confidence": confidence}
            for (source_name, line), confidence in secret_evidence[fingerprint].items()
        ]
        entries.sort(key=lambda entry: (entry["source"], entry["line"]))
        if len(entries) > 1:
            item["sources"] = entries
        if entries:
            item["source"] = entries[0]["source"]
            item["line"] = entries[0]["line"]
    return result


def source_identity(source: str) -> str:
    cleaned = source.split("::", 1)[0].split("#", 1)[0]
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return cleaned
    if parsed.scheme and parsed.netloc:
        return urlunparse(
            (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, "", "", "")
        )
    return cleaned


def record_sources(item: dict[str, Any]) -> list[dict[str, Any]]:
    entries = item.get("sources")
    if isinstance(entries, list) and entries:
        return [entry for entry in entries if isinstance(entry, dict)]
    source = item.get("source")
    if source:
        return [{
            "source": str(source),
            "line": int(item.get("line", 1)),
            "detected_by": list(item.get("detected_by", [])),
        }]
    return []


def route_candidate_identity(value: str) -> str:
    """Normalize route paths independent of leading slash and query string."""
    try:
        parsed = urlparse(str(value))
        path = parsed.path or str(value).split("?", 1)[0].split("#", 1)[0]
    except ValueError:
        path = str(value).split("?", 1)[0].split("#", 1)[0]
    path = unquote(re.sub(r"/{2,}", "/", path)).strip("/")
    return path


def remove_api_correlated_js_routes(
    js_routes: list[dict[str, Any]],
    api_routes: list[dict[str, Any]],
    api_endpoints: list[dict[str, Any]] | None = None,
    api_bases: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    api_identities: set[str] = set()
    base_paths: list[str] = []
    base_hosts: list[tuple[str, str]] = []
    for base in api_bases or []:
        if base.get("source_context") == "demo_or_mock":
            continue
        try:
            parsed_base = urlparse(str(base.get("url", "")))
        except ValueError:
            continue
        path = (parsed_base.path or str(base.get("base_path", ""))).rstrip("/")
        host = (parsed_base.hostname or "").lower()
        if path:
            base_paths.append(path)
        if host and API_HOST_RE.search(host):
            base_hosts.append((host, path))

    def register_api_path(path: str, host: str = "") -> None:
        if not path:
            return
        api_identities.add(route_candidate_identity(path))
        for base_path in base_paths:
            normalized_base = base_path.rstrip("/")
            if path == normalized_base:
                continue
            if path.startswith(normalized_base + "/"):
                remainder = path[len(normalized_base):]
                if remainder:
                    api_identities.add(route_candidate_identity(remainder))
        for base_host, base_path in base_hosts:
            if host == base_host:
                remainder = (
                    path[len(base_path):]
                    if base_path and path.startswith(base_path)
                    else path
                )
                if remainder:
                    api_identities.add(route_candidate_identity(remainder))
        api_marker = re.search(
            r"(?i)(?:^|/)(?:api(?:/v[0-9]+)?|graphql|rest(?:/v[0-9]+)?)(?=/|$)",
            path,
        )
        if api_marker:
            remainder = path[api_marker.end():]
            if remainder:
                api_identities.add(route_candidate_identity(remainder))

    for record in [*(api_routes or []), *(api_endpoints or [])]:
        if record.get("source_context") == "demo_or_mock":
            continue
        raw_path = str(record.get("route") or record.get("path", ""))
        try:
            parsed = urlparse(raw_path)
        except ValueError:
            continue
        register_api_path(parsed.path or raw_path, (parsed.hostname or "").lower())

    return [
        item for item in js_routes
        if route_candidate_identity(str(item.get("path", ""))) not in api_identities
    ]


def derive_api_route_candidates(
    collections: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    return [
        item
        for item in collections.get("api_route_candidates", [])
        if item.get("source_context") != "demo_or_mock"
        and item.get("association_quality") in {
            "direct_ast_call_argument",
            "direct_ast_parameter_data_flow",
            "interprocedural_parameter_data_flow",
            "direct_call_argument_flow",
            "unresolved_helper_definition",
        }
    ]


def enrich_api_base_methods(
    api_bases: list[dict[str, Any]],
    api_endpoints: list[dict[str, Any]],
    api_route_candidates: list[dict[str, Any]],
) -> None:
    """Separate methods seen at the base fetch wrapper from linked route methods."""
    linked_records = [*(api_endpoints or []), *(api_route_candidates or [])]
    for base in api_bases:
        base_value = str(base.get("url", ""))
        try:
            parsed_base = urlparse(base_value)
        except ValueError:
            continue
        base_path = (parsed_base.path or str(base.get("base_path", ""))).rstrip("/")
        base_host = (parsed_base.hostname or "").lower()
        linked_methods: set[str] = set()
        for record in linked_records:
            if record.get("source_context") == "demo_or_mock":
                continue
            try:
                parsed_endpoint = urlparse(str(record.get("path", "")))
            except ValueError:
                continue
            endpoint_path = parsed_endpoint.path or str(record.get("path", ""))
            endpoint_host = (parsed_endpoint.hostname or "").lower()
            same_host = not base_host or not endpoint_host or base_host == endpoint_host
            under_base = (
                not base_path
                or endpoint_path == base_path
                or endpoint_path.startswith(base_path + "/")
            )
            if same_host and under_base:
                linked_methods.update(record.get("methods", []))
                method = str(record.get("method", "UNKNOWN")).upper()
                if method in HTTP_METHODS:
                    linked_methods.add(method)
        if base.get("observed_methods"):
            base["observed_methods_scope"] = "base_url_call_sites_only"
        if linked_methods:
            base["linked_endpoint_methods"] = sorted(
                method for method in linked_methods if method in HTTP_METHODS
            )
