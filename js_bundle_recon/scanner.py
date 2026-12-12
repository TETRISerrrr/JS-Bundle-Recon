"""Полный разбор одного JS-файла и обработка его source map."""
from __future__ import annotations

import json
from typing import Any

from .config import API_HINT_RE, ENDPOINT_RE, MAX_SOURCEMAP_SOURCES
from .assets import find_sourcemaps
from .classification import add_candidate
from .collections import merge_collections
from .http_client import Scope, fetch_text
from .javascript_calls import ast_call_candidates
from .javascript_flow import javascript_base_path_values, static_api_helper_candidates
from .javascript_patterns import regex_call_candidates, scan_ast_strings
from .security import mask_secret, scan_secrets
from .utils import line_number, normalize_url

def scan_source(
    text: str,
    source: str,
    show: bool,
    base_url: str | None,
    scan_references: bool = True,
) -> dict[str, list[dict[str, Any]]]:
    collections = {
        "api_endpoints": [],
        "api_base_urls": [],
        "api_route_candidates": [],
        "external_urls": [],
        "social_links": [],
        "external_resources": [],
        "static_assets": [],
        "dynamic_assets": [],
        "network_requests": [],
        "page_links": [],
        "js_route_candidates": [],
        "dynamic_templates": [],
    }
    ast_secrets: list[dict[str, Any]] = []

    if scan_references:
        base_path_values = javascript_base_path_values(text)
        for base_path in sorted(base_path_values):
            if API_HINT_RE.search(base_path):
                position = text.find(base_path)
                add_candidate(
                    collections,
                    base_path,
                    source,
                    line_number(text, position if position >= 0 else 0),
                    base_url,
                    "regex",
                )
        for match in ENDPOINT_RE.finditer(text):
            candidate_value = match.group("value")
            if candidate_value in base_path_values:
                continue
            add_candidate(
                collections,
                candidate_value,
                source,
                line_number(text, match.start()),
                base_url,
                "regex",
            )

        ast_secrets, ast_candidates = scan_ast_strings(text, source)
        for value, line, detector in ast_candidates:
            add_candidate(collections, value, source, line, base_url, detector)
        for category, item in ast_call_candidates(text, source, base_url):
            collections[category].append(item)
        for category, item in regex_call_candidates(text, source, base_url):
            collections[category].append(item)
        for category, item in static_api_helper_candidates(text, source, base_url):
            collections[category].append(item)

        confirmed_api_paths = [
            str(item.get("path", ""))
            for item in collections["api_endpoints"]
            if item.get("method") not in {None, "UNKNOWN"}
            and item.get("confidence") in {"medium", "high"}
        ]
        if confirmed_api_paths:
            collections["api_endpoints"] = [
                item
                for item in collections["api_endpoints"]
                if not (
                    item.get("evidence") == "api_like_string"
                    and any(
                        candidate != str(item.get("path", ""))
                        and candidate.rstrip("/").endswith(
                            str(item.get("path", "")).rstrip("/")
                        )
                        for candidate in confirmed_api_paths
                    )
                )
            ]

        request_locations = {
            (item.get("source"), item.get("line"))
            for category in ("api_endpoints", "network_requests", "dynamic_assets")
            for item in collections[category]
        }
        request_values = {
            item.get("path")
            for category in ("api_endpoints", "network_requests", "dynamic_assets")
            for item in collections[category]
        }
        collections["page_links"] = [
            item
            for item in collections["page_links"]
            if (item.get("source"), item.get("line")) not in request_locations
            and item.get("path") not in request_values
        ]

    secrets = scan_secrets(text, source, show)
    for item in ast_secrets:
        raw_value = item.pop("value", "")
        item.pop("_raw", None)
        if show:
            item["value"] = raw_value
            item["redacted"] = False
        else:
            item["value"] = mask_secret(raw_value)
            item["redacted"] = True
        secrets.append(item)
    collections["secrets"] = secrets
    return collections


def process_js(
    text: str,
    source: str,
    aggressive: bool,
    scope: Scope,
    seen_maps: set[str],
    show: bool,
    base_url: str | None,
) -> dict[str, list[dict[str, Any]]]:
    collections = scan_source(text, source, show, base_url)
    if not aggressive:
        return collections
    for kind, value in find_sourcemaps(text, source):
        map_source = source + "#sourcemap"
        content = value
        if kind == "url":
            map_url = normalize_url(value)
            if map_url in seen_maps or not scope.permits(map_url):
                continue
            seen_maps.add(map_url)
            content, _ = fetch_text(map_url, scope)
            if not content:
                continue
            map_source = map_url
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            map_data = scan_source(content, map_source, show, base_url)
            merge_collections(collections, map_data)
            continue
        if not isinstance(data, dict):
            merge_collections(collections, scan_source(content, map_source, show, base_url))
            continue
        merge_collections(collections, scan_source(content, map_source, show, base_url))
        sources = data.get("sourcesContent") or []
        source_names = data.get("sources") or []
        if not isinstance(sources, list):
            sources = []
        if not isinstance(source_names, list):
            source_names = []
        for index, original in enumerate(sources[:MAX_SOURCEMAP_SOURCES]):
            if isinstance(original, str) and original:
                if index < len(source_names):
                    original_name = source_names[index]
                else:
                    original_name = f"source_{index}.js"
                original_source = f"{map_source}::{original_name}"
                original_data = scan_source(original, original_source, show, base_url)
                merge_collections(collections, original_data)
    return collections
