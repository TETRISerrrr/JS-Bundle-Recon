"""Создание и объединение списков результатов анализа."""
from __future__ import annotations

from typing import Any

def empty_collections() -> dict[str, list[dict[str, Any]]]:
    return {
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
        "secrets": [],
    }


def merge_collections(
    target: dict[str, list[dict[str, Any]]],
    source: dict[str, list[dict[str, Any]]],
) -> None:
    for key in target:
        target[key].extend(source.get(key, []))
