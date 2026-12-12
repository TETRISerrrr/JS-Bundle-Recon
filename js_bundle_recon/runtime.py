"""Необязательное наблюдение запросов браузера через Playwright."""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import (
    HAVE_PLAYWRIGHT, MAX_DISCOVERED_SCRIPTS, MAX_SCRIPT_DEPTH,
    PlaywrightTimeoutError, USER_AGENT, sync_playwright,
)
from .assets import scan_css_source
from .classification import classify_candidate
from .collections import empty_collections, merge_collections
from .http_client import Scope, discover_js_dependencies, fetch_text
from .scanner import process_js
from .utils import is_valid_http_url, normalize_url, query_parameter_names

def redact_runtime_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        safe_cache_keys = {"v", "ver", "version", "build", "hash", "cb", "cache"}
        safe_query = [
            (key, value if key.lower() in safe_cache_keys else "[REDACTED]")
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        ]
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                urlencode(safe_query, doseq=True, safe="[]"),
                "",
            )
        )
    except ValueError:
        return url


def extract_body_field_names(body: str | None, content_type: str = "") -> list[str]:
    if not body or len(body) > 1024 * 1024:
        return []

    content_type = content_type.lower()
    names: set[str] = set()

    def add_name(value: Any, prefix: str = "") -> None:
        if not isinstance(value, str):
            return
        value = value.strip()
        if not value or len(value) > 100:
            return
        if not re.fullmatch(r"[A-Za-z0-9_$.-]+", value):
            return
        names.add(f"{prefix}.{value}" if prefix else value)

    def walk_json(value: Any, prefix: str = "", depth: int = 0) -> None:
        if depth > 5:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    add_name(key, prefix)
                    next_prefix = f"{prefix}.{key}" if prefix else key
                    if isinstance(child, (dict, list)):
                        walk_json(child, next_prefix, depth + 1)
        elif isinstance(value, list):
            for child in value[:50]:
                if isinstance(child, (dict, list)):
                    walk_json(child, prefix, depth + 1)

    if "json" in content_type or body.lstrip().startswith(("{", "[")):
        try:
            walk_json(json.loads(body))
        except (json.JSONDecodeError, TypeError, RecursionError):
            pass
    elif "multipart/form-data" in content_type:
        for match in re.finditer(r'name\s*=\s*["\']([^"\']+)["\']', body, re.I):
            add_name(match.group(1))
    else:
        try:
            for key, _ in parse_qsl(body, keep_blank_values=True, max_num_fields=500):
                add_name(key)
        except ValueError:
            pass

    return sorted(names, key=str.lower)[:200]


def runtime_request_category(resource_type: str) -> str | None:
    mapping = {
        "fetch": "runtime_fetch",
        "xhr": "runtime_xhr",
        "script": "runtime_script",
        "stylesheet": "runtime_stylesheet",
        "image": "runtime_image",
        "font": "runtime_font",
        "media": "runtime_media",
        "manifest": "runtime_manifest",
        "other": "runtime_other",
        "eventsource": "runtime_other",
        "ping": "runtime_other",
        "texttrack": "runtime_other",
    }
    return mapping.get(resource_type.lower())


def collect_runtime_request(
    request: Any,
    target_url: str,
    scope: Scope,
    collections: dict[str, list[dict[str, Any]]],
    records_by_url: dict[str, list[dict[str, Any]]],
    stats: dict[str, Any],
    script_urls: set[str],
    stylesheet_urls: set[str],
) -> None:
    stats["requests_observed"] += 1
    try:
        url = str(request.url)
        method = str(request.method).upper()
        resource_type = str(request.resource_type or "other").lower()
    except Exception:
        stats["malformed_requests"] += 1
        return

    if not is_valid_http_url(url) or not scope.permits(url):
        stats["out_of_scope_blocked"] += 1
        return

    stats["in_scope_requests"] += 1
    safe_methods = {"GET", "HEAD", "OPTIONS"}
    blocked = method not in safe_methods
    if blocked:
        stats["write_requests_blocked"] += 1

    if resource_type == "document" and not blocked:
        stats["ignored_requests"] += 1
        return

    detection = (
        "runtime_other"
        if resource_type == "document"
        else runtime_request_category(resource_type)
    )
    if not detection:
        stats["ignored_requests"] += 1
        return

    if resource_type == "script":
        script_urls.add(normalize_url(url))
    elif resource_type == "stylesheet":
        stylesheet_urls.add(normalize_url(url))

    source = f"{target_url}#runtime"
    safe_url = redact_runtime_url(url)
    category, record = classify_candidate(
        safe_url,
        source,
        1,
        target_url,
        detection,
        method,
    )
    if not category or not record:
        stats["ignored_requests"] += 1
        return

    headers: dict[str, str] = {}
    try:
        headers = dict(request.headers or {})
    except Exception:
        headers = {}

    header_names = sorted(
        {
            str(name).lower()
            for name in headers
            if re.fullmatch(r"[A-Za-z0-9-]{1,80}", str(name))
        }
    )
    query_names = query_parameter_names(urlparse(url).query)
    body_fields = extract_body_field_names(
        getattr(request, "post_data", None),
        headers.get("content-type", ""),
    )

    record["runtime_observed"] = True
    record["resource_type"] = resource_type
    if category == "api_endpoints":
        stats["runtime_api_requests_detected"] = (
            stats.get("runtime_api_requests_detected", 0) + 1
        )
        if blocked:
            stats["runtime_api_write_requests_blocked"] = (
                stats.get("runtime_api_write_requests_blocked", 0) + 1
            )
            record["verification_status"] = "blocked_before_server"
            record["evidence"] = "runtime_api_request_blocked_by_auditor"
            record["evidence_strength"] = "request_intercepted_before_server"
            record["confidence"] = "medium"
        else:
            if method == "GET":
                stats["runtime_api_get_requests_observed"] = (
                    stats.get("runtime_api_get_requests_observed", 0) + 1
                )
            record["verification_status"] = "observed_request"
            record["evidence"] = "runtime_api_request_observed"
            record["evidence_strength"] = "runtime_request_url_and_method_observed"
            record["confidence"] = "high"
    elif category == "api_base_urls":
        stats["runtime_api_base_requests_observed"] = (
            stats.get("runtime_api_base_requests_observed", 0) + 1
        )
        record["runtime_observed"] = True
        methods = set(record.get("observed_methods", []))
        if not blocked and method in {"GET", "HEAD", "OPTIONS"}:
            methods.add(method)
        if methods:
            record["observed_methods"] = sorted(methods)
    if header_names:
        record["request_headers"] = header_names
    if body_fields:
        record["body_fields"] = body_fields
    if query_names:
        record["query_params"] = sorted(
            set(record.get("query_params", [])) | set(query_names),
            key=str.lower,
        )

    if blocked:
        record["blocked_by_auditor"] = True

    collections[category].append(record)
    records_by_url.setdefault(normalize_url(url), []).append(record)
    stats["classified_requests"] += 1


def run_runtime_analysis(
    target_url: str,
    scope: Scope,
    runtime_seconds: int,
    scroll_page: bool,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any], set[str], set[str]]:
    collections = empty_collections()
    script_urls: set[str] = set()
    stylesheet_urls: set[str] = set()
    stats: dict[str, Any] = {
        "enabled": True,
        "browser": "chromium",
        "wait_seconds": runtime_seconds,
        "scroll_enabled": scroll_page,
        "requests_observed": 0,
        "in_scope_requests": 0,
        "classified_requests": 0,
        "ignored_requests": 0,
        "malformed_requests": 0,
        "responses_received": 0,
        "write_requests_blocked": 0,
        "out_of_scope_blocked": 0,
        "runtime_api_requests_detected": 0,
        "runtime_api_get_requests_observed": 0,
        "runtime_api_write_requests_blocked": 0,
        "runtime_api_base_requests_observed": 0,
        "navigation": "not_started",
    }

    if not HAVE_PLAYWRIGHT or sync_playwright is None:
        raise RuntimeError(
            "Playwright is not installed. Install it with: "
            "python -m pip install playwright && python -m playwright install chromium"
        )

    records_by_url: dict[str, list[dict[str, Any]]] = {}

    def route_request(route: Any) -> None:
        request = route.request
        collect_runtime_request(
            request,
            target_url,
            scope,
            collections,
            records_by_url,
            stats,
            script_urls,
            stylesheet_urls,
        )
        try:
            request_url = str(request.url)
            request_method = str(request.method).upper()
        except Exception:
            route.abort()
            return

        if not is_valid_http_url(request_url) or not scope.permits(request_url):
            route.abort()
            return
        if request_method not in {"GET", "HEAD", "OPTIONS"}:
            route.abort("blockedbyclient")
            return
        route.continue_()

    def record_response(response: Any) -> None:
        try:
            key = normalize_url(str(response.url))
            status = int(response.status)
            response_headers = response.headers or {}
            content_type = str(response_headers.get("content-type", "")).split(";", 1)[0].lower()
        except Exception:
            return
        stats["responses_received"] += 1
        for record in records_by_url.get(key, []):
            statuses = set(record.get("response_statuses", []))
            statuses.add(status)
            record["response_statuses"] = sorted(statuses)
            if content_type:
                content_types = set(record.get("response_content_types", []))
                content_types.add(content_type)
                record["response_content_types"] = sorted(content_types)

            is_json_response = (
                content_type in {"application/json", "application/graphql-response+json"}
                or content_type.endswith("+json")
            )
            is_fetch_or_xhr = record.get("resource_type") in {"fetch", "xhr"}
            path_suffix = Path(urlparse(str(response.url)).path).suffix.lower()
            if (
                is_json_response
                and is_fetch_or_xhr
                and record.get("method", "GET") in {"GET", "HEAD", "OPTIONS"}
                and path_suffix != ".map"
                and (path_suffix != ".json" or bool(record.get("api_hint")))
            ):
                was_network_request = record in collections["network_requests"]
                was_api_base = record in collections["api_base_urls"]
                was_api_endpoint = record in collections["api_endpoints"]
                if was_network_request or was_api_base or was_api_endpoint:
                    was_previously_observed = record.get("verification_status") == "observed"
                    if was_network_request:
                        collections["network_requests"].remove(record)
                        endpoint_record = record
                    elif was_api_base:
                        endpoint_record = dict(record)
                        endpoint_record["path"] = endpoint_record.pop("url", "")
                        methods = endpoint_record.get("observed_methods", [])
                        endpoint_record["method"] = methods[0] if len(methods) == 1 else "GET"
                        endpoint_record["methods"] = methods or [endpoint_record["method"]]
                    else:
                        endpoint_record = record
                    endpoint_record["confidence"] = "high"
                    endpoint_record["api_hint"] = bool(endpoint_record.get("api_hint"))
                    endpoint_record["evidence"] = "runtime_json_response"
                    endpoint_record["evidence_strength"] = "observed_fetch_or_xhr_json_response"
                    endpoint_record["verification_status"] = "observed"
                    endpoint_record["runtime_observed"] = True
                    endpoint_record["response_status"] = int(response.status)
                    existing_endpoint = next(
                        (
                            existing for existing in collections["api_endpoints"]
                            if existing.get("path") == endpoint_record.get("path")
                            and existing.get("method") == endpoint_record.get("method")
                        ),
                        None,
                    )
                    if existing_endpoint is None:
                        collections["api_endpoints"].append(endpoint_record)
                    elif existing_endpoint is not endpoint_record:
                        for metadata_key in (
                            "detected_by",
                            "methods",
                            "request_headers",
                            "body_fields",
                            "query_params",
                            "response_statuses",
                            "response_content_types",
                        ):
                            combined = set(existing_endpoint.get(metadata_key, []))
                            combined.update(endpoint_record.get(metadata_key, []))
                            if combined:
                                existing_endpoint[metadata_key] = sorted(combined, key=str.lower) if metadata_key not in {"response_statuses"} else sorted(combined)
                        existing_endpoint["confidence"] = "high"
                        existing_endpoint["verification_status"] = "observed"
                        existing_endpoint["evidence"] = "runtime_json_response"
                        existing_endpoint["evidence_strength"] = "observed_fetch_or_xhr_json_response"
                        existing_endpoint["runtime_observed"] = True
                        existing_endpoint["response_status"] = int(response.status)
                    if not was_previously_observed:
                        stats["json_responses_classified_as_api"] = (
                            stats.get("json_responses_classified_as_api", 0) + 1
                        )

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                context = browser.new_context(
                    user_agent=USER_AGENT,
                    service_workers="block",
                    accept_downloads=False,
                    ignore_https_errors=False,
                    viewport={"width": 1365, "height": 900},
                )
                page = context.new_page()
                page.route("**/*", route_request)
                page.on("response", record_response)
                try:
                    navigation_response = page.goto(
                        target_url,
                        wait_until="domcontentloaded",
                        timeout=20000,
                    )
                    stats["navigation"] = "loaded"
                    if navigation_response is not None:
                        stats["navigation_status"] = int(navigation_response.status)
                except PlaywrightTimeoutError:
                    stats["navigation"] = "timeout"
                except Exception as exc:
                    stats["navigation"] = f"error:{type(exc).__name__}"

                deadline = time.monotonic() + runtime_seconds
                if scroll_page:
                    try:
                        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                        page.wait_for_timeout(700)
                        page.evaluate("window.scrollTo(0, 0)")
                        stats["scroll_performed"] = True
                    except Exception:
                        stats["scroll_performed"] = False
                remaining = max(0.0, deadline - time.monotonic())
                if remaining:
                    page.wait_for_timeout(int(remaining * 1000))
                context.close()
            finally:
                browser.close()
    except Exception as exc:
        if stats["navigation"] == "not_started":
            stats["navigation"] = f"error:{type(exc).__name__}"
        raise RuntimeError(
            f"runtime browser analysis failed ({type(exc).__name__}). "
            "Install the Chromium browser with: python -m playwright install chromium"
        ) from exc

    stats["script_files_observed"] = len(script_urls)
    stats["stylesheets_observed"] = len(stylesheet_urls)
    accounted_requests = (
        stats["in_scope_requests"]
        + stats["out_of_scope_blocked"]
        + stats["malformed_requests"]
    )
    stats["request_accounting"] = {
        "balanced": accounted_requests == stats["requests_observed"],
        "observed": stats["requests_observed"],
        "in_scope": stats["in_scope_requests"],
        "out_of_scope_blocked": stats["out_of_scope_blocked"],
        "malformed": stats["malformed_requests"],
        "classified": stats["classified_requests"],
        "ignored_in_scope": stats["ignored_requests"],
        "write_requests_blocked": stats["write_requests_blocked"],
    }
    stats["note"] = (
        "Only the target host and --allow-host entries were loaded. "
        "POST/PUT/PATCH/DELETE and other non-read methods were recorded by "
        "name/metadata only, then blocked before reaching the server. No forms "
        "were submitted and no page controls were clicked. Header and body "
        "values were not stored."
    )
    return collections, stats, script_urls, stylesheet_urls


def scan_runtime_discovered_scripts(
    script_urls: set[str],
    already_processed: set[str],
    target_url: str,
    scope: Scope,
    aggressive: bool,
    show_secrets: bool,
    threads: int,
    all_data: dict[str, list[dict[str, Any]]],
) -> int:
    queue = set(script_urls)
    scanned = 0
    seen_maps: set[str] = set()

    for _ in range(MAX_SCRIPT_DEPTH):
        pending = sorted(
            url for url in queue - already_processed if scope.permits(url)
        )
        if not pending:
            break
        remaining = MAX_DISCOVERED_SCRIPTS - len(already_processed)
        if remaining <= 0:
            break
        pending = pending[:remaining]
        already_processed.update(pending)
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(fetch_text, url, scope): url for url in pending}
            for future in as_completed(futures):
                url = futures[future]
                code, status = future.result()
                if not code:
                    continue
                part = process_js(
                    code,
                    url,
                    aggressive,
                    scope,
                    seen_maps,
                    show_secrets,
                    target_url,
                )
                merge_collections(all_data, part)
                queue.update(discover_js_dependencies(code, url))
                scanned += 1
    return scanned


def scan_runtime_discovered_stylesheets(
    stylesheet_urls: set[str],
    already_scanned: set[str],
    scope: Scope,
    threads: int,
    all_data: dict[str, list[dict[str, Any]]],
) -> int:
    queue = set(stylesheet_urls)
    scanned = 0
    for _ in range(3):
        pending = sorted(
            url for url in queue - already_scanned if scope.permits(url)
        )
        if not pending:
            break
        already_scanned.update(pending)
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(fetch_text, url, scope): url for url in pending}
            for future in as_completed(futures):
                url = futures[future]
                css_text, status = future.result()
                if not css_text:
                    continue
                part, imported = scan_css_source(css_text, url, url)
                merge_collections(all_data, part)
                queue.update(imported)
                scanned += 1
    return scanned
