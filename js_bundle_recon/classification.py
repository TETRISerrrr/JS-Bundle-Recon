"""Классификация найденной строки: API, маршрут, ресурс или ссылка."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlparse, urlunparse

from .config import (
    API_BASE_PATH_RE, API_HINT_RE, API_HOST_RE, API_WRITE_METHODS,
    ASSET_DIRECTORY_RE, ASSET_REFERENCE_DETECTORS, EXTERNAL_RESOURCE_DETECTORS,
    EXTERNAL_RESOURCE_HOSTS, HTML_PAGE_DETECTORS, IGNORED_EXTERNAL_HOSTS,
    JS_STRING_DETECTORS, NETWORK_DETECTORS, PACKAGE_INTERNAL_PATH_RE,
    SOCIAL_HOSTS, STATIC_SUFFIXES, TIMEZONE_PATH_RE, XML_NAMESPACE_HOST_RE,
)
from .utils import (
    contains_dynamic_template, external_resource_type, get_base_host,
    host_matches, is_demo_source, normalize_method, plausible_page_path,
    query_parameter_names, redact_url_query, resolve_candidate,
    restore_dynamic_tokens,
)

def classify_candidate(
    value: str,
    source: str,
    line: int,
    base_url: str | None,
    detection: str,
    method: str = "UNKNOWN",
    forced_api: bool = False,
) -> tuple[str | None, dict[str, Any] | None]:
    raw, path, _ = resolve_candidate(value, base_url)
    if not raw or not path:
        return None, None
    path = re.sub(r"/{2,}", "/", path)

    checked_path = re.sub(r"\$\{[^}]*\}", "RECON_VALUE", path)
    parsed_path = urlparse(checked_path)
    display_path = redact_url_query(restore_dynamic_tokens(path, raw))
    if parsed_path.scheme and parsed_path.scheme not in {"http", "https"}:
        return None, None

    decoded_path = unquote(parsed_path.path or "")
    if any(char in decoded_path for char in "<>\"'\\"):
        return None, None

    base_host = get_base_host(base_url)
    normalized_raw = re.sub(r"\$\{[^}]*\}", "RECON_VALUE", raw)
    resolved_url = urljoin(base_url, normalized_raw) if base_url else normalized_raw
    try:
        resolved = urlparse(resolved_url)
    except ValueError:
        return None, None

    host = (resolved.hostname or "").lower()
    external = (
        resolved.scheme in {"http", "https"}
        and bool(resolved.netloc)
        and (not base_host or host != base_host)
    )
    if external and (host in IGNORED_EXTERNAL_HOSTS or XML_NAMESPACE_HOST_RE.fullmatch(host)):
        return None, None

    candidate_path = parsed_path.path or "/"
    if PACKAGE_INTERNAL_PATH_RE.match(candidate_path):
        return None, None
    if detection in JS_STRING_DETECTORS and TIMEZONE_PATH_RE.fullmatch(
        candidate_path if candidate_path.startswith("/") else "/" + candidate_path
    ):
        return None, None
    if parsed_path.query:
        candidate_path += "?" + parsed_path.query
    path_lower = parsed_path.path.lower()
    suffix = Path(path_lower).suffix
    api_path_hint = bool(API_HINT_RE.search(candidate_path))
    api_host_hint = bool(API_HOST_RE.search(host))
    api_hint = api_path_hint or api_host_hint
    normalized_method = normalize_method(method)
    has_dynamic_value = bool(
        re.search(r"\$\{[^}]*\}|\$[A-Za-z_$][\w$]*|RECON_VALUE", raw)
    )
    asset_directory = bool(ASSET_DIRECTORY_RE.match(path_lower))
    is_asset_prefix = (
        asset_directory
        and not suffix
        and (has_dynamic_value or path_lower.endswith(("-", "_")))
    )
    is_known_asset = suffix in STATIC_SUFFIXES
    is_asset_request = (
        is_known_asset
        or is_asset_prefix
        or detection in ASSET_REFERENCE_DETECTORS
    )
    is_social = external and host_matches(host, SOCIAL_HOSTS)
    has_dynamic = contains_dynamic_template(raw)
    demo_source = is_demo_source(source)
    is_external_resource = external and (
        is_known_asset
        or detection in EXTERNAL_RESOURCE_DETECTORS
        or host_matches(host, EXTERNAL_RESOURCE_HOSTS)
    )

    def external_url() -> str:
        final_url = redact_url_query(restore_dynamic_tokens(resolved_url, raw))
        try:
            parsed_external = urlparse(final_url)
            return urlunparse(
                (
                    parsed_external.scheme,
                    parsed_external.netloc,
                    parsed_external.path,
                    "",
                    parsed_external.query,
                    "",
                )
            )
        except ValueError:
            return final_url

    def asset_record() -> tuple[str, dict[str, Any]]:
        asset_path = resolved_url if external else display_path
        asset_path = redact_url_query(restore_dynamic_tokens(asset_path, raw))
        detector_asset_types = {
            "html_img_src": "image",
            "html_img_srcset": "image",
            "html_img_data_src": "image",
            "html_meta_image": "image",
            "jsonld_media": "image",
            "manifest_media": "image",
            "html_video_src": "media",
            "html_video_poster": "image",
            "html_audio_src": "media",
            "html_script_src": "javascript",
            "runtime_script": "javascript",
            "runtime_stylesheet": "stylesheet",
            "runtime_image": "image",
            "runtime_font": "font",
            "runtime_media": "media",
            "runtime_manifest": "data",
        }
        asset_type = STATIC_SUFFIXES.get(
            suffix,
            detector_asset_types.get(detection, "unknown"),
        )
        if external:
            return "external_resources", {
                "url": external_url(),
                "resource_type": external_resource_type(host, parsed_path.path, detection),
                "source": source,
                "line": line,
                "detected_by": [detection],
                **({"source_context": "demo_or_mock"} if demo_source else {}),
            }
        runtime_download = detection in {"runtime_fetch", "runtime_xhr"}
        category = (
            "dynamic_assets"
            if has_dynamic_value or is_asset_prefix or runtime_download
            else "static_assets"
        )
        record: dict[str, Any] = {
            "path": asset_path,
            "asset_type": asset_type,
            "source": source,
            "line": line,
            "detected_by": [detection],
        }
        if detection in NETWORK_DETECTORS:
            record["method"] = normalized_method
        if demo_source:
            record["source_context"] = "demo_or_mock"
        return category, record

    if is_social and has_dynamic:
        return "dynamic_templates", {
            "url": external_url(),
            "template_type": "social_link",
            "platform": host,
            "source": source,
            "line": line,
            "detected_by": [detection],
            **({"source_context": "demo_or_mock"} if demo_source else {}),
        }

    if is_social:
        social_path = parsed_path.path.strip("/")
        if not social_path:
            return None, None
        return "social_links", {
            "url": external_url(),
            "source": source,
            "line": line,
            "detected_by": [detection],
            **({"source_context": "demo_or_mock"} if demo_source else {}),
        }

    if is_asset_request and not (api_hint and detection in NETWORK_DETECTORS):
        return asset_record()

    if is_external_resource and not (api_hint and detection in NETWORK_DETECTORS):
        external_type = external_resource_type(host, parsed_path.path, detection)
        return "external_resources", {
            "url": external_url(),
            "resource_type": external_type,
            "source": source,
            "line": line,
            "detected_by": [detection],
        }

    api_base_path = bool(API_BASE_PATH_RE.search(candidate_path))
    api_host_root = bool(API_HOST_RE.search(host) and candidate_path in {"", "/"})
    api_base_evidence = detection in NETWORK_DETECTORS or detection in JS_STRING_DETECTORS
    if (api_base_path or api_host_root) and (api_hint or api_host_root) and api_base_evidence:
        base_value = external_url() if external else display_path
        record = {
            "url": base_value,
            "base_path": candidate_path or "/",
            "source": source,
            "line": line,
            "detected_by": [detection],
            "confidence": "high" if detection in NETWORK_DETECTORS else "medium",
            "api_hint": True,
        }
        if detection in NETWORK_DETECTORS and normalized_method != "UNKNOWN":
            record["observed_methods"] = [normalized_method]
        if demo_source:
            record["source_context"] = "demo_or_mock"
            record["confidence"] = "low"
        return "api_base_urls", record

    if api_hint and detection in NETWORK_DETECTORS:
        normalized = external_url() if external else display_path
        normalized_parsed = urlparse(normalized)
        normalized = (
            urlunparse((normalized_parsed.scheme, normalized_parsed.netloc,
                        normalized_parsed.path or "/", normalized_parsed.params, "", ""))
            if normalized_parsed.scheme and normalized_parsed.netloc
            else (normalized_parsed.path or "/")
        )
        query_names = query_parameter_names(parsed_path.query)
        record = {
            "path": normalized,
            "method": normalized_method,
            "source": source,
            "line": line,
            "detected_by": [detection],
            "confidence": "high",
            "api_hint": True,
            "query_params": query_names,
        }
        if "RECON_VALUE" in parsed_path.query or contains_dynamic_template(urlparse(raw).query):
            record["dynamic_query_template"] = True
        if demo_source:
            record["source_context"] = "demo_or_mock"
            record["confidence"] = "medium"
        return "api_endpoints", record

    if forced_api or normalized_method in API_WRITE_METHODS:
        normalized = external_url() if external else display_path
        normalized_parsed = urlparse(normalized)
        normalized = (
            urlunparse((normalized_parsed.scheme, normalized_parsed.netloc,
                        normalized_parsed.path or "/", normalized_parsed.params, "", ""))
            if normalized_parsed.scheme and normalized_parsed.netloc
            else (normalized_parsed.path or "/")
        )
        query_names = query_parameter_names(parsed_path.query)
        record = {
            "path": normalized,
            "method": normalized_method,
            "source": source,
            "line": line,
            "detected_by": [detection],
            "confidence": "medium",
            "api_hint": api_hint,
            "query_params": query_names,
        }
        if "RECON_VALUE" in parsed_path.query or contains_dynamic_template(urlparse(raw).query):
            record["dynamic_query_template"] = True
        if demo_source:
            record["source_context"] = "demo_or_mock"
            record["confidence"] = "low"
        return "api_endpoints", record

    if api_hint and detection in JS_STRING_DETECTORS and not external:
        record = {
            "path": display_path,
            "source": source,
            "line": line,
            "detected_by": [detection],
            "confidence": "low",
            "candidate_type": "api_like_path_string",
            "api_hint": True,
            "query_params": query_parameter_names(parsed_path.query),
            "evidence": "api_like_string_without_request_call",
        }
        if demo_source:
            record["source_context"] = "demo_or_mock"
        return "js_route_candidates", record

    if detection in NETWORK_DETECTORS:
        request_url = external_url() if external else display_path
        record = {
            "path": request_url,
            "method": normalized_method,
            "source": source,
            "line": line,
            "detected_by": [detection],
        }
        if demo_source:
            record["source_context"] = "demo_or_mock"
        return "network_requests", record

    if detection in JS_STRING_DETECTORS and not external:
        if not plausible_page_path(parsed_path.path):
            return None, None
        record = {
            "path": display_path,
            "source": source,
            "line": line,
            "detected_by": [detection],
            "confidence": "low",
            "candidate_type": "javascript_route_or_path",
        }
        if demo_source:
            record["source_context"] = "demo_or_mock"
        if has_dynamic:
            record["dynamic"] = True
        return "js_route_candidates", record

    if external:
        return "external_urls", {
            "url": external_url(),
            "source": source,
            "line": line,
            "detected_by": [detection],
            **({"source_context": "demo_or_mock"} if demo_source else {}),
        }

    if detection not in HTML_PAGE_DETECTORS:
        return None, None
    if not plausible_page_path(parsed_path.path):
        return None, None

    return "page_links", {
        "path": display_path,
        "source": source,
        "line": line,
        "detected_by": [detection],
    }


def add_candidate(
    collections: dict[str, list[dict[str, Any]]],
    value: str,
    source: str,
    line: int,
    base_url: str | None,
    detection: str,
    method: str = "UNKNOWN",
    forced_api: bool = False,
) -> None:
    category, record = classify_candidate(
        value,
        source,
        line,
        base_url,
        detection,
        method,
        forced_api,
    )
    if category and record:
        collections[category].append(record)
