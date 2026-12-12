"""Обработка HTML, CSS, карт исходников и web-manifest."""
from __future__ import annotations

import base64
import json
import re
from typing import Any
from html import unescape
from urllib.parse import unquote, unquote_to_bytes, urljoin

from bs4 import BeautifulSoup

from .config import (
    API_WRITE_METHODS, CSS_IMPORT_RE, CSS_URL_RE, MAX_DOWNLOAD, SOURCE_MAP_RE,
)
from .classification import add_candidate, classify_candidate
from .collections import merge_collections
from .utils import line_number, normalize_method, normalize_url

def parse_data_source_map(data_uri: str) -> str | None:
    try:
        header, payload = data_uri.split(",", 1)
        if ";base64" in header.lower():
            raw = base64.b64decode(payload, validate=False)
        else:
            raw = unquote_to_bytes(payload)
        if len(raw) > MAX_DOWNLOAD:
            return None
        return raw.decode("utf-8-sig", errors="replace")
    except Exception:
        return None


def find_sourcemaps(js_text: str, js_url: str) -> list[tuple[str, str]]:
    maps: list[tuple[str, str]] = []
    for match in SOURCE_MAP_RE.finditer(js_text):
        reference = match.group(1).strip("\"'`")
        if reference.startswith("data:"):
            content = parse_data_source_map(reference)
            if content:
                maps.append(("inline", content))
        else:
            maps.append(("url", urljoin(js_url, reference)))
    return maps


def split_srcset(value: str) -> list[str]:
    urls: list[str] = []
    for item in value.split(","):
        candidate = item.strip().split()
        if not candidate:
            continue
        url = unescape(candidate[0]).strip()
        if not url or url.lower().startswith(("data:", "javascript:")):
            continue
        urls.append(url)
    return urls


def scan_css_source(
    css_text: str,
    source: str,
    base_url: str,
) -> tuple[dict[str, list[dict[str, Any]]], set[str]]:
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
    imports: set[str] = set()
    cleaned = re.sub(
        r"/\*.*?\*/",
        lambda match: "\n" * match.group(0).count("\n"),
        css_text,
        flags=re.S,
    )

    for match in CSS_URL_RE.finditer(cleaned):
        value = unescape(match.group("url").strip())
        if not value or value.startswith(("#", "data:", "blob:", "javascript:")):
            continue
        add_candidate(
            collections,
            value,
            source,
            line_number(cleaned, match.start()),
            base_url,
            "css_url",
        )

    for match in CSS_IMPORT_RE.finditer(cleaned):
        value = unescape(match.group("url").strip())
        if not value or value.startswith(("#", "data:", "blob:", "javascript:")):
            continue
        imports.add(normalize_url(urljoin(base_url, value)))
        add_candidate(
            collections,
            value,
            source,
            line_number(cleaned, match.start()),
            base_url,
            "css_import",
        )

    return collections, imports


def discover_stylesheets(html: str, base_url: str) -> set[str]:
    soup = BeautifulSoup(html, "html.parser")
    found: set[str] = set()
    for tag in soup.find_all("link", href=True):
        relations = {str(item).lower() for item in (tag.get("rel") or [])}
        is_stylesheet = "stylesheet" in relations
        is_style_preload = "preload" in relations and str(tag.get("as", "")).lower() == "style"
        if not (is_stylesheet or is_style_preload):
            continue
        href = unescape(str(tag.get("href", "")).strip())
        if href and not href.startswith(("data:", "javascript:")):
            found.add(normalize_url(urljoin(base_url, href)))

    css_blocks = [str(tag.get("style", "")) for tag in soup.find_all(style=True)]
    css_blocks.extend(
        tag.string if tag.string is not None else tag.get_text()
        for tag in soup.find_all("style")
    )
    for css_text in css_blocks:
        for match in CSS_IMPORT_RE.finditer(css_text):
            value = unescape(match.group("url").strip())
            if value and not value.startswith(("data:", "javascript:")):
                found.add(normalize_url(urljoin(base_url, value)))
    return found


def scan_structured_media(
    document_text: str,
    source: str,
    base_url: str,
    detector: str,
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
    try:
        data = json.loads(document_text)
    except (json.JSONDecodeError, TypeError):
        return collections

    media_keys = {"image", "images", "logo", "icons", "screenshots"}
    media_url_keys = {"src", "url", "contenturl"}
    found_values: set[str] = set()

    def walk(value: Any, media_context: bool = False) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                normalized_key = str(key).lower()
                if normalized_key in media_keys:
                    walk(child, True)
                elif media_context and normalized_key in media_url_keys:
                    if isinstance(child, str):
                        found_values.add(child)
                    else:
                        walk(child, True)
                else:
                    walk(child, False)
        elif isinstance(value, list):
            for child in value:
                walk(child, media_context)
        elif media_context and isinstance(value, str):
            found_values.add(value)

    walk(data)
    for value in found_values:
        offset = document_text.find(value)
        line = line_number(document_text, offset) if offset >= 0 else 1
        add_candidate(collections, value, source, line, base_url, detector)
    return collections


def discover_manifests(html: str, base_url: str) -> set[str]:
    soup = BeautifulSoup(html, "html.parser")
    manifests: set[str] = set()
    for tag in soup.find_all("link", href=True):
        relations = {str(item).lower() for item in (tag.get("rel") or [])}
        if "manifest" not in relations:
            continue
        href = unescape(str(tag.get("href", "")).strip())
        if href and not href.startswith(("data:", "javascript:")):
            manifests.add(normalize_url(urljoin(base_url, href)))
    return manifests


def scan_html_links(
    html: str,
    source: str,
    base_url: str,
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
    soup = BeautifulSoup(html, "html.parser")

    link_selectors = (
        ("a", "href", "html_a_href"),
        ("area", "href", "html_area_href"),
        ("img", "src", "html_img_src"),
        ("script", "src", "html_script_src"),
        ("source", "src", "html_source_src"),
        ("video", "src", "html_video_src"),
        ("video", "poster", "html_video_poster"),
        ("audio", "src", "html_audio_src"),
        ("track", "src", "html_track_src"),
        ("embed", "src", "html_embed_src"),
        ("object", "data", "html_object_data"),
        ("input", "src", "html_input_src"),
        ("iframe", "src", "html_iframe_src"),
        ("image", "href", "html_svg_href"),
        ("use", "href", "html_svg_href"),
        ("image", "xlink:href", "html_svg_href"),
        ("use", "xlink:href", "html_svg_href"),
    )

    def add_html_value(value: str, line: int, detector: str) -> None:
        value = unescape(value.strip())
        if not value or value.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
            return
        add_candidate(collections, value, source, line, base_url, detector)

    for tag_name, attribute, detector in link_selectors:
        for tag in soup.find_all(tag_name):
            value = tag.get(attribute)
            if value:
                add_html_value(str(value), getattr(tag, "sourceline", None) or 1, detector)

    lazy_attributes = {
        "img": ("data-src", "data-lazy-src", "data-original", "data-url"),
        "source": ("data-src", "data-lazy-src"),
        "video": ("data-src", "data-poster"),
        "audio": ("data-src",),
    }
    for tag_name, attributes in lazy_attributes.items():
        for tag in soup.find_all(tag_name):
            line = getattr(tag, "sourceline", None) or 1
            for attribute in attributes:
                value = tag.get(attribute)
                if value:
                    add_html_value(str(value), line, f"html_{tag_name}_data_src")

    srcset_attributes = {
        "img": ("srcset", "data-srcset", "data-lazy-srcset"),
        "source": ("srcset", "data-srcset"),
        "link": ("imagesrcset",),
    }
    for tag_name, attributes in srcset_attributes.items():
        for tag in soup.find_all(tag_name):
            line = getattr(tag, "sourceline", None) or 1
            for attribute in attributes:
                value = tag.get(attribute)
                if not value:
                    continue
                detector = f"html_{tag_name}_srcset"
                for candidate in split_srcset(str(value)):
                    add_html_value(candidate, line, detector)

    resource_relations = {
        "stylesheet",
        "preload",
        "modulepreload",
        "icon",
        "apple-touch-icon",
        "mask-icon",
        "manifest",
        "preconnect",
        "dns-prefetch",
        "prefetch",
    }
    for tag in soup.find_all("link", href=True):
        relations = {str(item).lower() for item in (tag.get("rel") or [])}
        if not relations.intersection(resource_relations):
            continue
        line = getattr(tag, "sourceline", None) or 1
        add_html_value(str(tag.get("href", "")), line, "html_link_href")

    for tag in soup.find_all("meta"):
        key = str(tag.get("property") or tag.get("name") or "").lower()
        if key in {"og:image", "og:image:url", "twitter:image", "twitter:image:src"}:
            value = tag.get("content")
            if value:
                add_html_value(str(value), getattr(tag, "sourceline", None) or 1, "html_meta_image")

    for tag in soup.find_all(attrs={"itemprop": re.compile(r"(?i)^(image|logo)$")}):
        value = tag.get("content") or tag.get("src") or tag.get("href")
        if value:
            add_html_value(str(value), getattr(tag, "sourceline", None) or 1, "html_meta_image")

    background_attributes = (
        "data-bg",
        "data-background",
        "data-background-image",
        "data-lazy-background",
        "data-original-background",
    )
    for tag in soup.find_all(True):
        line = getattr(tag, "sourceline", None) or 1
        for attribute in background_attributes:
            value = tag.get(attribute)
            if not value:
                continue
            for match in CSS_URL_RE.finditer(str(value)):
                add_html_value(match.group("url"), line, "html_data_background")
            if not CSS_URL_RE.search(str(value)):
                add_html_value(str(value), line, "html_data_background")

    for script in soup.find_all("script"):
        script_type = str(script.get("type", "")).split(";", 1)[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        data_text = script.string if script.string is not None else script.get_text()
        if data_text and data_text.strip():
            part = scan_structured_media(
                data_text,
                source,
                base_url,
                "jsonld_media",
            )
            merge_collections(collections, part)

    for form in soup.find_all("form"):
        raw_action = str(form.get("action") or "").strip()
        if not raw_action or raw_action.startswith("#"):
            continue
        action = raw_action
        method = normalize_method(str(form.get("method") or "GET"))
        line = getattr(form, "sourceline", None) or 1
        category, record = classify_candidate(
            action,
            source,
            line,
            base_url,
            "html_form_action",
            method,
            method in API_WRITE_METHODS,
        )
        if category and record:
            collections[category].append(record)

    for tag in soup.find_all(style=True):
        style_text = str(tag.get("style", ""))
        if style_text:
            part, _ = scan_css_source(
                style_text,
                source,
                base_url,
            )
            merge_collections(collections, part)

    for tag in soup.find_all("style"):
        css_text = tag.string if tag.string is not None else tag.get_text()
        if css_text and css_text.strip():
            part, _ = scan_css_source(css_text, source, base_url)
            merge_collections(collections, part)

    return collections
