"""Командная строка и общий сценарий запуска сканирования."""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import (
    HAVE_ESPRIMA, HAVE_PLAYWRIGHT, MAX_DISCOVERED_SCRIPTS, MAX_FILE,
    MAX_SCRIPT_DEPTH, TOOL_NAME, VERSION,
)
from .assets import (
    discover_manifests, discover_stylesheets, scan_css_source,
    scan_html_links, scan_structured_media,
)
from .collections import empty_collections, merge_collections
from .http_client import Scope, discover_js_dependencies, discover_scripts, fetch_text
from .report import (
    deduplicate, derive_api_route_candidates, enrich_api_base_methods,
    remove_api_correlated_js_routes,
)
from .runtime import (
    run_runtime_analysis, scan_runtime_discovered_scripts,
    scan_runtime_discovered_stylesheets,
)
from .scanner import process_js, scan_source
from .utils import is_valid_http_url
from .banner import print_banner

def read_local_file(path: str) -> str:
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_FILE:
        raise ValueError(f"File is larger than {MAX_FILE // (1024 * 1024)} MB")
    return file_path.read_text(encoding="utf-8", errors="replace")


def main() -> int:
    # Show the banner for scans, help output, and argument errors alike.
    print_banner()
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Discover API endpoints, URLs, static assets and possible exposed "
            "credentials in authorized JS bundles."
        ),
    )
    parser.add_argument("target", nargs="?", help="website URL (http/https)")
    parser.add_argument("--file", help="analyze a local JavaScript file")
    parser.add_argument("--origin", help="base website URL for relative paths in --file mode")
    parser.add_argument(
        "--aggressive",
        action="store_true",
        help="also inspect referenced source maps",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="allow an additional JS/CDN hostname; repeat as needed",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=8,
        help="parallel downloads (1-16, default: 8)",
    )
    parser.add_argument("--out", help="write JSON report to this path")
    parser.add_argument(
        "--runtime",
        action="store_true",
        help="also observe in-scope browser requests with Playwright",
    )
    parser.add_argument(
        "--runtime-seconds",
        type=int,
        default=8,
        metavar="SECONDS",
        help="runtime observation window after page load (1-60, default: 8)",
    )
    parser.add_argument(
        "--runtime-no-scroll",
        action="store_true",
        help="do not scroll the page to trigger lazy-loaded resources",
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="include full secret candidates in JSON/output",
    )
    args = parser.parse_args()

    if bool(args.file) == bool(args.target):
        parser.error("provide exactly one of a website URL or --file")
    if args.runtime and args.file:
        parser.error("--runtime requires a website URL and cannot be used with --file")
    if args.origin and not args.file:
        parser.error("--origin can only be used together with --file")
    if args.origin and not is_valid_http_url(args.origin):
        parser.error("--origin must be a valid http:// or https:// URL without embedded credentials")
    if not 1 <= args.runtime_seconds <= 60:
        parser.error("--runtime-seconds must be between 1 and 60")
    if not 1 <= args.threads <= 16:
        parser.error("--threads must be between 1 and 16")
    if args.target and not is_valid_http_url(args.target):
        parser.error(
            "target must be a valid http:// or https:// URL "
            "without embedded credentials"
        )

    all_data = empty_collections()
    runtime_stats: dict[str, Any] = {"enabled": False}
    processed_scripts: set[str] = set()
    scanned_stylesheets: set[str] = set()
    if args.file:
        try:
            source_text = read_local_file(args.file)
        except (OSError, ValueError) as exc:
            print(f"[!] cannot read file: {exc}", file=sys.stderr)
            return 2
        scope = Scope(frozenset())
        all_data = process_js(
            source_text,
            str(Path(args.file)),
            args.aggressive,
            scope,
            set(),
            args.show_secrets,
            args.origin,
        )
        target_name = str(Path(args.file))
        script_count = 1
    else:
        parsed = urlparse(args.target)
        hosts = {parsed.hostname.lower()}
        hosts.update(host.strip().lower() for host in args.allow_host if host.strip())
        scope = Scope(frozenset(hosts))
        html, status = fetch_text(args.target, scope)
        if not html:
            print(f"[!] could not fetch target ({status})", file=sys.stderr)
            return 2
        scripts, inline_scripts = discover_scripts(html, args.target)
        allowed_scripts = {url for url in scripts if scope.permits(url)}
        skipped = len(scripts) - len(allowed_scripts)
        if len(allowed_scripts) > MAX_DISCOVERED_SCRIPTS:
            print(
                f"[!] limiting initial script queue to {MAX_DISCOVERED_SCRIPTS} files",
                file=sys.stderr,
            )
            allowed_scripts = set(sorted(allowed_scripts)[:MAX_DISCOVERED_SCRIPTS])
        print(
            f"[*] discovered {len(scripts)} external script references; "
            f"in scope: {len(allowed_scripts)}; inline: {len(inline_scripts)}",
            file=sys.stderr,
        )
        if skipped:
            print(
                f"[*] skipped {skipped} script(s) outside scope; "
                "use --allow-host HOST for an authorized CDN",
                file=sys.stderr,
            )
        html_data = scan_source(
            html, args.target, args.show_secrets, args.target, scan_references=False
        )
        merge_collections(all_data, html_data)
        merge_collections(all_data, scan_html_links(html, args.target, args.target))
        seen_maps: set[str] = set()
        stylesheet_urls = discover_stylesheets(html, args.target)
        attempted_stylesheets: set[str] = set()
        for _ in range(3):
            pending_stylesheets = sorted(
                url
                for url in stylesheet_urls - attempted_stylesheets
                if scope.permits(url)
            )
            if not pending_stylesheets:
                break
            attempted_stylesheets.update(pending_stylesheets)
            with ThreadPoolExecutor(max_workers=args.threads) as css_pool:
                css_futures = {
                    css_pool.submit(fetch_text, url, scope): url
                    for url in pending_stylesheets
                }
                for future in as_completed(css_futures):
                    css_url = css_futures[future]
                    css_text, css_status = future.result()
                    if not css_text:
                        print(f"[!] skipped stylesheet {css_url}: {css_status}", file=sys.stderr)
                        continue
                    scanned_stylesheets.add(css_url)
                    css_data, imported = scan_css_source(css_text, css_url, css_url)
                    merge_collections(all_data, css_data)
                    stylesheet_urls.update(imported)
        manifest_urls = discover_manifests(html, args.target)
        scanned_manifests: set[str] = set()
        for manifest_url in sorted(manifest_urls):
            if not scope.permits(manifest_url):
                continue
            manifest_text, manifest_status = fetch_text(manifest_url, scope)
            if not manifest_text:
                print(f"[!] skipped manifest {manifest_url}: {manifest_status}", file=sys.stderr)
                continue
            scanned_manifests.add(manifest_url)
            manifest_data = scan_structured_media(
                manifest_text,
                manifest_url,
                manifest_url,
                "manifest_media",
            )
            merge_collections(all_data, manifest_data)

        script_count = 0
        script_queue = set(allowed_scripts)
        for index, code in enumerate(inline_scripts, start=1):
            source_name = f"{args.target}#inline-{index}"
            part = process_js(
                code,
                source_name,
                args.aggressive,
                scope,
                seen_maps,
                args.show_secrets,
                args.target,
            )
            merge_collections(all_data, part)
            script_count += 1
            script_queue.update(discover_js_dependencies(code, args.target))

        for _ in range(MAX_SCRIPT_DEPTH):
            pending_scripts = sorted(
                url
                for url in script_queue - processed_scripts
                if scope.permits(url)
            )
            if not pending_scripts:
                break
            remaining = MAX_DISCOVERED_SCRIPTS - len(processed_scripts)
            if remaining <= 0:
                print(
                    f"[!] reached the {MAX_DISCOVERED_SCRIPTS}-script scan limit",
                    file=sys.stderr,
                )
                break
            pending_scripts = pending_scripts[:remaining]
            processed_scripts.update(pending_scripts)
            with ThreadPoolExecutor(max_workers=args.threads) as pool:
                futures = {
                    pool.submit(fetch_text, url, scope): url
                    for url in pending_scripts
                }
                for future in as_completed(futures):
                    url = futures[future]
                    code, fetch_status = future.result()
                    if not code:
                        print(f"[!] skipped {url}: {fetch_status}", file=sys.stderr)
                        continue
                    part = process_js(
                        code,
                        url,
                        args.aggressive,
                        scope,
                        seen_maps,
                        args.show_secrets,
                        args.target,
                    )
                    merge_collections(all_data, part)
                    script_count += 1
                    script_queue.update(discover_js_dependencies(code, url))
        target_name = args.target

    if args.runtime:
        try:
            runtime_data, runtime_stats, runtime_scripts, runtime_stylesheets = (
                run_runtime_analysis(
                    args.target,
                    scope,
                    args.runtime_seconds,
                    not args.runtime_no_scroll,
                )
            )
        except RuntimeError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
        merge_collections(all_data, runtime_data)
        additional_script_count = scan_runtime_discovered_scripts(
            runtime_scripts,
            processed_scripts,
            args.target,
            scope,
            args.aggressive,
            args.show_secrets,
            args.threads,
            all_data,
        )
        script_count += additional_script_count
        stylesheet_count = scan_runtime_discovered_stylesheets(
            runtime_stylesheets,
            scanned_stylesheets,
            scope,
            args.threads,
            all_data,
        )
        runtime_stats["additional_scripts_scanned"] = additional_script_count
        runtime_stats["additional_stylesheets_scanned"] = stylesheet_count

    final = deduplicate(all_data)
    final["api_route_candidates"] = derive_api_route_candidates(final)
    enrich_api_base_methods(
        final["api_base_urls"],
        final["api_endpoints"],
        final["api_route_candidates"],
    )
    final["js_route_candidates"] = remove_api_correlated_js_routes(
        final["js_route_candidates"],
        final["api_route_candidates"],
        final["api_endpoints"],
        final["api_base_urls"],
    )
    result = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target_name,
        **({"origin": args.origin} if args.origin else {}),
        "ast_engine": "esprima" if HAVE_ESPRIMA else None,
        "secrets_redacted": not args.show_secrets,
        "runtime_analysis": runtime_stats,
        "api_endpoints": final["api_endpoints"],
        "api_base_urls": final["api_base_urls"],
        "api_route_candidates": final["api_route_candidates"],
        "external_urls": final["external_urls"],
        "social_links": final["social_links"],
        "external_resources": final["external_resources"],
        "static_assets": final["static_assets"],
        "dynamic_assets": final["dynamic_assets"],
        "network_requests": final["network_requests"],
        "page_links": final["page_links"],
        "js_route_candidates": final["js_route_candidates"],
        "dynamic_templates": final["dynamic_templates"],
        "secrets": final["secrets"],
        "counts": {
            "scripts_scanned": script_count,
            "script_files_discovered": len(processed_scripts) if not args.file else 0,
            "stylesheets_scanned": len(scanned_stylesheets) if not args.file else 0,
            "manifests_scanned": len(scanned_manifests) if not args.file else 0,
            "runtime_requests_observed": runtime_stats.get("requests_observed", 0),
            "runtime_in_scope_requests": runtime_stats.get("in_scope_requests", 0),
            "runtime_classified_requests": runtime_stats.get("classified_requests", 0),
            "runtime_ignored_requests": runtime_stats.get("ignored_requests", 0),
            "runtime_malformed_requests": runtime_stats.get("malformed_requests", 0),
            "runtime_out_of_scope_blocked": runtime_stats.get("out_of_scope_blocked", 0),
            "runtime_responses_received": runtime_stats.get("responses_received", 0),
            "runtime_write_requests_blocked": runtime_stats.get("write_requests_blocked", 0),
            "api_endpoints": len(final["api_endpoints"]),
            "api_base_urls": len(final["api_base_urls"]),
            "api_route_candidates": len(final["api_route_candidates"]),
            "external_urls": len(final["external_urls"]),
            "social_links": len(final["social_links"]),
            "external_resources": len(final["external_resources"]),
            "static_assets": len(final["static_assets"]),
            "dynamic_assets": len(final["dynamic_assets"]),
            "network_requests": len(final["network_requests"]),
            "page_links": len(final["page_links"]),
            "js_route_candidates": len(final["js_route_candidates"]),
            "dynamic_templates": len(final["dynamic_templates"]),
            "social_link_templates": sum(
                1 for item in final["dynamic_templates"]
                if item.get("template_type") == "social_link"
            ),
            "secrets": len(final["secrets"]),
            "api_hints": sum(
                1
                for item in final["api_endpoints"]
                if item.get("api_hint")
            ),
        },
    }
    output = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        try:
            Path(args.out).write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[!] cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"[+] report saved: {args.out}", file=sys.stderr)
    else:
        print(output)
    print(
        f"[+] scanned {script_count} script(s)"
        + (f" and {len(scanned_stylesheets)} stylesheet(s)" if not args.file else "")
        + f": {len(final['api_endpoints'])} API endpoint(s), "
        f"{len(final['api_base_urls'])} API base URL(s), "
        f"{len(final['api_route_candidates'])} API route candidate(s), "
        f"{len(final['external_resources'])} external resource(s), "
        f"{len(final['social_links'])} social link(s), "
        f"{len(final['static_assets'])} static asset(s), "
        f"{len(final['dynamic_assets'])} dynamic asset(s), "
        f"{len(final['network_requests'])} other request(s), "
        f"{len(final['page_links'])} page link(s), "
        f"{len(final['js_route_candidates'])} JS route candidate(s), "
        f"{len(final['dynamic_templates'])} dynamic template(s), "
        f"{len(final['secrets'])} secret candidate(s)",
        file=sys.stderr,
    )
    if not HAVE_ESPRIMA:
        print(
            "[i] install esprima for AST analysis: pip install esprima",
            file=sys.stderr,
        )
    if args.runtime and not HAVE_PLAYWRIGHT:
        print(
            "[i] install Playwright and Chromium: python -m pip install playwright "
            "&& python -m playwright install chromium",
            file=sys.stderr,
        )
    if args.show_secrets:
        print("[!] full candidate values were included in the report", file=sys.stderr)
    return 0
