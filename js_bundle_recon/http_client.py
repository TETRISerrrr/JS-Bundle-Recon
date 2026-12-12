"""Загрузка файлов и поиск подключённых JavaScript-ресурсов."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from html import unescape
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .config import MAX_DOWNLOAD, SCRIPT_REF_RE, TIMEOUT, USER_AGENT
from .utils import normalize_url, is_valid_http_url

_thread_local = threading.local()

@dataclass(frozen=True)
class Scope:
    allowed_hosts: frozenset[str]

    def permits(self, url: str) -> bool:
        parsed = urlparse(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.hostname.lower() in self.allowed_hosts
        )

def make_session() -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/javascript,*/*;q=0.8",
        }
    )
    return session


def get_thread_session() -> requests.Session:
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = make_session()
        _thread_local.session = session
    return session


def fetch_text(url: str, scope: Scope) -> tuple[str, str]:
    if not scope.permits(url) or not is_valid_http_url(url):
        return "", "out_of_scope"
    try:
        response = get_thread_session().get(
            url,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        redirects = 0
        while response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location or redirects >= 5:
                return "", "redirect_limit"
            url = urljoin(url, location)
            if not scope.permits(url) or not is_valid_http_url(url):
                return "", "redirect_out_of_scope"
            response = get_thread_session().get(
                url,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                verify=True,
            )
            redirects += 1
        if response.status_code != 200:
            response.close()
            return "", f"http_{response.status_code}"
        content_type = response.headers.get("Content-Type", "").lower()
        accepted = (
            "javascript",
            "ecmascript",
            "text/",
            "json",
            "html",
            "application/octet-stream",
        )
        if content_type and not any(item in content_type for item in accepted):
            response.close()
            return "", "non_text_content_type"
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_DOWNLOAD:
                response.close()
                return "", "response_too_large"
            chunks.append(chunk)
        encoding = response.encoding or "utf-8"
        response.close()
        return b"".join(chunks).decode(encoding, errors="replace"), "ok"
    except requests.RequestException as exc:
        return "", f"request_error:{type(exc).__name__}"


def discover_scripts(html: str, base_url: str) -> tuple[set[str], list[str]]:
    soup = BeautifulSoup(html, "html.parser")
    external: set[str] = set()
    inline: list[str] = []
    javascript_types = {
        "text/javascript",
        "application/javascript",
        "text/ecmascript",
        "application/ecmascript",
    }

    for script in soup.find_all("script"):
        script_type = (script.get("type") or "").split(";", 1)[0].strip().lower()
        if script_type and script_type not in javascript_types and script_type != "module":
            continue

        src = script.get("src")
        if src:
            external.add(normalize_url(urljoin(base_url, unescape(src.strip()))))
            continue

        code = script.string if script.string is not None else script.get_text()
        if code and code.strip():
            inline.append(code)

    for match in SCRIPT_REF_RE.finditer(html):
        external.add(normalize_url(urljoin(base_url, unescape(match.group(1)))))

    return external, inline


def discover_js_dependencies(js_text: str, js_url: str) -> set[str]:
    found: set[str] = set()
    patterns = (
        re.compile(
            r"(?is)\bimport\s*\(\s*([\"'])(?P<url>[^\"']+?\.m?js(?:\?[^\"']*)?)\1\s*\)"
        ),
        re.compile(
            r"(?is)\bimport\s+([\"'])(?P<url>[^\"']+?\.m?js(?:\?[^\"']*)?)\1"
        ),
        re.compile(
            r"(?is)\b(?:import|export)\s+(?:[^;]*?\s+from\s*)"
            r"([\"'])(?P<url>[^\"']+?\.m?js(?:\?[^\"']*)?)\1"
        ),
        re.compile(
            r"(?is)\bimportScripts\s*\(\s*([\"'])(?P<url>[^\"']+?\.m?js(?:\?[^\"']*)?)\1"
        ),
    )
    for pattern in patterns:
        for match in pattern.finditer(js_text):
            value = unescape(match.group("url").strip())
            if value and not value.startswith(("data:", "blob:", "javascript:")):
                found.add(normalize_url(urljoin(js_url, value)))

    for match in SCRIPT_REF_RE.finditer(js_text):
        value = unescape(match.group(1).strip())
        if value and not value.startswith(("data:", "blob:", "javascript:")):
            found.add(normalize_url(urljoin(js_url, value)))
    return found
