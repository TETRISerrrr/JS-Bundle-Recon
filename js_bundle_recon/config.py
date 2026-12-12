"""Настройки, лимиты и регулярные выражения JS Bundle Recon."""
from __future__ import annotations

import re

try:
    import esprima
    HAVE_ESPRIMA = True
except ImportError:
    esprima = None
    HAVE_ESPRIMA = False

try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright
    HAVE_PLAYWRIGHT = True
except ImportError:
    PlaywrightTimeoutError = TimeoutError
    sync_playwright = None
    HAVE_PLAYWRIGHT = False

TOOL_NAME = "JS Bundle Recon"

VERSION = "3.6.5"

USER_AGENT = f"{TOOL_NAME}/{VERSION} (authorized security auditing)"

TIMEOUT = (5, 20)

MAX_DOWNLOAD = 8 * 1024 * 1024

MAX_FILE = 20 * 1024 * 1024

MAX_SOURCEMAP_SOURCES = 500

MAX_DISCOVERED_SCRIPTS = 200

MAX_SCRIPT_DEPTH = 5

ENDPOINT_RE = re.compile(
    r"[\"'`]"
    r"(?P<value>(?:https?://[^\s\"'`<>]+|//[^\s\"'`<>]+|"
    r"(?:/|\./|\.\./)[A-Za-z0-9_~./?#[\]{}%=&:+,@!$'()*;-]{1,300}|"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_~./?#[\]{}%=&:+,@!$'()*;-]{1,260}))"
    r"[\"'`]"
)

SCRIPT_REF_RE = re.compile(r"[\"'`]([^\"'`\s<>]+?\.m?js(?:\?[^\"'`]*)?)[\"'`]", re.I)

SOURCE_MAP_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s*]+)")

STATIC_SUFFIXES = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".css": "stylesheet",
    ".map": "source-map",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".gif": "image",
    ".svg": "image",
    ".ico": "image",
    ".webp": "image",
    ".avif": "image",
    ".woff": "font",
    ".woff2": "font",
    ".ttf": "font",
    ".eot": "font",
    ".mp4": "media",
    ".webm": "media",
    ".pdf": "document",
    ".bin": "binary",
    ".wasm": "binary",
    ".webmanifest": "data",
}

API_HINT_RE = re.compile(
    r"(?i)(?:^|/)(?:api(?:/v\d+)?|graphql|rest(?:/v\d+)?|"
    r"v\d+|wp-json|ajax)(?:/|$|\?|\.)"
)

API_HOST_RE = re.compile(r"(?i)^(?:api|api-[a-z0-9-]+|graphql|backend|services?)\.")

API_BASE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:api(?:/v[0-9]+)?|graphql|rest(?:/v[0-9]+)?)/?$"
)

CSS_URL_RE = re.compile(
    r"(?is)url\(\s*(?P<quote>[\"']?)(?P<url>.*?)(?P=quote)\s*\)"
)

CSS_IMPORT_RE = re.compile(
    r"(?is)@import\s+(?:url\(\s*)?(?P<quote>[\"']?)(?P<url>[^\"'\s);]+)(?P=quote)\s*\)?"
)

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

API_CLIENT_RE = re.compile(r"(?i)(?:axios|api|client|http|request|service)")

MIME_PATH_RE = re.compile(
    r"(?i)^(?:image|audio|video|font|application|text)/[a-z0-9.+-]+$"
)

ASSET_DIRECTORY_RE = re.compile(
    r"(?i)^/(?:assets?|static|images?|fonts?|media|uploads?|files?)/"
)

IGNORED_EXTERNAL_HOSTS = {"schema.org", "www.w3.org", "schemas.openxmlformats.org"}

XML_NAMESPACE_HOST_RE = re.compile(r"(?i)^(?:schemas\.openxmlformats\.org|www\.w3\.org|schema\.org)$")

PACKAGE_INTERNAL_PATH_RE = re.compile(r"(?i)^/(?:_rels(?:/|$)|xl/|worksheets/|docprops/|ppt/|word/)")

TIMEZONE_PATH_RE = re.compile(r"(?i)^/(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Za-z_+-]+(?:/[A-Za-z_+-]+)*$")

JS_STRING_DETECTORS = {"regex", "ast_string", "ast_template"}

HTML_PAGE_DETECTORS = {"html_a_href", "html_area_href"}

SOCIAL_HOSTS = {
    "t.me",
    "telegram.me",
    "wa.me",
    "whatsapp.com",
    "messenger.com",
    "m.me",
    "discord.com",
    "discord.gg",
    "signal.me",
}

EXTERNAL_RESOURCE_HOSTS = {
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "mc.yandex.ru",
}

RUNTIME_ASSET_DETECTORS = {
    "runtime_script",
    "runtime_stylesheet",
    "runtime_image",
    "runtime_font",
    "runtime_media",
    "runtime_manifest",
}

EXTERNAL_RESOURCE_DETECTORS = {
    "html_img_src",
    "html_img_srcset",
    "html_img_data_src",
    "html_source_data_src",
    "html_video_data_src",
    "html_audio_data_src",
    "html_track_src",
    "html_embed_src",
    "html_object_data",
    "html_input_src",
    "html_iframe_src",
    "html_script_src",
    "html_link_href",
    "html_source_src",
    "html_source_srcset",
    "html_video_src",
    "html_video_poster",
    "html_audio_src",
    "css_url",
    "css_import",
    "html_meta_image",
    "html_data_background",
    "html_svg_href",
    "jsonld_media",
    "manifest_media",
}

ASSET_REFERENCE_DETECTORS = EXTERNAL_RESOURCE_DETECTORS | {
    "html_link_href",
    "html_data_background",
    "html_svg_href",
} | RUNTIME_ASSET_DETECTORS

NETWORK_DETECTORS = {
    "fetch",
    "axios_or_client",
    "xhr_open",
    "jquery_ajax",
    "jquery_method",
    "client_request",
    "client_config",
    "html_form_action",
    "send_beacon",
    "runtime_fetch",
    "runtime_xhr",
    "runtime_other",
}

API_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

EXTERNAL_RESOURCE_DETECTORS.update(RUNTIME_ASSET_DETECTORS)
