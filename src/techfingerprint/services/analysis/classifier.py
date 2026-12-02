from __future__ import annotations

import re
from typing import Iterable

CORE_CATEGORIES = {"library", "framework", "language", "cms", "cms_extension"}
ALLOWED_CATEGORIES = CORE_CATEGORIES | {"web_server", "cdn", "analytics", "tag_manager", "web_standard", "web_security"}

_IGNORE_EXACT = {
    "country", "ip", "title", "redirectlocation", "cookies", "httponly", "secure",
    "httpserver", "email", "script", "html5", "cdn", "hsts", "x-frame-options", "x-content-type-options",
    "uncommonheaders", "passwordfield", "meta-generator", "poweredby", "favicon",
}

_CATEGORY_MAP = {
    "openapi": "api", "json:api": "api", "soap": "api", "openid connect": "identity",
    "web app manifest": "web_standard", "cyclonedx": "software_inventory",
    "kubernetes": "orchestration", "npm": "package_manager", "composer": "package_manager",
    "vite": "build_tools", "spdx": "software_inventory", "oci image manifest": "container",
    "saml": "identity", "mysql": "database", "postgresql": "database", "mariadb": "database",
    "mongodb": "database", "redis": "database", "clickhouse": "database", "apache couchdb": "database",
    "rabbitmq": "message_broker", "apache kafka": "message_broker", "activemq": "message_broker",
    # Named technologies, not generic HTTP metadata.
    "nginx": "web_server", "apache": "web_server", "apache http server": "web_server",
    "microsoft-iis": "web_server", "iis": "web_server", "caddy": "web_server",
    "jsdelivr": "cdn", "cloudflare": "cdn", "akamai": "cdn", "fastly": "cdn",
    "google hosted libraries": "cdn", "google fonts": "cdn",
    "yandex.metrika": "analytics", "yandex metrika": "analytics", "vk pixel": "analytics",
    "sentry": "analytics", "google analytics": "analytics", "google tag manager": "tag_manager",
    "open graph": "web_standard", "spin.js": "library", "babel": "build_tools",
    "wagtail": "cms",
    # Libraries
    "jquery": "library",
    "jquery ui": "library",
    "bootstrap": "library",
    "lodash": "library",
    "underscore.js": "library",
    "moment.js": "library",
    "axios": "library",
    "rxjs": "library",
    "redux": "library",
    "three.js": "library",
    "d3": "library",
    "d3.js": "library",
    "chart.js": "library",
    "swiper": "library",
    "core-js": "library",
    "zone.js": "library",
    "prototype": "library",
    "mootools": "library",
    "backbone.js": "library",
    "handlebars": "library",
    "mustache": "library",
    "requirejs": "library",
    "modernizr": "library",
    # Frameworks
    "react": "framework",
    "react.js": "framework",
    "vue": "framework",
    "vue.js": "framework",
    "angular": "framework",
    "angularjs": "framework",
    "next.js": "framework",
    "nextjs": "framework",
    "nuxt": "framework",
    "nuxt.js": "framework",
    "svelte": "framework",
    "sveltekit": "framework",
    "ember.js": "framework",
    "meteor": "framework",
    "django": "framework",
    "flask": "framework",
    "fastapi": "framework",
    "laravel": "framework",
    "symfony": "framework",
    "codeigniter": "framework",
    "yii": "framework",
    "spring": "framework",
    "spring boot": "framework",
    "express": "framework",
    "express.js": "framework",
    "nestjs": "framework",
    "ruby on rails": "framework",
    "rails": "framework",
    "asp.net": "framework",
    "asp.net core": "framework",
    "blazor": "framework",
    # Languages / runtimes
    "php": "language",
    "python": "language",
    "java": "language",
    "ruby": "language",
    "go": "language",
    "golang": "language",
    "c#": "language",
    ".net": "language",
    "node.js": "language",
    "nodejs": "language",
    "javascript": "language",
    "typescript": "language",
    "perl": "language",
    "lua": "language",
    # CMS
    "wordpress": "cms",
    "drupal": "cms",
    "joomla": "cms",
    "silverstripe": "cms",
    "1c-bitrix": "cms",
    "bitrix": "cms",
    "modx": "cms",
    "typo3 cms": "cms",
    "typo3": "cms",
    "ghost": "cms",
    "shopify": "cms",
    "magento": "cms",
    "opencart": "cms",
    "prestashop": "cms",
    "woocommerce": "cms_extension",
}

_FRAMEWORK_PATTERNS = (
    r"\breact\b", r"\bvue(?:\.js)?\b", r"\bangular(?:js)?\b", r"\bnext(?:\.js|js)?\b",
    r"\bnuxt(?:\.js)?\b", r"\bsvelte(?:kit)?\b", r"\bdjango\b", r"\blaravel\b",
    r"\bsymfony\b", r"\bspring(?: boot)?\b", r"\bfastapi\b", r"\bflask\b",
    r"\bexpress(?:\.js)?\b", r"\bnestjs\b", r"\basp\.net(?: core)?\b",
)
_LANGUAGE_PATTERNS = (
    r"^php(?:\b|/)", r"^python(?:\b|/)", r"^java(?:\b|/)", r"^ruby(?:\b|/)",
    r"^golang(?:\b|/)", r"^go(?:\b|/)", r"^node(?:\.js|js)?(?:\b|/)",
    r"^typescript(?:\b|/)", r"^javascript(?:\b|/)", r"^\.net(?:\b|/)",
)
_CMS_PATTERNS = (
    r"\bwordpress\b", r"\bdrupal\b", r"\bjoomla!?\b", r"\bsilverstripe\b",
    r"\bbitrix\b", r"\bmodx\b", r"\btypo3\b", r"\bghost\b", r"\bmagento\b",
    r"\bopencart\b", r"\bprestashop\b", r"\bwagtail\b",
)
_LIBRARY_PATTERNS = (
    r"\bjquery(?: ui)?\b", r"\bbootstrap\b", r"\blodash\b", r"\bmoment(?:\.js)?\b",
    r"\baxios\b", r"\brxjs\b", r"\bredux\b", r"\bchart(?:\.js)?\b",
    r"\bswiper\b", r"\bthree(?:\.js)?\b", r"\bd3(?:\.js)?\b",
)


def classify_technology(
    name: str,
    *,
    engine: str | None = None,
    evidence_type: str | None = None,
    category_hint: str | None = None,
) -> str | None:
    cleaned = _clean(name)
    lowered = cleaned.casefold()
    if lowered == "web security (http observations)" and evidence_type == "web-security-observation":
        return "web_security"
    if lowered in _IGNORE_EXACT:
        return None
    if lowered.startswith((
        "wordpress plugin:", "wordpress theme:",
        "drupal module:", "drupal theme:",
        "joomla extension:", "joomla component:", "joomla module:", "joomla plugin:", "joomla template:",
        "silverstripe module:", "silverstripe theme:",
    )):
        return "cms_extension"
    if category_hint in ALLOWED_CATEGORIES - {"web_security"}:
        return category_hint
    mapped = _CATEGORY_MAP.get(lowered)
    if mapped:
        return mapped

    for pattern in _CMS_PATTERNS:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            return "cms"
    for pattern in _FRAMEWORK_PATTERNS:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            return "framework"
    for pattern in _LANGUAGE_PATTERNS:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            return "language"
    for pattern in _LIBRARY_PATTERNS:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            return "library"

    # Retire.js and package inventories are library-oriented, but only retain
    # sensible package names and discard generic metadata.
    if engine in {"retirejs", "syft"} and _looks_like_package(cleaned):
        return "library"
    if evidence_type in {
        "wordpress-plugin", "wordpress-theme",
        "drupal-module", "drupal-theme",
        "joomla-extension", "joomla-template",
        "silverstripe-module", "silverstripe-theme",
        "cms-extension",
    }:
        return "cms_extension"
    return None


def category_from_wappalyzer(categories: object) -> str | None:
    values: list[str] = []
    if isinstance(categories, list):
        for item in categories:
            if isinstance(item, str):
                values.append(item)
            elif isinstance(item, dict):
                name = item.get("name")
                if isinstance(name, str):
                    values.append(name)
    elif isinstance(categories, str):
        values.append(categories)
    text = " ".join(values).casefold()
    if "web server" in text or "reverse prox" in text:
        return "web_server"
    if "cdn" in text or "content delivery network" in text:
        return "cdn"
    if "analytics" in text:
        return "analytics"
    if "tag manager" in text or "tag management" in text:
        return "tag_manager"
    if "cms" in text or "content management" in text:
        return "cms"
    if "javascript framework" in text or "web framework" in text or "ui framework" in text:
        return "framework"
    if "javascript librar" in text or "web librar" in text:
        return "library"
    if "programming language" in text or "runtime" in text:
        return "language"
    return None


def clean_nuclei_name(name: str, template_id: str = "") -> str:
    value = re.sub(
        r"\s+(?:technology\s+)?(?:detect(?:ion)?|version\s+detect(?:ion)?|fingerprint(?:ing)?)\s*$",
        "",
        name,
        flags=re.IGNORECASE,
    ).strip(" -–—")
    lowered = f"{value} {template_id}".casefold()
    known = [
        "wordpress", "drupal", "joomla", "silverstripe", "react", "vue", "angular",
        "next.js", "nuxt", "django", "laravel", "spring boot", "fastapi", "flask",
        "php", "python", "java", "ruby", "node.js", "jquery", "bootstrap", "lodash",
    ]
    for item in known:
        token = item.replace(".", "")
        if item in lowered or token in lowered.replace(".", ""):
            return _display_name(item)
    return value


def display_category(category: str) -> str:
    return {
        "library": "Libraries",
        "framework": "Frameworks",
        "language": "Language / platform",
        "cms": "CMS",
        "cms_extension": "CMS extensions",
        "web_server": "Web servers / proxies",
        "cdn": "CDN",
        "analytics": "Analytics",
        "tag_manager": "Tag managers",
        "web_standard": "Web standards",
        "web_security": "Web security (observations)",
    }.get(category, category)


def detection_comment(
    *,
    engine: str,
    source: str,
    evidence_type: str,
    evidence_value: str,
    evidence_location: str | None = None,
) -> str:
    tool = {
        "httpx": "httpx",
        "whatweb": "WhatWeb",
        "wappalyzer-balanced": "Wappalyzer balanced",
        "wappalyzer-full": "Wappalyzer full",
        "retirejs": "Retire.js",
        "syft": "Syft",
        "playwright-runtime": "Playwright",
        "runtime-probes": "Playwright",
        "path-fingerprint": "path analysis",
        "nuclei": "Nuclei",
        "wpscan": "WPScan",
        "droopescan": "Droopescan",
        "ripgrep": "ripgrep",
        "ripgrep-markers": "ripgrep",
    }.get(engine, source or engine)
    method = {
        "http-header": "HTTP header",
        "web-security-observation": "observed HTTP response metadata",
        "fingerprint": "HTTP/HTML fingerprint",
        "whatweb-plugin": "plugin HTTP/HTML fingerprint",
        "wappalyzer-fingerprint": "fingerprint from HTML, headers and linked resources",
        "url-path": "characteristic URL path",
        "filecontent": "signature in JavaScript content",
        "filename": "JavaScript filename",
        "uri": "JavaScript file URL",
        "package-metadata": "manifest/lockfile or recovered sources",
        "runtime-global": "browser JavaScript global",
        "nuclei-template": "technology template",
        "cms-scanner": "specialized CMS analysis",
        "wordpress-plugin": "WordPress plugin",
        "wordpress-theme": "WordPress theme",
        "drupal-module": "Drupal module",
        "drupal-theme": "Drupal theme",
        "joomla-extension": "Joomla extension",
        "joomla-template": "Joomla template",
        "silverstripe-module": "SilverStripe module",
        "silverstripe-theme": "SilverStripe theme",
        "cms-extension": "CMS extension",
        "javascript-marker": "comment, banner or string signature in JS",
        "javascript-comment-or-marker": "comment, banner or string signature in JS",
        "javascript-runtime": "browser JavaScript global",
    }.get(evidence_type, evidence_type.replace("-", " "))
    detail = " ".join(str(evidence_value).split())[:900 if evidence_type == "web-security-observation" else 500]
    location = f"; location: {evidence_location}" if evidence_location else ""
    return f"{tool} — {method}: {detail}{location}"[:1000]


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _looks_like_package(value: str) -> bool:
    lowered = value.casefold()
    if lowered in _IGNORE_EXACT or len(value) < 2 or len(value) > 120:
        return False
    if lowered.startswith(("sha256:", "pkg:")):
        return False
    return bool(re.search(r"[a-zA-Z]", value))


def _display_name(value: str) -> str:
    return {
        "wordpress": "WordPress",
        "drupal": "Drupal",
        "joomla": "Joomla",
        "silverstripe": "SilverStripe",
        "react": "React",
        "vue": "Vue.js",
        "angular": "Angular",
        "next.js": "Next.js",
        "nuxt": "Nuxt",
        "spring boot": "Spring Boot",
        "node.js": "Node.js",
        "jquery": "jQuery",
        "bootstrap": "Bootstrap",
        "lodash": "Lodash",
    }.get(value, value.title())
