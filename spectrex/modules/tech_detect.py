from __future__ import annotations

import re

import httpx
from bs4 import BeautifulSoup

from spectrex.core.config import ScanConfig
from spectrex.core.models import TechDetectionResult
from spectrex.utils import logger

SERVER_MAP = {
    "nginx": "Nginx",
    "apache": "Apache",
    "iis": "Microsoft IIS",
    "litespeed": "LiteSpeed",
    "cloudflare": "Cloudflare",
    "openresty": "OpenResty",
    "gunicorn": "Gunicorn",
    "express": "Express.js",
    "caddy": "Caddy",
    "envoy": "Envoy",
}

CMS_SIGNATURES = [
    {"name": "WordPress", "paths": ["/wp-login.php", "/wp-admin/"], "headers": [], "meta": ["generator", "WordPress"]},
    {"name": "Drupal", "paths": ["/core/misc/drupal.js"], "headers": ["x-drupal-cache"], "meta": ["generator", "Drupal"]},
    {"name": "Joomla", "paths": ["/administrator/"], "headers": [], "meta": ["generator", "Joomla"]},
    {"name": "Shopify", "paths": [], "headers": ["x-shopid"], "meta": []},
    {"name": "Magento", "paths": ["/skin/frontend/", "/static/version"], "headers": [], "meta": []},
    {"name": "Ghost", "paths": ["/ghost/"], "headers": [], "meta": ["generator", "Ghost"]},
]

FRAMEWORK_PATTERNS = {
    "React": [r"react(?:\.min)?\.js", r"__NEXT_DATA__", r"_next/static"],
    "Angular": [r"angular(?:\.min)?\.js", r"ng-version", r"ng-app"],
    "Vue.js": [r"vue(?:\.min)?\.js", r"__VUE__", r"data-v-"],
    "jQuery": [r"jquery(?:\.min)?\.js"],
    "Bootstrap": [r"bootstrap(?:\.min)?\.(?:js|css)"],
    "Tailwind CSS": [r"tailwindcss", r"tailwind\.min\.css"],
    "Next.js": [r"_next/", r"__NEXT_DATA__"],
    "Nuxt.js": [r"_nuxt/", r"__NUXT__"],
    "Django": [r"csrfmiddlewaretoken", r"__admin_media_prefix__"],
    "Laravel": [r"laravel_session", r"XSRF-TOKEN"],
    "Ruby on Rails": [r"csrf-token", r"action_controller"],
    "ASP.NET": [r"__VIEWSTATE", r"__EVENTVALIDATION", r"asp\.net"],
    "Flask": [r"werkzeug", r"flask"],
    "Spring": [r"JSESSIONID", r"spring"],
}

CDN_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-akamai-transformed": "Akamai",
    "x-fastly-request-id": "Fastly",
    "x-cdn": "Generic CDN",
    "x-vercel-id": "Vercel",
    "x-netlify-request-id": "Netlify",
}


async def run(config: ScanConfig) -> TechDetectionResult:
    logger.module_start("Technology Detection")
    target = config.target
    url = target if target.startswith("http") else f"https://{target}"

    web_server = ""
    cms = ""
    frameworks: list[str] = []
    languages: list[str] = []
    js_libs: list[str] = []
    cdn = ""
    os_info = ""
    other: list[str] = []

    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False, follow_redirects=True,
            headers={"User-Agent": config.user_agent},
        ) as client:
            resp = await client.get(url)
            headers = dict(resp.headers)
            body = resp.text
            soup = BeautifulSoup(body, "html.parser")

            server = headers.get("server", "").lower()
            for key, name in SERVER_MAP.items():
                if key in server:
                    web_server = f"{name} ({headers.get('server', '')})"
                    break
            if not web_server and headers.get("server"):
                web_server = headers["server"]

            powered = headers.get("x-powered-by", "")
            if powered:
                languages.append(powered)
                if "php" in powered.lower():
                    languages.append("PHP")
                elif "asp.net" in powered.lower():
                    languages.append("ASP.NET")

            for hdr, cdn_name in CDN_HEADERS.items():
                if hdr in headers:
                    cdn = cdn_name
                    break

            for sig in CMS_SIGNATURES:
                if sig["meta"]:
                    gen = soup.find("meta", attrs={"name": "generator"})
                    if gen and sig["meta"][1].lower() in gen.get("content", "").lower():
                        cms = sig["name"]
                        break
                for h in sig["headers"]:
                    if h in headers:
                        cms = sig["name"]
                        break
                if cms:
                    break

            if not cms:
                for sig in CMS_SIGNATURES:
                    for path in sig["paths"]:
                        if path in body:
                            cms = sig["name"]
                            break
                    if cms:
                        break

            cookies = resp.headers.get_list("set-cookie")
            cookie_str = " ".join(cookies)
            if "laravel_session" in cookie_str:
                frameworks.append("Laravel")
                languages.append("PHP")
            if "JSESSIONID" in cookie_str:
                frameworks.append("Java/Spring")
                languages.append("Java")
            if "ASP.NET_SessionId" in cookie_str:
                frameworks.append("ASP.NET")
                languages.append("C#")
            if "connect.sid" in cookie_str:
                frameworks.append("Express.js")
                languages.append("Node.js")

            for fw, patterns in FRAMEWORK_PATTERNS.items():
                for pat in patterns:
                    if re.search(pat, body, re.IGNORECASE):
                        if fw not in frameworks:
                            frameworks.append(fw)
                        break

            if "x-aspnet-version" in headers:
                os_info = "Windows"

    except Exception as e:
        logger.error(f"Tech detection failed: {e}")

    result = TechDetectionResult(
        target=target,
        web_server=web_server,
        cms=cms,
        frameworks=frameworks,
        programming_languages=list(set(languages)),
        javascript_libraries=js_libs,
        cdn=cdn,
        os=os_info,
        other=other,
    )

    if web_server:
        logger.info(f"Web Server: {web_server}")
    if cms:
        logger.info(f"CMS: {cms}")
    if cdn:
        logger.info(f"CDN: {cdn}")
    if frameworks:
        logger.info(f"Frameworks: {', '.join(frameworks)}")
    if languages:
        logger.info(f"Languages: {', '.join(set(languages))}")
    logger.success(f"Tech detection complete for {target}")
    return result
