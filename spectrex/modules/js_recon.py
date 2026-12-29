from __future__ import annotations

import asyncio
import re

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import JSEndpoint, JSReconResult, JSSecret
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

SECRET_PATTERNS = [
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}"),
    ("AWS Secret Key", r"(?:aws_secret_access_key|secret_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("Google OAuth", r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"),
    ("GitHub Token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),
    ("Slack Token", r"xox[boaprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+"),
    ("Firebase", r"[a-z0-9-]+\.firebaseio\.com"),
    ("JWT", r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("Private Key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("Heroku API Key", r"[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"),
    ("Generic API Key", r"(?:api[_-]?key|apikey|api_secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?"),
    ("Generic Secret", r"(?:secret|password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"),
    ("Bearer Token", r"[Bb]earer\s+[A-Za-z0-9\-._~+/]+=*"),
    ("Mailgun API Key", r"key-[0-9a-zA-Z]{32}"),
    ("Twilio", r"SK[0-9a-fA-F]{32}"),
    ("Stripe Key", r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}"),
    ("Square OAuth", r"sq0csp-[0-9A-Za-z\-_]{43}"),
    ("SendGrid", r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}"),
]

ENDPOINT_PATTERNS = [
    r'["\'](/api/[a-zA-Z0-9_/\-{}]+)["\']',
    r'["\'](/v[0-9]+/[a-zA-Z0-9_/\-{}]+)["\']',
    r'["\'](/graphql)["\']',
    r'["\'](/rest/[a-zA-Z0-9_/\-{}]+)["\']',
    r'(?:fetch|axios|XMLHttpRequest|\.ajax|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*["\']([^"\']+)["\']',
    r'(?:url|endpoint|baseURL|base_url|apiUrl)\s*[:=]\s*["\']([^"\']+)["\']',
]

DOMAIN_RE = re.compile(
    r'(?:https?:)?//([a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})'
)
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)')

VULNERABLE_LIBS = {
    "jquery": {"pattern": r'jQuery\s+v?(\d+\.\d+\.\d+)', "below": "3.5.0"},
    "angular": {"pattern": r'angular(?:\.min)?\.js\s+v?(\d+\.\d+\.\d+)', "below": "1.8.0"},
    "lodash": {"pattern": r'lodash\s+(\d+\.\d+\.\d+)', "below": "4.17.21"},
    "bootstrap": {"pattern": r'Bootstrap\s+v?(\d+\.\d+\.\d+)', "below": "5.0.0"},
    "moment": {"pattern": r'moment(?:\.min)?\.js\s+(\d+\.\d+\.\d+)', "below": "2.29.4"},
}


async def run(
    config: ScanConfig, js_urls: list[str] | None = None
) -> JSReconResult:
    logger.module_start("JavaScript Recon")
    target = config.target

    if not js_urls:
        js_urls = []

    all_secrets: list[JSSecret] = []
    all_endpoints: list[JSEndpoint] = []
    all_domains: set[str] = set()
    all_ips: set[str] = set()
    all_sourcemaps: list[str] = []
    all_vuln_libs: list[dict] = []

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)

    async def _analyze_js(url: str):
        async with sem:
            await limiter.acquire()
            try:
                async with httpx.AsyncClient(
                    timeout=config.timeout, verify=False,
                    headers={"User-Agent": config.user_agent},
                ) as client:
                    resp = await client.get(url)
                    if resp.status_code != 200:
                        return
                    content = resp.text

                    for name, pattern in SECRET_PATTERNS:
                        for match in re.finditer(pattern, content):
                            value = match.group(0)[:100]
                            line = content[:match.start()].count("\n") + 1
                            all_secrets.append(JSSecret(
                                type=name, value=value, file=url, line=line,
                            ))

                    for pattern in ENDPOINT_PATTERNS:
                        for match in re.finditer(pattern, content):
                            ep = match.group(1) if match.lastindex else match.group(0)
                            all_endpoints.append(JSEndpoint(
                                url=ep, file=url,
                            ))

                    for match in DOMAIN_RE.finditer(content):
                        all_domains.add(match.group(1))

                    for match in IP_RE.finditer(content):
                        ip = match.group(0)
                        parts = ip.split(".")
                        if all(0 <= int(p) <= 255 for p in parts):
                            if ip not in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                                all_ips.add(ip)

                    for match in SOURCEMAP_RE.finditer(content):
                        all_sourcemaps.append(match.group(1))

                    for lib, info in VULNERABLE_LIBS.items():
                        m = re.search(info["pattern"], content)
                        if m:
                            version = m.group(1)
                            if _version_below(version, info["below"]):
                                all_vuln_libs.append({
                                    "library": lib,
                                    "version": version,
                                    "vulnerable_below": info["below"],
                                    "file": url,
                                })

            except Exception as e:
                logger.warning(f"Failed to analyze {url}: {e}")

    if js_urls:
        logger.info(f"Analyzing {len(js_urls)} JavaScript files...")
        await asyncio.gather(*[_analyze_js(u) for u in js_urls], return_exceptions=True)

    unique_endpoints = list({e.url: e for e in all_endpoints}.values())

    result = JSReconResult(
        target=target,
        total_files=len(js_urls),
        secrets=all_secrets,
        endpoints=unique_endpoints,
        domains=sorted(all_domains),
        ip_addresses=sorted(all_ips),
        source_maps=all_sourcemaps,
        vulnerable_libraries=all_vuln_libs,
    )

    if all_secrets:
        logger.warning(f"Found {len(all_secrets)} potential secrets!")
    logger.info(f"Found {len(unique_endpoints)} API endpoints")
    logger.info(f"Found {len(all_domains)} domains, {len(all_ips)} IPs")
    if all_vuln_libs:
        logger.warning(f"Found {len(all_vuln_libs)} vulnerable libraries!")
    logger.success(f"JS recon complete on {len(js_urls)} files")
    return result


def _version_below(current: str, threshold: str) -> bool:
    try:
        cur = tuple(int(x) for x in current.split("."))
        thr = tuple(int(x) for x in threshold.split("."))
        return cur < thr
    except ValueError:
        return False
