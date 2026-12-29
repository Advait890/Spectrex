from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

from spectrex.core.config import ScanConfig
from spectrex.core.models import VHostDiscoveryResult, VHostResult
from spectrex.utils import logger
from spectrex.utils.network import resolve_domain
from spectrex.utils.rate_limiter import RateLimiter

COMMON_VHOST_PREFIXES = [
    "admin", "api", "app", "beta", "blog", "cdn", "cms", "cpanel", "dashboard",
    "demo", "dev", "docs", "forum", "ftp", "git", "gitlab", "grafana",
    "help", "internal", "intranet", "jenkins", "jira", "lab", "legacy",
    "login", "mail", "manage", "monitor", "new", "old", "panel", "portal",
    "prod", "proxy", "qa", "remote", "secure", "shop", "sso", "stage",
    "staging", "static", "status", "store", "support", "test", "testing",
    "tools", "vpn", "web", "webmail", "wiki", "www", "www2",
]


async def run(config: ScanConfig) -> VHostDiscoveryResult:
    logger.module_start("Virtual Host Discovery")
    target = config.target
    ips = resolve_domain(target)
    ip = ips[0] if ips else target

    logger.info(f"Target IP: {ip}")
    logger.info(f"Getting baseline response...")

    baseline = await _get_response(ip, target, config)
    baseline_len = baseline.get("length", 0)
    baseline_code = baseline.get("code", 0)
    logger.info(f"Baseline: status={baseline_code}, length={baseline_len}")

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    found: list[VHostResult] = []

    hostnames = [f"{prefix}.{target}" for prefix in COMMON_VHOST_PREFIXES]

    async def _check(hostname: str):
        async with sem:
            await limiter.acquire()
            resp = await _get_response(ip, hostname, config)
            code = resp.get("code", 0)
            length = resp.get("length", 0)
            title = resp.get("title", "")

            if code == 0:
                return

            differs = (
                code != baseline_code
                or abs(length - baseline_len) > 100
            )

            if differs and code not in (0, 400):
                vhost = VHostResult(
                    hostname=hostname,
                    status_code=code,
                    content_length=length,
                    title=title,
                    differs_from_default=True,
                )
                found.append(vhost)
                logger.console.print(
                    f"  [success][+][/success] {hostname} -> "
                    f"[cyan]{code}[/cyan] ({length} bytes) "
                    f"[dim]{title}[/dim]"
                )

    logger.info(f"Testing {len(hostnames)} virtual hostnames...")
    await asyncio.gather(*[_check(h) for h in hostnames], return_exceptions=True)

    found.sort(key=lambda v: v.hostname)
    result = VHostDiscoveryResult(
        target=target,
        ip_address=ip,
        total_found=len(found),
        vhosts=found,
    )
    logger.success(f"Found {len(found)} unique virtual hosts on {ip}")
    return result


async def _get_response(ip: str, hostname: str, config: ScanConfig) -> dict:
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(
                timeout=config.timeout,
                verify=False,
                follow_redirects=True,
            ) as client:
                resp = await client.get(
                    f"{scheme}://{ip}",
                    headers={
                        "Host": hostname,
                        "User-Agent": config.user_agent,
                    },
                )
                title = ""
                try:
                    soup = BeautifulSoup(resp.text[:5000], "html.parser")
                    if soup.title and soup.title.string:
                        title = soup.title.string.strip()[:80]
                except Exception:
                    pass

                return {
                    "code": resp.status_code,
                    "length": len(resp.content),
                    "title": title,
                }
        except Exception:
            continue
    return {"code": 0, "length": 0, "title": ""}
