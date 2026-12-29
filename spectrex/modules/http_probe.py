from __future__ import annotations

import asyncio
import time

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import HttpProbeResult, HttpProbeScanResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter


async def run(config: ScanConfig, urls: list[str] | None = None) -> HttpProbeScanResult:
    logger.module_start("HTTP Status Prober")
    target = config.target

    if not urls:
        urls = [
            f"http://{target}",
            f"https://{target}",
        ]

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    results: list[HttpProbeResult] = []

    async def _probe(url: str):
        async with sem:
            await limiter.acquire()
            result = await _probe_url(url, config)
            results.append(result)
            status = result.status_code
            icon = "[success][+][/success]" if 200 <= status < 400 else "[warning][!][/warning]"
            if status > 0:
                logger.console.print(
                    f"  {icon} {url} → {status} ({result.response_time_ms:.0f}ms) "
                    f"[dim]{result.server}[/dim]"
                )

    await asyncio.gather(*[_probe(u) for u in urls], return_exceptions=True)

    scan_result = HttpProbeScanResult(
        target=target,
        total_probed=len(results),
        results=sorted(results, key=lambda r: r.status_code),
    )
    alive = sum(1 for r in results if r.status_code > 0)
    logger.success(f"Probed {len(results)} URLs, {alive} alive")
    return scan_result


async def _probe_url(url: str, config: ScanConfig) -> HttpProbeResult:
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(config.timeout),
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": config.user_agent},
        ) as client:
            redirect_chain: list[str] = []
            current_url = url
            final_resp = None

            for _ in range(10):
                resp = await client.get(current_url)
                final_resp = resp
                if resp.is_redirect:
                    location = resp.headers.get("location", "")
                    redirect_chain.append(f"{resp.status_code} → {location}")
                    if location.startswith("/"):
                        from urllib.parse import urljoin
                        location = urljoin(current_url, location)
                    current_url = location
                else:
                    break

            elapsed = (time.monotonic() - start) * 1000
            server = final_resp.headers.get("server", "")
            powered = final_resp.headers.get("x-powered-by", "")
            techs = []
            if powered:
                techs.append(powered)

            return HttpProbeResult(
                url=url,
                status_code=final_resp.status_code,
                redirect_chain=redirect_chain,
                content_length=len(final_resp.content),
                response_time_ms=round(elapsed, 2),
                server=server,
                technologies=techs,
            )
    except Exception as e:
        elapsed = (time.monotonic() - start) * 1000
        return HttpProbeResult(
            url=url,
            status_code=0,
            response_time_ms=round(elapsed, 2),
            error=str(e),
        )
