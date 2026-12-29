from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import FuzzResult, FuzzScanResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

WORDLIST = Path(__file__).parent.parent / "wordlists" / "directories.txt"

EXTENSIONS = ["", ".php", ".html", ".asp", ".aspx", ".jsp", ".json", ".xml",
              ".txt", ".bak", ".old", ".conf", ".cfg", ".yml", ".yaml",
              ".env", ".log", ".sql", ".zip", ".tar.gz"]

IGNORE_CODES = {404, 400, 405, 501, 502, 503}


async def run(
    config: ScanConfig, wordlist_path: str | None = None, extensions: list[str] | None = None
) -> FuzzScanResult:
    logger.module_start("Directory & Path Fuzzer")
    target = config.target
    base_url = target if target.startswith("http") else f"https://{target}"
    base_url = base_url.rstrip("/")

    wl_path = Path(wordlist_path) if wordlist_path else WORDLIST
    if not wl_path.exists():
        logger.error(f"Wordlist not found: {wl_path}")
        return FuzzScanResult(target=target)

    words = [w.strip() for w in wl_path.read_text().splitlines() if w.strip() and not w.startswith("#")]
    exts = extensions if extensions else [""]

    baseline_code, baseline_len = await _get_baseline(base_url, config)
    logger.info(f"Baseline 404: status={baseline_code}, length={baseline_len}")

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    results: list[FuzzResult] = []
    directories: list[FuzzResult] = []
    files: list[FuzzResult] = []

    total_requests = len(words) * len(exts)
    logger.info(f"Fuzzing {total_requests} paths ({len(words)} words x {len(exts)} extensions)...")

    counter = {"done": 0}

    async def _fuzz(word: str, ext: str):
        async with sem:
            await limiter.acquire()
            path = f"/{word}{ext}"
            url = f"{base_url}{path}"
            start = time.monotonic()
            try:
                async with httpx.AsyncClient(
                    timeout=config.timeout, verify=False,
                    follow_redirects=False,
                    headers={"User-Agent": config.user_agent},
                ) as client:
                    resp = await client.get(url)
                    elapsed = (time.monotonic() - start) * 1000

                    if resp.status_code in IGNORE_CODES:
                        return
                    if resp.status_code == baseline_code and abs(len(resp.content) - baseline_len) < 50:
                        return

                    redirect_url = ""
                    if resp.is_redirect:
                        redirect_url = resp.headers.get("location", "")

                    result = FuzzResult(
                        url=path,
                        status_code=resp.status_code,
                        content_length=len(resp.content),
                        redirect_url=redirect_url,
                        response_time_ms=round(elapsed, 2),
                    )
                    results.append(result)

                    if ext:
                        files.append(result)
                    else:
                        directories.append(result)

                    color = "green" if 200 <= resp.status_code < 300 else "yellow" if resp.status_code < 400 else "red"
                    logger.console.print(
                        f"  [{color}][{resp.status_code}][/{color}] {path} "
                        f"[dim]({len(resp.content)} bytes, {elapsed:.0f}ms)"
                        f"{' -> ' + redirect_url if redirect_url else ''}[/dim]"
                    )
            except Exception:
                pass

            counter["done"] += 1
            if counter["done"] % 500 == 0:
                logger.info(f"Progress: {counter['done']}/{total_requests}")

    tasks = [_fuzz(word, ext) for word in words for ext in exts]
    await asyncio.gather(*tasks, return_exceptions=True)

    results.sort(key=lambda r: r.status_code)
    scan_result = FuzzScanResult(
        target=target,
        total_found=len(results),
        results=results,
        wordlist_size=len(words),
        directories=directories,
        files=files,
    )
    logger.success(f"Fuzzing complete: found {len(results)} paths ({len(directories)} dirs, {len(files)} files)")
    return scan_result


async def _get_baseline(base_url: str, config: ScanConfig) -> tuple[int, int]:
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False,
            headers={"User-Agent": config.user_agent},
        ) as client:
            resp = await client.get(f"{base_url}/th1s_p4th_sh0uld_n0t_3x1st_spectrex_404")
            return resp.status_code, len(resp.content)
    except Exception:
        return 404, 0
