from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from spectrex.core.config import ScanConfig
from spectrex.core.models import CrawlPageResult, CrawlScanResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


async def run(config: ScanConfig) -> CrawlScanResult:
    logger.module_start("Web Crawler")
    target = config.target
    base_url = target if target.startswith("http") else f"https://{target}"
    parsed_base = urlparse(base_url)
    base_domain = parsed_base.netloc

    visited: set[str] = set()
    queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
    await queue.put((base_url, 0))

    pages: list[CrawlPageResult] = []
    all_internal: set[str] = set()
    all_external: set[str] = set()
    all_emails: set[str] = set()
    all_js: set[str] = set()
    all_forms: list[dict] = []

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)

    if config.respect_robots:
        await _check_robots(base_url, config)

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(config.timeout),
        follow_redirects=True,
        verify=False,
        headers={"User-Agent": config.user_agent},
    ) as client:
        while not queue.empty() and len(visited) < config.max_pages:
            url, depth = await queue.get()
            if url in visited or depth > config.crawl_depth:
                continue
            visited.add(url)

            async with sem:
                await limiter.acquire()
                page = await _crawl_page(client, url, base_domain)
                if page:
                    pages.append(page)
                    all_internal.update(page.internal_links)
                    all_external.update(page.external_links)
                    all_emails.update(page.emails)
                    all_js.update(page.js_files)
                    all_forms.extend(page.forms)

                    for link in page.internal_links:
                        if link not in visited:
                            await queue.put((link, depth + 1))

                    if len(visited) % 10 == 0:
                        logger.info(f"Crawled {len(visited)} pages...")

    result = CrawlScanResult(
        target=target,
        total_pages=len(pages),
        pages=pages,
        all_internal_links=sorted(all_internal),
        all_external_links=sorted(all_external),
        all_emails=sorted(all_emails),
        all_js_files=sorted(all_js),
        all_forms=all_forms,
    )
    logger.success(
        f"Crawled {result.total_pages} pages, "
        f"found {len(all_internal)} internal links, "
        f"{len(all_external)} external links, "
        f"{len(all_js)} JS files, "
        f"{len(all_emails)} emails"
    )
    return result


async def _crawl_page(
    client: httpx.AsyncClient, url: str, base_domain: str
) -> CrawlPageResult | None:
    try:
        resp = await client.get(url)
        content_type = resp.headers.get("content-type", "")
        if "text/html" not in content_type:
            return None

        soup = BeautifulSoup(resp.text, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else ""

        internal_links: list[str] = []
        external_links: list[str] = []
        js_files: list[str] = []

        for tag in soup.find_all("a", href=True):
            href = urljoin(url, tag["href"])
            parsed = urlparse(href)
            if parsed.scheme not in ("http", "https"):
                continue
            if parsed.netloc == base_domain or parsed.netloc.endswith(f".{base_domain}"):
                internal_links.append(href.split("#")[0].split("?")[0])
            else:
                external_links.append(href)

        for tag in soup.find_all("script", src=True):
            js_url = urljoin(url, tag["src"])
            js_files.append(js_url)

        forms = []
        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action", ""))
            method = form.get("method", "GET").upper()
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                inputs.append({
                    "name": inp.get("name", ""),
                    "type": inp.get("type", "text"),
                    "value": inp.get("value", ""),
                })
            forms.append({"action": action, "method": method, "inputs": inputs})

        emails = EMAIL_RE.findall(resp.text)
        comments = [m.group(1).strip() for m in COMMENT_RE.finditer(resp.text)]

        return CrawlPageResult(
            url=url,
            status_code=resp.status_code,
            title=title,
            internal_links=list(set(internal_links)),
            external_links=list(set(external_links)),
            forms=forms,
            emails=list(set(emails)),
            js_files=list(set(js_files)),
            comments=comments[:50],
        )
    except Exception as e:
        logger.warning(f"Failed to crawl {url}: {e}")
        return None


async def _check_robots(base_url: str, config: ScanConfig):
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False
        ) as client:
            resp = await client.get(f"{base_url}/robots.txt")
            if resp.status_code == 200:
                logger.info("robots.txt found")
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            logger.info(f"  Disallowed: {path}")
    except Exception:
        pass
