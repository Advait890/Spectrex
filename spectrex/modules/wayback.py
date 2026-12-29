from __future__ import annotations

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import WaybackResult, WaybackURL
from spectrex.utils import logger

INTERESTING_EXTENSIONS = {
    ".sql", ".bak", ".old", ".backup", ".conf", ".config", ".env",
    ".log", ".xml", ".json", ".yml", ".yaml", ".ini", ".cfg",
    ".txt", ".csv", ".db", ".sqlite", ".dump", ".tar", ".gz", ".zip",
    ".rar", ".7z", ".swp", ".swo", ".orig", ".save", ".bkp",
    ".php~", ".asp~", ".aspx~", ".jsp~",
    ".git", ".svn", ".htaccess", ".htpasswd", ".DS_Store",
    ".key", ".pem", ".crt", ".csr",
}

INTERESTING_PATHS = {
    "/admin", "/administrator", "/login", "/wp-admin", "/phpmyadmin",
    "/cpanel", "/config", "/backup", "/debug", "/test", "/temp", "/tmp",
    "/api", "/graphql", "/swagger", "/docs", "/status", "/health",
    "/env", "/.env", "/.git", "/robots.txt", "/sitemap.xml",
    "/server-status", "/server-info",
}


async def run(config: ScanConfig) -> WaybackResult:
    logger.module_start("Wayback Machine Discovery")
    target = config.target

    urls: list[WaybackURL] = []
    interesting: list[WaybackURL] = []

    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            logger.info(f"Querying Wayback Machine CDX API for {target}...")
            resp = await client.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{target}/*",
                    "output": "json",
                    "fl": "original,timestamp,statuscode,mimetype",
                    "collapse": "urlkey",
                    "limit": "5000",
                },
            )
            if resp.status_code != 200:
                logger.warning(f"Wayback API returned {resp.status_code}")
                return WaybackResult(target=target)

            data = resp.json()
            if len(data) <= 1:
                logger.info("No historical URLs found")
                return WaybackResult(target=target)

            for row in data[1:]:
                original, timestamp, status, mime = row
                entry = WaybackURL(
                    url=original,
                    timestamp=timestamp,
                    status_code=status,
                    mime_type=mime,
                )
                urls.append(entry)

                lower = original.lower()
                is_interesting = False
                for ext in INTERESTING_EXTENSIONS:
                    if lower.endswith(ext):
                        is_interesting = True
                        break
                if not is_interesting:
                    for path in INTERESTING_PATHS:
                        if path in lower:
                            is_interesting = True
                            break
                if is_interesting:
                    interesting.append(entry)

    except Exception as e:
        logger.error(f"Wayback Machine query failed: {e}")

    result = WaybackResult(
        target=target,
        total_urls=len(urls),
        urls=urls[:500],
        interesting_files=interesting,
    )

    logger.info(f"Found {len(urls)} historical URLs")
    if interesting:
        logger.warning(f"Found {len(interesting)} interesting files/paths:")
        for f in interesting[:20]:
            logger.console.print(f"  [yellow]→[/yellow] {f.url}")
    logger.success(f"Wayback discovery complete for {target}")
    return result
