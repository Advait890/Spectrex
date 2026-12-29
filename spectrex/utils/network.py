import asyncio
import socket

import httpx


def resolve_domain(domain: str) -> list[str]:
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return list({r[4][0] for r in results})
    except socket.gaierror:
        return []


def get_http_client(config=None, follow_redirects: bool = True) -> httpx.AsyncClient:
    timeout = config.timeout if config else 10
    user_agent = config.user_agent if config else "Spectrex/1.0"
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=follow_redirects,
        verify=False,
        headers={"User-Agent": user_agent},
        http2=True,
    )


async def fetch_url(url: str, config=None) -> httpx.Response | None:
    async with get_http_client(config) as client:
        try:
            return await client.get(url)
        except (httpx.RequestError, httpx.HTTPStatusError):
            return None
