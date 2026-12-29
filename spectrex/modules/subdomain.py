from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import dns.asyncresolver
import dns.query
import dns.zone
import dns.resolver
import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import SubdomainResult, SubdomainScanResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

WORDLIST = Path(__file__).parent.parent / "wordlists" / "subdomains.txt"
_RESOLVE_SEM = asyncio.Semaphore(50)


async def run(config: ScanConfig) -> SubdomainScanResult:
    logger.module_start("Subdomain Enumeration")
    target = config.target
    found: dict[str, SubdomainResult] = {}
    limiter = RateLimiter(config.rate_limit)

    crt_task = _crt_sh(target, found, limiter)
    brute_task = _dns_bruteforce(target, found, config, limiter)
    zt_task = _zone_transfer(target, found)
    sf_task = _subfinder(target, found)

    await asyncio.gather(crt_task, brute_task, zt_task, sf_task, return_exceptions=True)

    result = SubdomainScanResult(
        target=target,
        total_found=len(found),
        subdomains=list(found.values()),
    )
    logger.success(f"Found {result.total_found} unique subdomains for {target}")
    return result


async def _crt_sh(target: str, found: dict, limiter: RateLimiter):
    logger.info(f"Querying crt.sh for {target}...")
    await limiter.acquire()
    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            resp = await client.get(
                f"https://crt.sh/?q=%.{target}&output=json"
            )
            if resp.status_code != 200:
                logger.warning("crt.sh returned non-200 response")
                return
            entries = resp.json()
            candidates: list[str] = []
            for entry in entries:
                name = entry.get("name_value", "").strip().lower()
                for sub in name.split("\n"):
                    sub = sub.strip().lstrip("*.")
                    if (sub.endswith(f".{target}") or sub == target) and sub not in found:
                        candidates.append(sub)
            candidates = list(dict.fromkeys(candidates))
            await _resolve_batch(candidates, found, "crt.sh")
        logger.info(f"crt.sh: contributed to {len(found)} total entries")
    except Exception as e:
        logger.warning(f"crt.sh query failed: {e}")


async def _dns_bruteforce(
    target: str, found: dict, config: ScanConfig, limiter: RateLimiter
):
    logger.info(f"DNS brute-force with wordlist...")
    if not WORDLIST.exists():
        logger.warning("Wordlist not found, skipping brute-force")
        return

    words = WORDLIST.read_text().strip().splitlines()
    sem = asyncio.Semaphore(config.threads)

    async def _check(word: str):
        async with sem:
            await limiter.acquire()
            fqdn = f"{word.strip()}.{target}"
            ips = await _resolve(fqdn)
            if ips and fqdn not in found:
                found[fqdn] = SubdomainResult(
                    subdomain=fqdn, ip_addresses=ips, source="brute-force"
                )

    await asyncio.gather(*[_check(w) for w in words], return_exceptions=True)
    logger.info(f"Brute-force complete")


async def _zone_transfer(target: str, found: dict):
    logger.info(f"Attempting zone transfer for {target}...")
    try:
        ns_records = dns.resolver.resolve(target, "NS")
        for ns in ns_records:
            ns_host = str(ns.target).rstrip(".")
            try:
                zone = dns.zone.from_xfr(
                    dns.query.xfr(ns_host, target, lifetime=10)
                )
                names = []
                for name, _node in zone.nodes.items():
                    fqdn = f"{name}.{target}".rstrip(".")
                    if fqdn not in found:
                        names.append(fqdn)
                await _resolve_batch(names, found, "zone-transfer")
                logger.success(f"Zone transfer successful from {ns_host}!")
                return
            except Exception:
                continue
        logger.info("Zone transfer not allowed (expected)")
    except Exception as e:
        logger.info(f"Zone transfer check: {e}")


async def _subfinder(target: str, found: dict):
    sf_bin = shutil.which("subfinder")
    if not sf_bin:
        logger.warning("subfinder not found in PATH, skipping")
        return
    logger.info(f"Running subfinder for {target}...")
    try:
        proc = await asyncio.create_subprocess_exec(
            sf_bin, "-d", target, "-silent",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
        lines = stdout.decode(errors="replace").strip().splitlines()
        candidates = [
            line.strip().lower() for line in lines
            if line.strip() and line.strip().lower() not in found
        ]
        candidates = list(dict.fromkeys(candidates))
        before = len(found)
        await _resolve_batch(candidates, found, "subfinder")
        logger.success(f"subfinder: found {len(found) - before} new subdomains")
    except asyncio.TimeoutError:
        logger.warning("subfinder timed out after 120s")
    except Exception as e:
        logger.warning(f"subfinder failed: {e}")


async def _resolve_batch(domains: list[str], found: dict, source: str):
    async def _do(domain: str):
        async with _RESOLVE_SEM:
            if domain in found:
                return
            ips = await _resolve(domain)
            if domain not in found:
                found[domain] = SubdomainResult(
                    subdomain=domain, ip_addresses=ips, source=source
                )
    await asyncio.gather(*[_do(d) for d in domains], return_exceptions=True)


async def _resolve(domain: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 3
    ips = []
    for rdtype in ("A", "AAAA"):
        try:
            answers = await resolver.resolve(domain, rdtype)
            ips.extend(str(r) for r in answers)
        except Exception:
            pass
    return ips
