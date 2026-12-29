from __future__ import annotations

import asyncio

import dns.asyncresolver
import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import SubdomainTakeoverResult, TakeoverCandidate
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

FINGERPRINTS = [
    {
        "service": "GitHub Pages",
        "cnames": [".github.io"],
        "response_fingerprints": [
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        "nxdomain": False,
    },
    {
        "service": "Amazon S3",
        "cnames": [".s3.amazonaws.com", ".s3-website"],
        "response_fingerprints": ["NoSuchBucket", "The specified bucket does not exist"],
        "nxdomain": True,
    },
    {
        "service": "Amazon CloudFront",
        "cnames": [".cloudfront.net"],
        "response_fingerprints": ["Bad request", "ERROR: The request could not be satisfied"],
        "nxdomain": False,
    },
    {
        "service": "Microsoft Azure",
        "cnames": [".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com",
                   ".trafficmanager.net", ".blob.core.windows.net", ".azure-api.net",
                   ".azurehdinsight.net", ".azureedge.net", ".azurecontainer.io",
                   ".database.windows.net", ".azuredatalakestore.net"],
        "response_fingerprints": [],
        "nxdomain": True,
    },
    {
        "service": "Heroku",
        "cnames": [".herokuapp.com", ".herokussl.com"],
        "response_fingerprints": [
            "No such app", "no-hierarchical-segment",
            "herokucdn.com/error-pages/no-such-app",
        ],
        "nxdomain": True,
    },
    {
        "service": "Shopify",
        "cnames": [".myshopify.com"],
        "response_fingerprints": ["Sorry, this shop is currently unavailable", "Only one step left!"],
        "nxdomain": False,
    },
    {
        "service": "Tumblr",
        "cnames": [".tumblr.com"],
        "response_fingerprints": [
            "Whatever you were looking for doesn't currently exist at this address",
            "There's nothing here.",
        ],
        "nxdomain": False,
    },
    {
        "service": "WordPress.com",
        "cnames": [".wordpress.com"],
        "response_fingerprints": ["Do you want to register"],
        "nxdomain": False,
    },
    {
        "service": "Pantheon",
        "cnames": [".pantheonsite.io"],
        "response_fingerprints": ["404 error unknown site", "The gods are wise"],
        "nxdomain": False,
    },
    {
        "service": "Fastly",
        "cnames": [".fastly.net", ".fastlylb.net"],
        "response_fingerprints": ["Fastly error: unknown domain"],
        "nxdomain": False,
    },
    {
        "service": "Fly.io",
        "cnames": [".fly.dev"],
        "response_fingerprints": [],
        "nxdomain": True,
    },
    {
        "service": "Surge.sh",
        "cnames": [".surge.sh"],
        "response_fingerprints": ["project not found"],
        "nxdomain": False,
    },
    {
        "service": "Unbounce",
        "cnames": [".unbounce.com", "unbouncepages.com"],
        "response_fingerprints": ["The requested URL was not found on this server"],
        "nxdomain": False,
    },
    {
        "service": "HubSpot",
        "cnames": [".hubspot.net", ".hs-sites.com"],
        "response_fingerprints": ["This page isn't available"],
        "nxdomain": False,
    },
    {
        "service": "Ghost",
        "cnames": [".ghost.io"],
        "response_fingerprints": ["The thing you were looking for is no longer here"],
        "nxdomain": False,
    },
    {
        "service": "Netlify",
        "cnames": [".netlify.app", ".netlify.com"],
        "response_fingerprints": ["Not Found - Request ID"],
        "nxdomain": False,
    },
    {
        "service": "Vercel",
        "cnames": [".vercel.app", ".now.sh"],
        "response_fingerprints": [],
        "nxdomain": True,
    },
    {
        "service": "Bitbucket",
        "cnames": [".bitbucket.io"],
        "response_fingerprints": ["Repository not found"],
        "nxdomain": False,
    },
    {
        "service": "Zendesk",
        "cnames": [".zendesk.com"],
        "response_fingerprints": ["Help Center Closed"],
        "nxdomain": False,
    },
    {
        "service": "Cargo Collective",
        "cnames": [".cargocollective.com"],
        "response_fingerprints": ["404 Not Found"],
        "nxdomain": False,
    },
    {
        "service": "Tilda",
        "cnames": [".tilda.ws"],
        "response_fingerprints": ["Please renew your subscription"],
        "nxdomain": False,
    },
    {
        "service": "Agile CRM",
        "cnames": [".agilecrm.com"],
        "response_fingerprints": ["Sorry, this page is no longer available"],
        "nxdomain": False,
    },
    {
        "service": "ReadMe.io",
        "cnames": [".readme.io"],
        "response_fingerprints": ["Project doesnt exist"],
        "nxdomain": False,
    },
]


async def run(
    config: ScanConfig, subdomains: list[str] | None = None
) -> SubdomainTakeoverResult:
    logger.module_start("Subdomain Takeover Detection")
    target = config.target

    if not subdomains:
        subdomains = [target]

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    vulnerable: list[TakeoverCandidate] = []
    potentially_vulnerable: list[TakeoverCandidate] = []

    async def _check(subdomain: str):
        async with sem:
            await limiter.acquire()
            candidate = await _check_takeover(subdomain, config)
            if candidate:
                if candidate.vulnerable:
                    vulnerable.append(candidate)
                    logger.console.print(
                        f"  [error][VULNERABLE][/error] {subdomain} -> "
                        f"{candidate.cname} ({candidate.service})"
                    )
                else:
                    potentially_vulnerable.append(candidate)
                    logger.console.print(
                        f"  [warning][POTENTIAL][/warning] {subdomain} -> "
                        f"{candidate.cname} ({candidate.service})"
                    )

    logger.info(f"Checking {len(subdomains)} subdomains for takeover...")
    await asyncio.gather(*[_check(s) for s in subdomains], return_exceptions=True)

    result = SubdomainTakeoverResult(
        target=target,
        total_checked=len(subdomains),
        vulnerable=vulnerable,
        potentially_vulnerable=potentially_vulnerable,
    )

    if vulnerable:
        logger.error(f"Found {len(vulnerable)} VULNERABLE subdomains!")
    if potentially_vulnerable:
        logger.warning(f"Found {len(potentially_vulnerable)} potentially vulnerable subdomains")
    if not vulnerable and not potentially_vulnerable:
        logger.success("No subdomain takeover vulnerabilities found")
    logger.success(f"Takeover check complete ({len(subdomains)} checked)")
    return result


async def _check_takeover(subdomain: str, config: ScanConfig) -> TakeoverCandidate | None:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = config.timeout

    cname_target = ""
    try:
        answers = await resolver.resolve(subdomain, "CNAME")
        cname_target = str(list(answers)[0].target).rstrip(".")
    except dns.asyncresolver.NoAnswer:
        return None
    except dns.asyncresolver.NXDOMAIN:
        return TakeoverCandidate(
            subdomain=subdomain,
            status="NXDOMAIN",
            evidence="Domain does not exist - check if CNAME was recently removed",
        )
    except Exception:
        return None

    if not cname_target:
        return None

    for fp in FINGERPRINTS:
        cname_match = any(pat in cname_target.lower() for pat in fp["cnames"])
        if not cname_match:
            continue

        is_nxdomain = False
        try:
            await resolver.resolve(cname_target, "A")
        except dns.asyncresolver.NXDOMAIN:
            is_nxdomain = True
        except Exception:
            pass

        if fp["nxdomain"] and is_nxdomain:
            return TakeoverCandidate(
                subdomain=subdomain,
                cname=cname_target,
                service=fp["service"],
                vulnerable=True,
                status="NXDOMAIN on CNAME target",
                evidence=f"CNAME {cname_target} does not resolve - service likely unclaimed",
            )

        if fp["response_fingerprints"]:
            body = await _fetch_body(subdomain, config)
            for fingerprint in fp["response_fingerprints"]:
                if fingerprint.lower() in body.lower():
                    return TakeoverCandidate(
                        subdomain=subdomain,
                        cname=cname_target,
                        service=fp["service"],
                        vulnerable=True,
                        status="Fingerprint matched",
                        evidence=f"Response contains: '{fingerprint}'",
                    )

        return TakeoverCandidate(
            subdomain=subdomain,
            cname=cname_target,
            service=fp["service"],
            vulnerable=False,
            status="CNAME points to known service",
            evidence=f"CNAME points to {cname_target} but no takeover fingerprint found",
        )

    return None


async def _fetch_body(host: str, config: ScanConfig) -> str:
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(
                timeout=config.timeout, verify=False, follow_redirects=True,
                headers={"User-Agent": config.user_agent},
            ) as client:
                resp = await client.get(f"{scheme}://{host}")
                return resp.text
        except Exception:
            continue
    return ""
