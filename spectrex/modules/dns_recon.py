from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.resolver
import dns.query
import dns.zone

from spectrex.core.config import ScanConfig
from spectrex.core.models import DNSRecord, DNSReconResult
from spectrex.utils import logger

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV"]


async def run(config: ScanConfig) -> DNSReconResult:
    logger.module_start("DNS Reconnaissance")
    target = config.target
    records: list[DNSRecord] = []
    nameservers: list[str] = []
    mx_records: list[str] = []
    spf = ""
    dmarc = ""
    misconfigs: list[str] = []

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = config.timeout

    for rtype in RECORD_TYPES:
        try:
            answers = await resolver.resolve(target, rtype)
            for rdata in answers:
                value = str(rdata).rstrip(".")
                records.append(DNSRecord(
                    record_type=rtype,
                    name=target,
                    value=value,
                    ttl=answers.rrset.ttl,
                ))
                if rtype == "NS":
                    nameservers.append(value)
                elif rtype == "MX":
                    mx_records.append(value)
                elif rtype == "TXT":
                    if "v=spf1" in value:
                        spf = value
                    if value.startswith("v=DMARC1"):
                        dmarc = value
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.asyncresolver.NoAnswer):
            pass
        except Exception:
            pass

    if not dmarc:
        try:
            answers = await resolver.resolve(f"_dmarc.{target}", "TXT")
            for rdata in answers:
                value = str(rdata).strip('"')
                if "v=DMARC1" in value:
                    dmarc = value
                    records.append(DNSRecord(
                        record_type="TXT",
                        name=f"_dmarc.{target}",
                        value=value,
                        ttl=answers.rrset.ttl,
                    ))
        except Exception:
            pass

    if not spf:
        misconfigs.append("No SPF record found — domain is vulnerable to email spoofing")
    elif "+all" in spf:
        misconfigs.append("SPF uses +all — permits any server to send email (dangerous)")
    elif "~all" in spf:
        misconfigs.append("SPF uses ~all (softfail) — should use -all for strict enforcement")

    if not dmarc:
        misconfigs.append("No DMARC record found — no policy for email authentication failures")
    elif "p=none" in dmarc:
        misconfigs.append("DMARC policy is 'none' — no enforcement on authentication failures")

    zone_transfer = False
    for ns in nameservers:
        try:
            def _try_axfr(ns_host=ns):
                dns.zone.from_xfr(dns.query.xfr(ns_host, target, lifetime=10))
                return True
            await asyncio.to_thread(_try_axfr)
            zone_transfer = True
            misconfigs.append(f"Zone transfer allowed from {ns} — exposes all DNS records")
            break
        except Exception:
            pass

    result = DNSReconResult(
        target=target,
        records=records,
        spf=spf,
        dmarc=dmarc,
        nameservers=nameservers,
        mx_records=mx_records,
        zone_transfer_possible=zone_transfer,
        misconfigurations=misconfigs,
    )

    logger.info(f"Found {len(records)} DNS records")
    for ns in nameservers:
        logger.info(f"  NS: {ns}")
    for mx in mx_records:
        logger.info(f"  MX: {mx}")
    if spf:
        logger.info(f"  SPF: {spf[:80]}...")
    if dmarc:
        logger.info(f"  DMARC: {dmarc[:80]}...")
    for m in misconfigs:
        logger.warning(f"  {m}")
    logger.success(f"DNS recon complete for {target}")
    return result
