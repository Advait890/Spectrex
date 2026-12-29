from __future__ import annotations

import asyncio
import time

from spectrex.core.config import ScanConfig
from spectrex.core.models import ScanReport
from spectrex.modules import (
    cloud_assets,
    crawler,
    dns_recon,
    fuzzer,
    header_analyzer,
    http_probe,
    js_recon,
    port_scanner,
    sensitive_files,
    ssl_tls,
    subdomain,
    subdomain_takeover,
    tech_detect,
    vhost_discovery,
    waf_detect,
    wayback,
    whois_lookup,
)
from spectrex.utils import logger

ALL_MODULES = [
    "subdomains", "http-probe", "ports", "ssl", "crawl", "js-recon",
    "dns", "headers", "tech", "wayback", "whois",
    "takeover", "fuzz", "sensitive", "waf", "vhosts", "cloud",
]


async def run_scan(config: ScanConfig) -> ScanReport:
    logger.banner()
    logger.info(f"Target: [target]{config.target}[/target]")

    modules = config.modules
    if "all" in modules:
        modules = ALL_MODULES

    logger.info(f"Modules: {', '.join(modules)}")
    logger.info(f"Threads: {config.threads} | Timeout: {config.timeout}s")
    logger.console.print()

    report = ScanReport(target=config.target, modules_run=modules)
    start = time.monotonic()

    if "subdomains" in modules:
        report.subdomains = await subdomain.run(config)

    discovered_urls = []
    if report.subdomains:
        for s in report.subdomains.subdomains:
            discovered_urls.append(f"http://{s.subdomain}")
            discovered_urls.append(f"https://{s.subdomain}")

    if "http-probe" in modules:
        probe_urls = discovered_urls if discovered_urls else None
        report.http_probe = await http_probe.run(config, urls=probe_urls)

    if "ports" in modules:
        report.ports = await port_scanner.run(config)

    if "ssl" in modules:
        report.ssl_tls = await ssl_tls.run(config)

    if "crawl" in modules:
        report.crawl = await crawler.run(config)

    js_files = []
    if report.crawl:
        js_files = report.crawl.all_js_files

    if "js-recon" in modules:
        report.js_recon = await js_recon.run(config, js_urls=js_files)

    if "dns" in modules:
        report.dns_recon = await dns_recon.run(config)

    if "headers" in modules:
        report.headers = await header_analyzer.run(config)

    if "tech" in modules:
        report.tech = await tech_detect.run(config)

    if "wayback" in modules:
        report.wayback = await wayback.run(config)

    if "whois" in modules:
        report.whois = await whois_lookup.run(config)

    discovered_subdomains = []
    if report.subdomains:
        discovered_subdomains = [s.subdomain for s in report.subdomains.subdomains]

    if "takeover" in modules:
        subs = discovered_subdomains if discovered_subdomains else None
        report.subdomain_takeover = await subdomain_takeover.run(config, subdomains=subs)

    if "fuzz" in modules:
        report.fuzzing = await fuzzer.run(config, wordlist_path=config.wordlist_path)

    if "sensitive" in modules:
        report.sensitive_files = await sensitive_files.run(config)

    if "waf" in modules:
        report.waf = await waf_detect.run(config)

    if "vhosts" in modules:
        report.vhosts = await vhost_discovery.run(config)

    if "cloud" in modules:
        report.cloud_assets = await cloud_assets.run(config)

    report.scan_duration_seconds = round(time.monotonic() - start, 2)

    logger.console.print()
    logger.console.print(f"[module]{'='*60}[/module]")
    logger.success(
        f"Scan complete in {report.scan_duration_seconds}s — "
        f"{len(modules)} modules run"
    )
    return report
