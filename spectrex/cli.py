from __future__ import annotations

import asyncio
import json
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from spectrex.core.config import ScanConfig
from spectrex.core.scanner import run_scan
from spectrex.reports.json_report import save_json
from spectrex.reports.html_report import save_html
from spectrex.reports.pdf_report import save_pdf
from spectrex.utils import logger

console = Console()


def _run_async(coro):
    return asyncio.run(coro)


@click.group()
@click.version_option("1.1.0", prog_name="Spectrex", message="%(prog)s v%(version)s — Developed by Advait Khatu")
def cli():
    """Spectrex — VAPT Reconnaissance Tool\n\nDeveloped by Advait Khatu"""
    pass


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50, help="Concurrent threads")
@click.option("--timeout", default=10, help="Request timeout in seconds")
@click.option("--output", "-o", default="spectrex_output", help="Output directory")
@click.option("--modules", "-m", default="all", help="Comma-separated modules to run")
@click.option("--port-range", default="top1000", help="Port range (e.g. 1-1000, top1000)")
@click.option("--crawl-depth", default=3, help="Max crawl depth")
@click.option("--max-pages", default=100, help="Max pages to crawl")
@click.option("--rate-limit", default=0.0, help="Delay between requests (seconds)")
@click.option("--report", multiple=True, type=click.Choice(["json", "html", "pdf"]), default=["json"])
def scan(target, threads, timeout, output, modules, port_range, crawl_depth, max_pages, rate_limit, report):
    """Run a full reconnaissance scan against TARGET."""
    config = ScanConfig(
        target=target,
        threads=threads,
        timeout=timeout,
        output_dir=output,
        modules=modules.split(","),
        port_range=port_range,
        crawl_depth=crawl_depth,
        max_pages=max_pages,
        rate_limit=rate_limit,
        report_formats=list(report),
    )
    result = _run_async(run_scan(config))
    _save_reports(result, config)


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
@click.option("--output", "-o", default="spectrex_output")
def subdomains(target, threads, timeout, output):
    """Enumerate subdomains for TARGET."""
    from spectrex.modules import subdomain
    config = ScanConfig(target=target, threads=threads, timeout=timeout, output_dir=output)
    result = _run_async(subdomain.run(config))
    _print_subdomains(result)


@cli.command(name="http-probe")
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def http_probe_cmd(target, threads, timeout):
    """Probe TARGET URLs for HTTP status codes."""
    from spectrex.modules import http_probe
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    _run_async(http_probe.run(config))


@cli.command()
@click.argument("target")
@click.option("--range", "port_range", default="top1000", help="Port range")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def ports(target, port_range, threads, timeout):
    """Scan open ports on TARGET."""
    from spectrex.modules import port_scanner
    config = ScanConfig(target=target, port_range=port_range, threads=threads, timeout=timeout)
    _run_async(port_scanner.run(config))


@cli.command()
@click.argument("target")
@click.option("--timeout", default=10)
def ssl(target, timeout):
    """Analyze SSL/TLS configuration of TARGET."""
    from spectrex.modules import ssl_tls
    config = ScanConfig(target=target, timeout=timeout)
    _run_async(ssl_tls.run(config))


@cli.command()
@click.argument("target")
@click.option("--depth", default=3)
@click.option("--max-pages", default=100)
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def crawl(target, depth, max_pages, threads, timeout):
    """Crawl TARGET website."""
    from spectrex.modules import crawler
    config = ScanConfig(target=target, crawl_depth=depth, max_pages=max_pages, threads=threads, timeout=timeout)
    _run_async(crawler.run(config))


@cli.command(name="js-recon")
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def js_recon_cmd(target, threads, timeout):
    """Analyze JavaScript files from TARGET."""
    from spectrex.modules import crawler, js_recon
    config = ScanConfig(target=target, threads=threads, timeout=timeout, crawl_depth=1, max_pages=20)
    logger.info("Quick crawl to discover JS files...")
    crawl_result = _run_async(crawler.run(config))
    _run_async(js_recon.run(config, js_urls=crawl_result.all_js_files))


@cli.command()
@click.argument("target")
@click.option("--timeout", default=10)
def dns(target, timeout):
    """DNS reconnaissance for TARGET."""
    from spectrex.modules import dns_recon
    config = ScanConfig(target=target, timeout=timeout)
    _run_async(dns_recon.run(config))


@cli.command()
@click.argument("target")
@click.option("--timeout", default=10)
def headers(target, timeout):
    """Analyze security headers for TARGET."""
    from spectrex.modules import header_analyzer
    config = ScanConfig(target=target, timeout=timeout)
    _run_async(header_analyzer.run(config))


@cli.command()
@click.argument("target")
@click.option("--timeout", default=10)
def tech(target, timeout):
    """Detect technologies used by TARGET."""
    from spectrex.modules import tech_detect
    config = ScanConfig(target=target, timeout=timeout)
    _run_async(tech_detect.run(config))


@cli.command()
@click.argument("target")
def wayback_cmd(target):
    """Discover historical URLs from Wayback Machine."""
    from spectrex.modules import wayback
    config = ScanConfig(target=target)
    _run_async(wayback.run(config))


cli.add_command(wayback_cmd, name="wayback")


@cli.command()
@click.argument("target")
def whois_cmd(target):
    """WHOIS lookup for TARGET."""
    from spectrex.modules import whois_lookup
    config = ScanConfig(target=target)
    _run_async(whois_lookup.run(config))


cli.add_command(whois_cmd, name="whois")


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def takeover(target, threads, timeout):
    """Check subdomains of TARGET for subdomain takeover."""
    from spectrex.modules import subdomain_takeover
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    _run_async(subdomain_takeover.run(config))


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
@click.option("--wordlist", "-w", default=None, help="Path to custom wordlist file")
@click.option("--extensions", "-x", default="", help="Comma-separated extensions (e.g. .php,.html)")
def fuzz(target, threads, timeout, wordlist, extensions):
    """Fuzz directories and paths on TARGET."""
    from spectrex.modules import fuzzer
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    exts = [e.strip() for e in extensions.split(",") if e.strip()] if extensions else None
    _run_async(fuzzer.run(config, wordlist_path=wordlist, extensions=exts))


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def sensitive(target, threads, timeout):
    """Scan TARGET for sensitive/exposed files."""
    from spectrex.modules import sensitive_files
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    _run_async(sensitive_files.run(config))


@cli.command()
@click.argument("target")
@click.option("--timeout", default=10)
def waf(target, timeout):
    """Detect WAF/CDN protection on TARGET."""
    from spectrex.modules import waf_detect
    config = ScanConfig(target=target, timeout=timeout)
    _run_async(waf_detect.run(config))


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def vhosts(target, threads, timeout):
    """Discover virtual hosts on TARGET."""
    from spectrex.modules import vhost_discovery
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    _run_async(vhost_discovery.run(config))


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50)
@click.option("--timeout", default=10)
def cloud(target, threads, timeout):
    """Discover cloud assets (S3, Azure, GCP) related to TARGET."""
    from spectrex.modules import cloud_assets
    config = ScanConfig(target=target, threads=threads, timeout=timeout)
    _run_async(cloud_assets.run(config))


@cli.command()
@click.option("--port", "-p", default=8080, help="Dashboard port")
@click.option("--data", "-d", default="spectrex_output", help="Scan results directory")
def dashboard(port, data):
    """Launch the web dashboard to browse scan results."""
    from spectrex.dashboard.app import create_app
    app = create_app(data)
    logger.banner()
    logger.info(f"Starting dashboard at http://localhost:{port}")
    logger.info(f"Loading results from: {data}/")
    app.run(host="0.0.0.0", port=port, debug=False)


@cli.command()
@click.option("--port", "-p", default=5000, help="Web app port")
@click.option("--data", "-d", default="spectrex_data", help="Data directory for DB and scans")
@click.option("--host", "-H", default="127.0.0.1", help="Host to bind to")
def webapp(port, data, host):
    """Launch the Spectrex web application with login and GUI."""
    from spectrex.webapp.app import create_app
    app = create_app(data)
    logger.banner()
    logger.info(f"Starting Spectrex Web App at http://{host}:{port}")
    logger.info(f"Data directory: {data}/")
    logger.info(f"Default login: admin / admin (change after first login!)")
    app.run(host=host, port=port, debug=False)


def _save_reports(report, config: ScanConfig):
    output_path = config.get_output_path()
    target_safe = config.target.replace(".", "_").replace("/", "_")

    json_path = output_path / f"{target_safe}_report.json"
    save_json(report, json_path)
    logger.success(f"JSON report saved: {json_path}")

    if "html" in config.report_formats:
        html_path = output_path / f"{target_safe}_report.html"
        save_html(report, html_path)
        logger.success(f"HTML report saved: {html_path}")

    if "pdf" in config.report_formats:
        pdf_path = output_path / f"{target_safe}_report.pdf"
        save_pdf(report, pdf_path)
        logger.success(f"PDF report saved: {pdf_path}")


def _print_subdomains(result):
    table = Table(title=f"Subdomains for {result.target}")
    table.add_column("Subdomain", style="cyan")
    table.add_column("IP Addresses", style="green")
    table.add_column("Source", style="yellow")
    for s in result.subdomains:
        table.add_row(s.subdomain, ", ".join(s.ip_addresses), s.source)
    console.print(table)


if __name__ == "__main__":
    cli()
