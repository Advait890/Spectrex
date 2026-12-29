from __future__ import annotations

import asyncio
import socket

from spectrex.core.config import ScanConfig
from spectrex.core.models import PortResult, PortScanResult
from spectrex.utils import logger
from spectrex.utils.network import resolve_domain
from spectrex.utils.rate_limiter import RateLimiter

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 587: "SMTP-submission", 631: "IPP",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 1723: "PPTP",
    2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5901: "VNC", 6379: "Redis", 8000: "HTTP-alt",
    8080: "HTTP-proxy", 8443: "HTTPS-alt", 8888: "HTTP-alt",
    9090: "Prometheus", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB", 50000: "SAP",
}


async def run(config: ScanConfig) -> PortScanResult:
    logger.module_start("Port Scanner")
    target = config.target
    ips = resolve_domain(target)
    ip = ips[0] if ips else target

    logger.info(f"Scanning {target} ({ip})...")
    ports = config.get_ports()
    logger.info(f"Scanning {len(ports)} ports...")

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    open_ports: list[PortResult] = []

    async def _scan_port(port: int):
        async with sem:
            await limiter.acquire()
            result = await _check_port(ip, port, config.timeout)
            if result.state == "open":
                open_ports.append(result)
                logger.console.print(
                    f"  [success][+][/success] {port}/tcp  open  "
                    f"[cyan]{result.service}[/cyan]  "
                    f"[dim]{result.banner}[/dim]"
                )

    await asyncio.gather(*[_scan_port(p) for p in ports], return_exceptions=True)

    open_ports.sort(key=lambda p: p.port)
    result = PortScanResult(
        target=target,
        ip_address=ip,
        total_open=len(open_ports),
        ports=open_ports,
    )
    logger.success(f"Found {result.total_open} open ports on {target}")
    return result


async def _check_port(ip: str, port: int, timeout: float) -> PortResult:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
        banner = await _grab_banner(_, writer, timeout)
        writer.close()
        await writer.wait_closed()

        service = COMMON_SERVICES.get(port, "unknown")
        return PortResult(port=port, state="open", service=service, banner=banner)
    except (asyncio.TimeoutError, OSError, ConnectionRefusedError):
        return PortResult(port=port, state="closed")


async def _grab_banner(reader, writer, timeout: float) -> str:
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 3))
        return data.decode("utf-8", errors="replace").strip()[:200]
    except Exception:
        return ""
