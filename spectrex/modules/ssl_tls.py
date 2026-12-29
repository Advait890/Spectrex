from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
from datetime import datetime, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from spectrex.core.config import ScanConfig
from spectrex.core.models import (
    CertificateInfo,
    SSLScanResult,
    SSLVulnerability,
)
from spectrex.utils import logger

TLS_VERSIONS = [
    ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
    ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
]

TLS_LEGACY_VERSIONS = [
    ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
    ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
]

WEAK_CIPHER_KEYWORDS = [
    "RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon", "RC2",
]


async def run(config: ScanConfig) -> SSLScanResult:
    logger.module_start("SSL/TLS Analyzer")
    target = config.target
    port = 443

    cert_info = await _get_certificate(target, port)
    supported, deprecated = await _check_protocols(target, port)
    ciphers, weak = await _check_ciphers(target, port)
    has_hsts, hsts_max_age = await _check_hsts(target, config)

    vulns: list[SSLVulnerability] = []

    if cert_info and cert_info.is_expired:
        vulns.append(SSLVulnerability(
            name="Expired Certificate",
            severity="high",
            description=f"Certificate expired on {cert_info.not_after}",
        ))

    if cert_info and cert_info.is_self_signed:
        vulns.append(SSLVulnerability(
            name="Self-Signed Certificate",
            severity="medium",
            description="Certificate is self-signed, not trusted by browsers",
        ))

    if cert_info and 0 < cert_info.days_until_expiry <= 30:
        vulns.append(SSLVulnerability(
            name="Certificate Expiring Soon",
            severity="medium",
            description=f"Certificate expires in {cert_info.days_until_expiry} days",
        ))

    for proto in deprecated:
        severity = "high" if "SSLv" in proto or proto == "TLSv1.0" else "medium"
        vulns.append(SSLVulnerability(
            name=f"Deprecated Protocol: {proto}",
            severity=severity,
            description=f"{proto} is deprecated and has known vulnerabilities",
        ))

    for cipher in weak:
        vulns.append(SSLVulnerability(
            name=f"Weak Cipher: {cipher}",
            severity="medium",
            description=f"Cipher {cipher} uses weak algorithms",
        ))

    if not has_hsts:
        vulns.append(SSLVulnerability(
            name="Missing HSTS Header",
            severity="low",
            description="HTTP Strict Transport Security is not enabled",
        ))

    result = SSLScanResult(
        target=target,
        certificate=cert_info,
        supported_protocols=supported,
        deprecated_protocols=deprecated,
        cipher_suites=ciphers,
        weak_ciphers=weak,
        has_hsts=has_hsts,
        hsts_max_age=hsts_max_age,
        vulnerabilities=vulns,
    )

    if cert_info:
        logger.info(f"Subject: {cert_info.subject}")
        logger.info(f"Issuer: {cert_info.issuer}")
        logger.info(f"Valid: {cert_info.not_before} → {cert_info.not_after}")
        if cert_info.is_expired:
            logger.error("Certificate is EXPIRED!")
        elif cert_info.days_until_expiry <= 30:
            logger.warning(f"Certificate expires in {cert_info.days_until_expiry} days")

    logger.info(f"Protocols: {', '.join(supported)}")
    if deprecated:
        logger.warning(f"Deprecated protocols: {', '.join(deprecated)}")
    if weak:
        logger.warning(f"Weak ciphers: {len(weak)}")
    logger.success(f"Found {len(vulns)} SSL/TLS issues")
    return result


async def _get_certificate(host: str, port: int) -> CertificateInfo | None:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        def _connect():
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    pem_cert = ssock.getpeercert()
                    return der, pem_cert

        der, pem_cert = await asyncio.to_thread(_connect)
        cert = x509.load_der_x509_certificate(der)

        now = datetime.now(timezone.utc)
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
        days_until = (not_after - now).days

        subject = {}
        for attr in cert.subject:
            subject[attr.oid._name] = attr.value
        issuer = {}
        for attr in cert.issuer:
            issuer[attr.oid._name] = attr.value

        sans = []
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            sans = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        fp = cert.fingerprint(hashes.SHA256()).hex(":")

        is_self_signed = cert.issuer == cert.subject

        return CertificateInfo(
            subject=subject,
            issuer=issuer,
            serial_number=str(cert.serial_number),
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            is_expired=days_until < 0,
            days_until_expiry=max(days_until, 0),
            sans=sans,
            fingerprint_sha256=fp,
            is_self_signed=is_self_signed,
            version=cert.version.value,
        )
    except Exception as e:
        logger.error(f"Failed to get certificate: {e}")
        return None


async def _check_protocols(host: str, port: int) -> tuple[list[str], list[str]]:
    supported = []
    deprecated = []

    for version_list in [TLS_VERSIONS, TLS_LEGACY_VERSIONS]:
        for name, ver in version_list:
            if ver is None:
                continue
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ver
                ctx.maximum_version = ver

                def _test(c=ctx):
                    with socket.create_connection((host, port), timeout=5) as sock:
                        with c.wrap_socket(sock, server_hostname=host):
                            return True

                await asyncio.to_thread(_test)
                supported.append(name)
                if name in ("TLSv1.0", "TLSv1.1"):
                    deprecated.append(name)
            except Exception:
                pass

    return supported, deprecated


async def _check_ciphers(host: str, port: int) -> tuple[list[str], list[str]]:
    ciphers = []
    weak = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        def _get():
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    return ssock.cipher(), ctx.get_ciphers()

        negotiated, available = await asyncio.to_thread(_get)
        for c in available:
            name = c["name"]
            ciphers.append(name)
            if any(w.lower() in name.lower() for w in WEAK_CIPHER_KEYWORDS):
                weak.append(name)
    except Exception as e:
        logger.warning(f"Cipher check failed: {e}")

    return ciphers, weak


async def _check_hsts(host: str, config: ScanConfig) -> tuple[bool, int]:
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False, follow_redirects=True
        ) as client:
            resp = await client.get(f"https://{host}")
            hsts = resp.headers.get("strict-transport-security", "")
            if hsts:
                max_age = 0
                for part in hsts.split(";"):
                    part = part.strip()
                    if part.lower().startswith("max-age="):
                        max_age = int(part.split("=", 1)[1])
                return True, max_age
    except Exception:
        pass
    return False, 0
