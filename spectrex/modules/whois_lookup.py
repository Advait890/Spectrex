from __future__ import annotations

import asyncio

from spectrex.core.config import ScanConfig
from spectrex.core.models import WhoisResult
from spectrex.utils import logger


async def run(config: ScanConfig) -> WhoisResult:
    logger.module_start("WHOIS Lookup")
    target = config.target

    try:
        import whois

        def _lookup():
            return whois.whois(target)

        w = await asyncio.to_thread(_lookup)

        def _str(val) -> str:
            if val is None:
                return ""
            if isinstance(val, list):
                return str(val[0]) if val else ""
            return str(val)

        def _list(val) -> list[str]:
            if val is None:
                return []
            if isinstance(val, list):
                return [str(v) for v in val]
            return [str(val)]

        result = WhoisResult(
            target=target,
            domain_name=_str(w.domain_name),
            registrar=_str(w.registrar),
            creation_date=_str(w.creation_date),
            expiration_date=_str(w.expiration_date),
            updated_date=_str(w.updated_date),
            nameservers=_list(w.name_servers),
            registrant=_str(getattr(w, "registrant_name", None) or getattr(w, "org", None)),
            emails=_list(w.emails),
            org=_str(w.org),
            country=_str(w.country),
        )

        if result.registrar:
            logger.info(f"Registrar: {result.registrar}")
        if result.creation_date:
            logger.info(f"Created: {result.creation_date}")
        if result.expiration_date:
            logger.info(f"Expires: {result.expiration_date}")
        if result.nameservers:
            logger.info(f"Nameservers: {', '.join(result.nameservers[:4])}")
        if result.org:
            logger.info(f"Organization: {result.org}")
        logger.success(f"WHOIS lookup complete for {target}")
        return result

    except ImportError:
        logger.error("python-whois not installed")
        return WhoisResult(target=target)
    except Exception as e:
        logger.error(f"WHOIS lookup failed: {e}")
        return WhoisResult(target=target)
