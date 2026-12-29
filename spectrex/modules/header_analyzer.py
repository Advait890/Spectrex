from __future__ import annotations

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import HeaderAnalysisResult, SecurityHeader
from spectrex.utils import logger

SECURITY_HEADERS = [
    {
        "name": "Strict-Transport-Security",
        "description": "Enforces HTTPS connections",
        "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'",
    },
    {
        "name": "Content-Security-Policy",
        "description": "Controls resource loading to prevent XSS",
        "recommendation": "Add a Content-Security-Policy header with appropriate directives",
    },
    {
        "name": "X-Frame-Options",
        "description": "Prevents clickjacking attacks",
        "recommendation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN'",
    },
    {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME type sniffing",
        "recommendation": "Add 'X-Content-Type-Options: nosniff'",
    },
    {
        "name": "Referrer-Policy",
        "description": "Controls referrer information sent with requests",
        "recommendation": "Add 'Referrer-Policy: strict-origin-when-cross-origin'",
    },
    {
        "name": "Permissions-Policy",
        "description": "Controls browser features and APIs",
        "recommendation": "Add a Permissions-Policy header to restrict unnecessary features",
    },
    {
        "name": "X-XSS-Protection",
        "description": "Legacy XSS filter (use CSP instead)",
        "recommendation": "Add 'X-XSS-Protection: 0' (rely on CSP) or '1; mode=block'",
    },
    {
        "name": "Cross-Origin-Opener-Policy",
        "description": "Isolates browsing context",
        "recommendation": "Add 'Cross-Origin-Opener-Policy: same-origin'",
    },
    {
        "name": "Cross-Origin-Resource-Policy",
        "description": "Controls cross-origin resource sharing",
        "recommendation": "Add 'Cross-Origin-Resource-Policy: same-origin'",
    },
]


async def run(config: ScanConfig) -> HeaderAnalysisResult:
    logger.module_start("Security Header Analysis")
    target = config.target
    url = target if target.startswith("http") else f"https://{target}"

    headers_result: list[SecurityHeader] = []
    missing: list[str] = []
    cors_issue = ""

    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False, follow_redirects=True,
            headers={"User-Agent": config.user_agent},
        ) as client:
            resp = await client.get(url)
            resp_headers = dict(resp.headers)

            for hdr in SECURITY_HEADERS:
                name = hdr["name"]
                value = resp_headers.get(name.lower(), "")
                present = bool(value)
                grade = _grade_header(name, value)

                headers_result.append(SecurityHeader(
                    name=name,
                    value=value,
                    present=present,
                    grade=grade,
                    recommendation=hdr["recommendation"] if not present or grade == "weak" else "",
                ))
                if not present:
                    missing.append(name)

            cors_issue = _check_cors(resp_headers)
            if cors_issue:
                logger.warning(f"CORS issue: {cors_issue}")

            origin_resp = await client.get(
                url,
                headers={"Origin": "https://evil.com", "User-Agent": config.user_agent},
            )
            acao = origin_resp.headers.get("access-control-allow-origin", "")
            if acao == "*":
                cors_issue = "Access-Control-Allow-Origin is wildcard (*) — allows any origin"
            elif acao == "https://evil.com":
                cors_issue = "Origin is reflected without validation — CORS misconfiguration"
                acac = origin_resp.headers.get("access-control-allow-credentials", "")
                if acac.lower() == "true":
                    cors_issue += " with credentials allowed (critical!)"

    except Exception as e:
        logger.error(f"Failed to analyze headers: {e}")

    present_count = sum(1 for h in headers_result if h.present)
    total = len(headers_result)
    if present_count == total:
        overall = "A"
    elif present_count >= total * 0.75:
        overall = "B"
    elif present_count >= total * 0.5:
        overall = "C"
    elif present_count >= total * 0.25:
        overall = "D"
    else:
        overall = "F"

    result = HeaderAnalysisResult(
        target=target,
        url=url,
        headers=headers_result,
        cors_misconfiguration=cors_issue,
        overall_grade=overall,
        missing_headers=missing,
    )

    for h in headers_result:
        icon = "[success]+[/success]" if h.present else "[error]-[/error]"
        logger.console.print(f"  [{icon}] {h.name}: {h.grade}")
    logger.info(f"Overall grade: {overall}")
    if missing:
        logger.warning(f"Missing {len(missing)} security headers")
    logger.success(f"Header analysis complete for {target}")
    return result


def _grade_header(name: str, value: str) -> str:
    if not value:
        return "missing"

    name_lower = name.lower()
    if name_lower == "strict-transport-security":
        if "max-age=" in value:
            try:
                max_age = int(value.split("max-age=")[1].split(";")[0].strip())
                if max_age >= 31536000:
                    return "good"
                return "weak"
            except (ValueError, IndexError):
                return "weak"
    elif name_lower == "x-frame-options":
        v = value.upper()
        if v in ("DENY", "SAMEORIGIN"):
            return "good"
        return "weak"
    elif name_lower == "x-content-type-options":
        return "good" if value.lower() == "nosniff" else "weak"
    elif name_lower == "content-security-policy":
        if "unsafe-inline" in value or "unsafe-eval" in value:
            return "weak"
        return "good"

    return "present"


def _check_cors(headers: dict) -> str:
    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        acac = headers.get("access-control-allow-credentials", "")
        if acac.lower() == "true":
            return "Wildcard origin with credentials — critical misconfiguration"
        return "Wildcard origin (*) — overly permissive"
    return ""
