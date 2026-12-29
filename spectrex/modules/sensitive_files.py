from __future__ import annotations

import asyncio
import time

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import SensitiveFile, SensitiveFilesResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

SENSITIVE_PATHS = [
    {"path": "/.env", "category": "config", "risk": "critical", "desc": "Environment variables file - may contain credentials"},
    {"path": "/.env.bak", "category": "config", "risk": "critical", "desc": "Backup environment file"},
    {"path": "/.env.local", "category": "config", "risk": "critical", "desc": "Local environment overrides"},
    {"path": "/.env.production", "category": "config", "risk": "critical", "desc": "Production environment config"},
    {"path": "/.env.staging", "category": "config", "risk": "high", "desc": "Staging environment config"},
    {"path": "/.git/config", "category": "vcs", "risk": "high", "desc": "Git configuration - may expose repo URL and credentials"},
    {"path": "/.git/HEAD", "category": "vcs", "risk": "high", "desc": "Git HEAD reference - confirms .git exposure"},
    {"path": "/.gitignore", "category": "vcs", "risk": "low", "desc": "Git ignore rules - reveals project structure"},
    {"path": "/.svn/entries", "category": "vcs", "risk": "high", "desc": "SVN metadata exposure"},
    {"path": "/.hg/store/00manifest.i", "category": "vcs", "risk": "high", "desc": "Mercurial repository exposure"},
    {"path": "/.DS_Store", "category": "info", "risk": "low", "desc": "macOS directory metadata"},
    {"path": "/Thumbs.db", "category": "info", "risk": "low", "desc": "Windows thumbnail cache"},
    {"path": "/.htaccess", "category": "config", "risk": "medium", "desc": "Apache configuration - may reveal internal paths"},
    {"path": "/.htpasswd", "category": "config", "risk": "critical", "desc": "Apache password file"},
    {"path": "/web.config", "category": "config", "risk": "high", "desc": "IIS configuration file"},
    {"path": "/wp-config.php", "category": "config", "risk": "critical", "desc": "WordPress config - database credentials"},
    {"path": "/wp-config.php.bak", "category": "config", "risk": "critical", "desc": "WordPress config backup"},
    {"path": "/wp-config.php~", "category": "config", "risk": "critical", "desc": "WordPress config editor backup"},
    {"path": "/config.php", "category": "config", "risk": "high", "desc": "PHP configuration file"},
    {"path": "/config.yml", "category": "config", "risk": "medium", "desc": "YAML configuration file"},
    {"path": "/config.json", "category": "config", "risk": "medium", "desc": "JSON configuration file"},
    {"path": "/database.yml", "category": "config", "risk": "critical", "desc": "Database configuration"},
    {"path": "/settings.py", "category": "config", "risk": "high", "desc": "Django settings file"},
    {"path": "/application.properties", "category": "config", "risk": "high", "desc": "Spring Boot config"},
    {"path": "/application.yml", "category": "config", "risk": "high", "desc": "Spring Boot YAML config"},
    {"path": "/phpinfo.php", "category": "info", "risk": "medium", "desc": "PHP info page - reveals server details"},
    {"path": "/info.php", "category": "info", "risk": "medium", "desc": "PHP info page variant"},
    {"path": "/server-status", "category": "info", "risk": "high", "desc": "Apache server status - reveals active requests"},
    {"path": "/server-info", "category": "info", "risk": "high", "desc": "Apache server info - reveals config"},
    {"path": "/.well-known/security.txt", "category": "info", "risk": "info", "desc": "Security contact information"},
    {"path": "/crossdomain.xml", "category": "config", "risk": "medium", "desc": "Flash cross-domain policy"},
    {"path": "/clientaccesspolicy.xml", "category": "config", "risk": "medium", "desc": "Silverlight cross-domain policy"},
    {"path": "/elmah.axd", "category": "info", "risk": "high", "desc": "ASP.NET error log viewer"},
    {"path": "/trace.axd", "category": "info", "risk": "high", "desc": "ASP.NET request trace viewer"},
    {"path": "/debug/pprof/", "category": "info", "risk": "high", "desc": "Go pprof debug endpoint"},
    {"path": "/actuator", "category": "info", "risk": "high", "desc": "Spring Boot actuator - health/metrics"},
    {"path": "/actuator/env", "category": "info", "risk": "critical", "desc": "Spring Boot environment variables"},
    {"path": "/actuator/heapdump", "category": "info", "risk": "critical", "desc": "Spring Boot heap dump"},
    {"path": "/actuator/configprops", "category": "info", "risk": "high", "desc": "Spring Boot config properties"},
    {"path": "/swagger.json", "category": "api", "risk": "medium", "desc": "Swagger API documentation"},
    {"path": "/swagger-ui.html", "category": "api", "risk": "medium", "desc": "Swagger UI"},
    {"path": "/api/swagger.json", "category": "api", "risk": "medium", "desc": "API Swagger spec"},
    {"path": "/openapi.json", "category": "api", "risk": "medium", "desc": "OpenAPI specification"},
    {"path": "/graphql", "category": "api", "risk": "medium", "desc": "GraphQL endpoint"},
    {"path": "/graphiql", "category": "api", "risk": "medium", "desc": "GraphQL IDE"},
    {"path": "/__graphql", "category": "api", "risk": "medium", "desc": "GraphQL endpoint variant"},
    {"path": "/backup.zip", "category": "backup", "risk": "critical", "desc": "Backup archive"},
    {"path": "/backup.tar.gz", "category": "backup", "risk": "critical", "desc": "Backup archive"},
    {"path": "/backup.sql", "category": "backup", "risk": "critical", "desc": "Database backup"},
    {"path": "/dump.sql", "category": "backup", "risk": "critical", "desc": "Database dump"},
    {"path": "/db.sql", "category": "backup", "risk": "critical", "desc": "Database export"},
    {"path": "/database.sql", "category": "backup", "risk": "critical", "desc": "Database export"},
    {"path": "/site.tar.gz", "category": "backup", "risk": "critical", "desc": "Site backup archive"},
    {"path": "/composer.json", "category": "info", "risk": "low", "desc": "PHP Composer dependencies"},
    {"path": "/composer.lock", "category": "info", "risk": "low", "desc": "PHP Composer lockfile"},
    {"path": "/package.json", "category": "info", "risk": "low", "desc": "Node.js package manifest"},
    {"path": "/package-lock.json", "category": "info", "risk": "low", "desc": "Node.js dependency lockfile"},
    {"path": "/yarn.lock", "category": "info", "risk": "low", "desc": "Yarn lockfile"},
    {"path": "/Gemfile", "category": "info", "risk": "low", "desc": "Ruby Bundler dependencies"},
    {"path": "/requirements.txt", "category": "info", "risk": "low", "desc": "Python dependencies"},
    {"path": "/Dockerfile", "category": "info", "risk": "medium", "desc": "Docker build instructions"},
    {"path": "/docker-compose.yml", "category": "config", "risk": "high", "desc": "Docker Compose - may contain secrets"},
    {"path": "/.dockerenv", "category": "info", "risk": "low", "desc": "Docker environment indicator"},
    {"path": "/Makefile", "category": "info", "risk": "low", "desc": "Build instructions"},
    {"path": "/Vagrantfile", "category": "info", "risk": "medium", "desc": "Vagrant VM config"},
    {"path": "/.terraform/", "category": "config", "risk": "high", "desc": "Terraform state"},
    {"path": "/id_rsa", "category": "config", "risk": "critical", "desc": "SSH private key"},
    {"path": "/id_rsa.pub", "category": "info", "risk": "medium", "desc": "SSH public key"},
    {"path": "/.ssh/authorized_keys", "category": "config", "risk": "high", "desc": "SSH authorized keys"},
    {"path": "/error_log", "category": "info", "risk": "medium", "desc": "Error log file"},
    {"path": "/access.log", "category": "info", "risk": "medium", "desc": "Access log file"},
    {"path": "/debug.log", "category": "info", "risk": "medium", "desc": "Debug log file"},
    {"path": "/app.log", "category": "info", "risk": "medium", "desc": "Application log file"},
    {"path": "/console", "category": "info", "risk": "high", "desc": "Debug console"},
    {"path": "/_debug_toolbar/", "category": "info", "risk": "high", "desc": "Django Debug Toolbar"},
    {"path": "/__debug__/", "category": "info", "risk": "high", "desc": "Debug endpoint"},
    {"path": "/adminer.php", "category": "info", "risk": "critical", "desc": "Adminer database manager"},
    {"path": "/phpmyadmin/", "category": "info", "risk": "critical", "desc": "phpMyAdmin database manager"},
]


async def run(config: ScanConfig) -> SensitiveFilesResult:
    logger.module_start("Sensitive File Finder")
    target = config.target
    base_url = target if target.startswith("http") else f"https://{target}"
    base_url = base_url.rstrip("/")

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    found: list[SensitiveFile] = []

    async def _check(entry: dict):
        async with sem:
            await limiter.acquire()
            url = f"{base_url}{entry['path']}"
            try:
                async with httpx.AsyncClient(
                    timeout=config.timeout, verify=False, follow_redirects=False,
                    headers={"User-Agent": config.user_agent},
                ) as client:
                    resp = await client.get(url)
                    if resp.status_code == 200 and len(resp.content) > 0:
                        sf = SensitiveFile(
                            url=entry["path"],
                            status_code=resp.status_code,
                            content_length=len(resp.content),
                            category=entry["category"],
                            risk=entry["risk"],
                            description=entry["desc"],
                        )
                        found.append(sf)
                        risk_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}.get(entry["risk"], "white")
                        logger.console.print(
                            f"  [{risk_color}][{entry['risk'].upper()}][/{risk_color}] "
                            f"{entry['path']} ({len(resp.content)} bytes) - {entry['desc']}"
                        )
            except Exception:
                pass

    logger.info(f"Checking {len(SENSITIVE_PATHS)} sensitive paths...")
    await asyncio.gather(*[_check(e) for e in SENSITIVE_PATHS], return_exceptions=True)

    found.sort(key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.risk, 5))

    result = SensitiveFilesResult(
        target=target,
        total_found=len(found),
        files=found,
    )

    critical_count = sum(1 for f in found if f.risk in ("critical", "high"))
    if critical_count:
        logger.error(f"Found {critical_count} critical/high risk files!")
    logger.success(f"Sensitive file scan complete: {len(found)} files found")
    return result
