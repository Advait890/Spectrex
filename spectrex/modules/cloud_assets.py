from __future__ import annotations

import asyncio
import re

import httpx

from spectrex.core.config import ScanConfig
from spectrex.core.models import CloudAsset, CloudAssetResult
from spectrex.utils import logger
from spectrex.utils.rate_limiter import RateLimiter

S3_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1",
    "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
    "ap-northeast-2", "ap-south-1", "sa-east-1",
]

BUCKET_PERMUTATIONS = [
    "{target}", "{keyword}", "{keyword}-{target}", "{target}-{keyword}",
    "{keyword}.{target}", "{target}.{keyword}",
    "{keyword}-prod", "{keyword}-dev", "{keyword}-staging",
    "{keyword}-backup", "{keyword}-backups", "{keyword}-data",
    "{keyword}-assets", "{keyword}-static", "{keyword}-media",
    "{keyword}-uploads", "{keyword}-public", "{keyword}-private",
    "{keyword}-logs", "{keyword}-internal", "{keyword}-test",
]

CLOUD_KEYWORDS = [
    "backup", "backups", "data", "assets", "static", "media",
    "uploads", "public", "private", "logs", "internal", "test",
    "dev", "staging", "prod", "cdn", "files", "storage",
    "archive", "images", "docs", "config", "db", "dump",
    "export", "reports", "web", "api", "content",
]


async def run(config: ScanConfig) -> CloudAssetResult:
    logger.module_start("Cloud Asset Discovery")
    target = config.target
    target_base = target.split(".")[0]

    limiter = RateLimiter(config.rate_limit)
    sem = asyncio.Semaphore(config.threads)
    found: list[CloudAsset] = []

    bucket_names: set[str] = set()
    for pattern in BUCKET_PERMUTATIONS:
        for keyword in CLOUD_KEYWORDS:
            name = pattern.format(target=target_base, keyword=keyword)
            bucket_names.add(name)
        name = pattern.format(target=target_base, keyword=target_base)
        bucket_names.add(name)

    bucket_names.add(target_base)
    bucket_names.add(target.replace(".", "-"))
    bucket_names.add(target.replace(".", ""))

    logger.info(f"Checking {len(bucket_names)} potential S3 bucket names...")

    async def _check_s3(name: str):
        async with sem:
            await limiter.acquire()
            asset = await _probe_s3_bucket(name, config)
            if asset:
                found.append(asset)
                public_tag = "[error][PUBLIC][/error]" if asset.public else "[dim][private][/dim]"
                logger.console.print(
                    f"  [success][+][/success] S3: {name} "
                    f"{public_tag} {asset.status}"
                )

    await asyncio.gather(*[_check_s3(n) for n in bucket_names], return_exceptions=True)

    logger.info("Checking Azure blob storage...")
    azure_names = [
        target_base, target.replace(".", ""), f"{target_base}storage",
        f"{target_base}data", f"{target_base}backup",
        f"{target_base}cdn", f"{target_base}assets",
    ]
    for name in azure_names:
        asset = await _probe_azure_blob(name, config)
        if asset:
            found.append(asset)
            logger.console.print(f"  [success][+][/success] Azure: {name}.blob.core.windows.net")

    logger.info("Checking GCP storage...")
    gcp_names = [target_base, target.replace(".", "-"), f"{target_base}-storage"]
    for name in gcp_names:
        asset = await _probe_gcp_bucket(name, config)
        if asset:
            found.append(asset)
            logger.console.print(f"  [success][+][/success] GCP: {name}")

    result = CloudAssetResult(
        target=target,
        total_found=len(found),
        assets=found,
    )

    public_count = sum(1 for a in found if a.public)
    if public_count:
        logger.error(f"Found {public_count} publicly accessible cloud assets!")
    logger.success(f"Cloud asset discovery complete: {len(found)} assets found")
    return result


async def _probe_s3_bucket(name: str, config: ScanConfig) -> CloudAsset | None:
    urls = [
        f"https://{name}.s3.amazonaws.com",
        f"https://s3.amazonaws.com/{name}",
    ]
    async with httpx.AsyncClient(
        timeout=config.timeout, verify=False, follow_redirects=True,
    ) as client:
        for url in urls:
            try:
                resp = await client.get(url)
                if resp.status_code == 404:
                    continue
                if "NoSuchBucket" in resp.text:
                    continue

                is_public = False
                status = "exists"
                if resp.status_code == 200 and "ListBucketResult" in resp.text:
                    is_public = True
                    status = "public-listing"
                elif resp.status_code == 200:
                    is_public = True
                    status = "public-read"
                elif resp.status_code == 403:
                    status = "exists-no-access"

                region = ""
                amz_region = resp.headers.get("x-amz-bucket-region", "")
                if amz_region:
                    region = amz_region

                return CloudAsset(
                    provider="AWS",
                    asset_type="S3 Bucket",
                    name=name,
                    url=url,
                    status=status,
                    public=is_public,
                    region=region,
                )
            except Exception:
                continue
    return None


async def _probe_azure_blob(name: str, config: ScanConfig) -> CloudAsset | None:
    url = f"https://{name}.blob.core.windows.net"
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False,
        ) as client:
            resp = await client.get(f"{url}/?comp=list")
            if resp.status_code == 200 and "EnumerationResults" in resp.text:
                return CloudAsset(
                    provider="Azure",
                    asset_type="Blob Storage",
                    name=name,
                    url=url,
                    status="public-listing",
                    public=True,
                )
            elif resp.status_code in (403, 409):
                return CloudAsset(
                    provider="Azure",
                    asset_type="Blob Storage",
                    name=name,
                    url=url,
                    status="exists-no-access",
                    public=False,
                )
    except Exception:
        pass
    return None


async def _probe_gcp_bucket(name: str, config: ScanConfig) -> CloudAsset | None:
    url = f"https://storage.googleapis.com/{name}"
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False,
        ) as client:
            resp = await client.get(url)
            if resp.status_code == 404 or "NoSuchBucket" in resp.text:
                return None
            is_public = resp.status_code == 200 and "ListBucketResult" in resp.text
            return CloudAsset(
                provider="GCP",
                asset_type="Cloud Storage",
                name=name,
                url=url,
                status="public-listing" if is_public else "exists",
                public=is_public,
            )
    except Exception:
        pass
    return None
