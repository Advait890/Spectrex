from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field


class SubdomainResult(BaseModel):
    subdomain: str
    ip_addresses: list[str] = Field(default_factory=list)
    source: str = ""


class SubdomainScanResult(BaseModel):
    target: str
    total_found: int = 0
    subdomains: list[SubdomainResult] = Field(default_factory=list)


class PortResult(BaseModel):
    port: int
    state: str = "closed"
    service: str = ""
    banner: str = ""


class PortScanResult(BaseModel):
    target: str
    ip_address: str = ""
    total_open: int = 0
    ports: list[PortResult] = Field(default_factory=list)


class HttpProbeResult(BaseModel):
    url: str
    status_code: int = 0
    redirect_chain: list[str] = Field(default_factory=list)
    content_length: int = 0
    response_time_ms: float = 0.0
    server: str = ""
    technologies: list[str] = Field(default_factory=list)
    error: str = ""


class HttpProbeScanResult(BaseModel):
    target: str
    total_probed: int = 0
    results: list[HttpProbeResult] = Field(default_factory=list)


class CertificateInfo(BaseModel):
    subject: dict = Field(default_factory=dict)
    issuer: dict = Field(default_factory=dict)
    serial_number: str = ""
    not_before: str = ""
    not_after: str = ""
    is_expired: bool = False
    days_until_expiry: int = 0
    sans: list[str] = Field(default_factory=list)
    fingerprint_sha256: str = ""
    is_self_signed: bool = False
    version: int = 0


class SSLVulnerability(BaseModel):
    name: str
    severity: str = "info"
    description: str = ""


class SSLScanResult(BaseModel):
    target: str
    certificate: CertificateInfo | None = None
    supported_protocols: list[str] = Field(default_factory=list)
    deprecated_protocols: list[str] = Field(default_factory=list)
    cipher_suites: list[str] = Field(default_factory=list)
    weak_ciphers: list[str] = Field(default_factory=list)
    has_hsts: bool = False
    hsts_max_age: int = 0
    vulnerabilities: list[SSLVulnerability] = Field(default_factory=list)


class CrawlPageResult(BaseModel):
    url: str
    status_code: int = 0
    title: str = ""
    internal_links: list[str] = Field(default_factory=list)
    external_links: list[str] = Field(default_factory=list)
    forms: list[dict] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    js_files: list[str] = Field(default_factory=list)
    comments: list[str] = Field(default_factory=list)


class CrawlScanResult(BaseModel):
    target: str
    total_pages: int = 0
    pages: list[CrawlPageResult] = Field(default_factory=list)
    all_internal_links: list[str] = Field(default_factory=list)
    all_external_links: list[str] = Field(default_factory=list)
    all_emails: list[str] = Field(default_factory=list)
    all_js_files: list[str] = Field(default_factory=list)
    all_forms: list[dict] = Field(default_factory=list)


class JSSecret(BaseModel):
    type: str
    value: str
    file: str
    line: int = 0


class JSEndpoint(BaseModel):
    url: str
    method: str = ""
    file: str


class JSReconResult(BaseModel):
    target: str
    total_files: int = 0
    secrets: list[JSSecret] = Field(default_factory=list)
    endpoints: list[JSEndpoint] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    source_maps: list[str] = Field(default_factory=list)
    vulnerable_libraries: list[dict] = Field(default_factory=list)


class DNSRecord(BaseModel):
    record_type: str
    name: str
    value: str
    ttl: int = 0


class DNSReconResult(BaseModel):
    target: str
    records: list[DNSRecord] = Field(default_factory=list)
    spf: str = ""
    dmarc: str = ""
    dkim_selector: str = ""
    nameservers: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    zone_transfer_possible: bool = False
    misconfigurations: list[str] = Field(default_factory=list)


class SecurityHeader(BaseModel):
    name: str
    value: str = ""
    present: bool = False
    grade: str = "missing"
    recommendation: str = ""


class HeaderAnalysisResult(BaseModel):
    target: str
    url: str = ""
    headers: list[SecurityHeader] = Field(default_factory=list)
    cors_misconfiguration: str = ""
    overall_grade: str = ""
    missing_headers: list[str] = Field(default_factory=list)


class TechDetectionResult(BaseModel):
    target: str
    web_server: str = ""
    cms: str = ""
    frameworks: list[str] = Field(default_factory=list)
    programming_languages: list[str] = Field(default_factory=list)
    javascript_libraries: list[str] = Field(default_factory=list)
    cdn: str = ""
    os: str = ""
    other: list[str] = Field(default_factory=list)


class WaybackURL(BaseModel):
    url: str
    timestamp: str
    status_code: str = ""
    mime_type: str = ""


class WaybackResult(BaseModel):
    target: str
    total_urls: int = 0
    urls: list[WaybackURL] = Field(default_factory=list)
    interesting_files: list[WaybackURL] = Field(default_factory=list)


class WhoisResult(BaseModel):
    target: str
    domain_name: str = ""
    registrar: str = ""
    creation_date: str = ""
    expiration_date: str = ""
    updated_date: str = ""
    nameservers: list[str] = Field(default_factory=list)
    registrant: str = ""
    emails: list[str] = Field(default_factory=list)
    org: str = ""
    country: str = ""


class TakeoverCandidate(BaseModel):
    subdomain: str
    cname: str = ""
    service: str = ""
    vulnerable: bool = False
    status: str = ""
    evidence: str = ""


class SubdomainTakeoverResult(BaseModel):
    target: str
    total_checked: int = 0
    vulnerable: list[TakeoverCandidate] = Field(default_factory=list)
    potentially_vulnerable: list[TakeoverCandidate] = Field(default_factory=list)

    @property
    def candidates(self) -> list[TakeoverCandidate]:
        return self.vulnerable + self.potentially_vulnerable

    @property
    def total_vulnerable(self) -> int:
        return len(self.vulnerable)


class FuzzResult(BaseModel):
    url: str
    status_code: int = 0
    content_length: int = 0
    redirect_url: str = ""
    response_time_ms: float = 0.0


class FuzzScanResult(BaseModel):
    target: str
    total_found: int = 0
    results: list[FuzzResult] = Field(default_factory=list)
    wordlist_size: int = 0
    directories: list[FuzzResult] = Field(default_factory=list)
    files: list[FuzzResult] = Field(default_factory=list)


class SensitiveFile(BaseModel):
    url: str
    status_code: int = 0
    content_length: int = 0
    category: str = ""
    risk: str = "medium"
    description: str = ""


class SensitiveFilesResult(BaseModel):
    target: str
    total_found: int = 0
    files: list[SensitiveFile] = Field(default_factory=list)


class WAFInfo(BaseModel):
    detected: bool = False
    name: str = ""
    confidence: str = ""
    evidence: list[str] = Field(default_factory=list)


class WAFDetectionResult(BaseModel):
    target: str
    waf: WAFInfo = Field(default_factory=WAFInfo)
    additional_wafs: list[WAFInfo] = Field(default_factory=list)
    bypass_suggestions: list[str] = Field(default_factory=list)


class VHostResult(BaseModel):
    hostname: str
    status_code: int = 0
    content_length: int = 0
    title: str = ""
    differs_from_default: bool = False


class VHostDiscoveryResult(BaseModel):
    target: str
    ip_address: str = ""
    total_found: int = 0
    vhosts: list[VHostResult] = Field(default_factory=list)


class CloudAsset(BaseModel):
    provider: str
    asset_type: str
    name: str
    url: str = ""
    status: str = ""
    public: bool = False
    region: str = ""


class CloudAssetResult(BaseModel):
    target: str
    total_found: int = 0
    assets: list[CloudAsset] = Field(default_factory=list)


class ScanReport(BaseModel):
    target: str
    scan_date: str = Field(default_factory=lambda: datetime.now().isoformat())
    scan_duration_seconds: float = 0.0
    modules_run: list[str] = Field(default_factory=list)
    subdomains: SubdomainScanResult | None = None
    ports: PortScanResult | None = None
    http_probe: HttpProbeScanResult | None = None
    ssl_tls: SSLScanResult | None = None
    crawl: CrawlScanResult | None = None
    js_recon: JSReconResult | None = None
    dns_recon: DNSReconResult | None = None
    headers: HeaderAnalysisResult | None = None
    tech: TechDetectionResult | None = None
    wayback: WaybackResult | None = None
    whois: WhoisResult | None = None
    subdomain_takeover: SubdomainTakeoverResult | None = None
    fuzzing: FuzzScanResult | None = None
    sensitive_files: SensitiveFilesResult | None = None
    waf: WAFDetectionResult | None = None
    vhosts: VHostDiscoveryResult | None = None
    cloud_assets: CloudAssetResult | None = None
