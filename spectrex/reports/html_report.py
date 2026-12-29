from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

from spectrex.core.models import ScanReport

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def save_html(report: ScanReport, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    b = _Builder(report)
    html = b.build()
    path.write_text(html)


def _esc(text) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class _Builder:
    def __init__(self, r: ScanReport):
        self.r = r
        self.findings: list[dict] = []
        self._collect_findings()

    def _collect_findings(self):
        r = self.r
        if r.ssl_tls and r.ssl_tls.vulnerabilities:
            for v in r.ssl_tls.vulnerabilities:
                self.findings.append({"severity": v.severity, "category": "SSL/TLS", "title": v.name, "detail": v.description})
        if r.ssl_tls and r.ssl_tls.certificate and r.ssl_tls.certificate.is_expired:
            self.findings.append({"severity": "critical", "category": "SSL/TLS", "title": "Expired Certificate", "detail": f"Certificate expired on {r.ssl_tls.certificate.not_after}"})
        if r.ssl_tls and r.ssl_tls.certificate and r.ssl_tls.certificate.is_self_signed:
            self.findings.append({"severity": "high", "category": "SSL/TLS", "title": "Self-Signed Certificate", "detail": "Certificate is not signed by a trusted CA"})
        if r.headers:
            for h in r.headers.headers:
                if not h.present:
                    sev = "high" if h.name in ("Strict-Transport-Security", "Content-Security-Policy") else "medium"
                    self.findings.append({"severity": sev, "category": "Headers", "title": f"Missing: {h.name}", "detail": f"Security header {h.name} is not set"})
            if r.headers.cors_misconfiguration:
                self.findings.append({"severity": "high", "category": "Headers", "title": "CORS Misconfiguration", "detail": r.headers.cors_misconfiguration})
        if r.js_recon and r.js_recon.secrets:
            for s in r.js_recon.secrets:
                self.findings.append({"severity": "high", "category": "JS Recon", "title": f"Exposed Secret: {s.type}", "detail": f"Found in {s.file.split('/')[-1]}"})
        if r.js_recon and r.js_recon.vulnerable_libraries:
            for v in r.js_recon.vulnerable_libraries:
                self.findings.append({"severity": "high", "category": "JS Recon", "title": f"Vulnerable Library: {v['library']}", "detail": f"Version {v['version']}, fix below {v['vulnerable_below']}"})
        if r.subdomain_takeover:
            for c in r.subdomain_takeover.candidates:
                if c.vulnerable:
                    self.findings.append({"severity": "critical", "category": "Takeover", "title": f"Subdomain Takeover: {c.subdomain}", "detail": f"CNAME {c.cname} -> {c.service}"})
        if r.sensitive_files:
            for f in r.sensitive_files.files:
                self.findings.append({"severity": f.risk if f.risk in _SEVERITY_ORDER else "info", "category": "Sensitive Files", "title": f.url, "detail": f.description})
        if r.waf and r.waf.waf and r.waf.waf.detected:
            self.findings.append({"severity": "info", "category": "WAF", "title": f"WAF Detected: {r.waf.waf.name}", "detail": f"Confidence: {r.waf.waf.confidence}"})
        if r.dns_recon and r.dns_recon.misconfigurations:
            for m in r.dns_recon.misconfigurations:
                self.findings.append({"severity": "medium", "category": "DNS", "title": "DNS Misconfiguration", "detail": m})
        self.findings.sort(key=lambda x: _SEVERITY_ORDER.get(x["severity"], 4))

    def _risk_score(self) -> str:
        counts = {}
        for f in self.findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        if counts.get("critical", 0) > 0:
            return "CRITICAL"
        if counts.get("high", 0) > 2:
            return "HIGH"
        if counts.get("high", 0) > 0:
            return "MEDIUM"
        if counts.get("medium", 0) > 0:
            return "LOW"
        return "INFORMATIONAL"

    def _severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            s = f["severity"]
            if s in counts:
                counts[s] += 1
        return counts

    def build(self) -> str:
        r = self.r
        risk = self._risk_score()
        sc = self._severity_counts()
        report_id = hashlib.md5(f"{r.target}{r.scan_date}".encode()).hexdigest()[:12].upper()
        try:
            dt = datetime.fromisoformat(r.scan_date[:19])
            date_str = dt.strftime("%B %d, %Y %H:%M UTC")
        except Exception:
            date_str = r.scan_date[:19]

        nav = self._nav()
        exec_summary = self._executive_summary(risk, sc, date_str, report_id)
        findings_tbl = self._findings_table()
        sections = []
        sections.append(self._subdomains())
        sections.append(self._ports())
        sections.append(self._http_probe())
        sections.append(self._ssl())
        sections.append(self._crawl())
        sections.append(self._js_recon())
        sections.append(self._dns())
        sections.append(self._headers())
        sections.append(self._tech())
        sections.append(self._wayback())
        sections.append(self._whois())
        sections.append(self._takeover())
        sections.append(self._fuzzing())
        sections.append(self._sensitive())
        sections.append(self._waf())
        sections.append(self._vhosts())
        sections.append(self._cloud())
        body = "\n".join(s for s in sections if s)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VAPT Report — {_esc(r.target)}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
:root {{
  --bg-page:#0b0e13; --bg-card:#12161e; --bg-header:#0e1118;
  --border:#1e2533; --border-light:#2a3245;
  --text:#e2e8f0; --text-muted:#8892a4; --text-heading:#f1f5f9;
  --accent:#dc2626; --accent-muted:rgba(220,38,38,0.12);
  --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#22c55e; --info:#3b82f6;
  --critical-bg:rgba(239,68,68,0.08); --high-bg:rgba(249,115,22,0.08);
  --medium-bg:rgba(234,179,8,0.06); --low-bg:rgba(34,197,94,0.06); --info-bg:rgba(59,130,246,0.06);
  --font: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  --mono: 'JetBrains Mono', 'Fira Code', monospace;
  --radius: 8px;
}}
*,*::before,*::after {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family:var(--font); background:var(--bg-page); color:var(--text); line-height:1.65; font-size:14px; }}
.report {{ max-width:1100px; margin:0 auto; padding:2rem 1.5rem; }}

/* Cover */
.cover {{ text-align:center; padding:4rem 2rem 3rem; border-bottom:1px solid var(--border); margin-bottom:2rem; }}
.cover-brand {{ display:inline-flex; align-items:center; gap:0.6rem; margin-bottom:1.5rem; }}
.cover-logo {{ width:36px; height:36px; background:var(--accent); border-radius:8px; display:flex; align-items:center; justify-content:center; }}
.cover-logo svg {{ width:20px; height:20px; fill:#fff; }}
.cover-brand-name {{ font-size:1.1rem; font-weight:700; color:var(--text-heading); letter-spacing:0.05em; }}
.cover h1 {{ font-size:1.8rem; font-weight:700; color:var(--text-heading); margin-bottom:0.4rem; }}
.cover .target {{ font-size:1.3rem; color:var(--accent); font-weight:600; font-family:var(--mono); }}
.cover-meta {{ display:flex; gap:2rem; justify-content:center; margin-top:1.5rem; flex-wrap:wrap; }}
.cover-meta-item {{ font-size:0.8rem; color:var(--text-muted); }}
.cover-meta-item strong {{ color:var(--text); font-weight:600; }}

/* Risk badge */
.risk-banner {{ display:flex; align-items:center; justify-content:center; gap:1.5rem; padding:1rem 1.5rem; border-radius:var(--radius); margin-bottom:2rem; }}
.risk-CRITICAL {{ background:var(--critical-bg); border:1px solid rgba(239,68,68,0.3); }}
.risk-HIGH {{ background:var(--high-bg); border:1px solid rgba(249,115,22,0.3); }}
.risk-MEDIUM {{ background:var(--medium-bg); border:1px solid rgba(234,179,8,0.25); }}
.risk-LOW {{ background:var(--low-bg); border:1px solid rgba(34,197,94,0.25); }}
.risk-INFORMATIONAL {{ background:var(--info-bg); border:1px solid rgba(59,130,246,0.25); }}
.risk-label {{ font-size:0.75rem; text-transform:uppercase; letter-spacing:0.1em; color:var(--text-muted); font-weight:600; }}
.risk-value {{ font-size:1.4rem; font-weight:700; }}
.risk-CRITICAL .risk-value {{ color:var(--critical); }}
.risk-HIGH .risk-value {{ color:var(--high); }}
.risk-MEDIUM .risk-value {{ color:var(--medium); }}
.risk-LOW .risk-value {{ color:var(--low); }}
.risk-INFORMATIONAL .risk-value {{ color:var(--info); }}

/* Severity chips */
.sev-row {{ display:flex; gap:0.5rem; flex-wrap:wrap; }}
.sev-chip {{ display:inline-flex; align-items:center; gap:0.4rem; padding:0.3rem 0.7rem; border-radius:999px; font-size:0.75rem; font-weight:600; }}
.sev-critical {{ background:var(--critical-bg); color:var(--critical); border:1px solid rgba(239,68,68,0.3); }}
.sev-high {{ background:var(--high-bg); color:var(--high); border:1px solid rgba(249,115,22,0.3); }}
.sev-medium {{ background:var(--medium-bg); color:var(--medium); border:1px solid rgba(234,179,8,0.25); }}
.sev-low {{ background:var(--low-bg); color:var(--low); border:1px solid rgba(34,197,94,0.25); }}
.sev-info {{ background:var(--info-bg); color:var(--info); border:1px solid rgba(59,130,246,0.25); }}

/* Nav */
.toc {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:1rem 1.5rem; margin-bottom:2rem; }}
.toc-title {{ font-size:0.7rem; text-transform:uppercase; letter-spacing:0.1em; color:var(--text-muted); font-weight:600; margin-bottom:0.6rem; }}
.toc a {{ color:var(--text); text-decoration:none; font-size:0.82rem; margin-right:1.2rem; display:inline-block; padding:0.2rem 0; }}
.toc a:hover {{ color:var(--accent); }}

/* Stat cards */
.stat-grid {{ display:grid; grid-template-columns:repeat(auto-fill, minmax(150px, 1fr)); gap:0.75rem; margin:1.5rem 0; }}
.stat-card {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:1rem; text-align:center; }}
.stat-val {{ font-size:1.6rem; font-weight:700; color:var(--text-heading); font-family:var(--mono); }}
.stat-lbl {{ font-size:0.7rem; text-transform:uppercase; letter-spacing:0.08em; color:var(--text-muted); font-weight:600; margin-top:0.2rem; }}

/* Sections */
.section {{ margin-bottom:2.5rem; }}
.section-head {{ display:flex; align-items:center; gap:0.6rem; padding-bottom:0.6rem; border-bottom:2px solid var(--border); margin-bottom:1rem; }}
.section-head h2 {{ font-size:1.1rem; font-weight:700; color:var(--text-heading); }}
.section-head .count {{ font-size:0.75rem; background:var(--accent-muted); color:var(--accent); padding:0.15rem 0.6rem; border-radius:999px; font-weight:600; }}
.section-head .count-neutral {{ background:rgba(99,102,241,0.1); color:#818cf8; }}

/* Table */
.tbl-wrap {{ overflow-x:auto; border:1px solid var(--border); border-radius:var(--radius); }}
table {{ width:100%; border-collapse:collapse; font-size:0.82rem; }}
thead th {{ background:var(--bg-header); color:var(--text-muted); font-size:0.7rem; text-transform:uppercase; letter-spacing:0.06em; font-weight:600; padding:0.65rem 0.8rem; text-align:left; border-bottom:1px solid var(--border); white-space:nowrap; }}
td {{ padding:0.55rem 0.8rem; border-bottom:1px solid var(--border); vertical-align:top; }}
tr:last-child td {{ border-bottom:none; }}
tr:hover td {{ background:rgba(220,38,38,0.03); }}
code {{ font-family:var(--mono); font-size:0.78rem; background:rgba(255,255,255,0.04); padding:0.1rem 0.35rem; border-radius:4px; }}

/* Cards */
.card {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:1.25rem; margin-bottom:0.75rem; }}
.card h3 {{ font-size:0.95rem; font-weight:600; color:var(--text-heading); margin-bottom:0.5rem; }}
.card p {{ font-size:0.82rem; color:var(--text-muted); margin-bottom:0.3rem; }}
.card p strong {{ color:var(--text); }}
.kv-row {{ display:flex; gap:0.5rem; font-size:0.82rem; padding:0.25rem 0; border-bottom:1px solid var(--border); }}
.kv-row:last-child {{ border-bottom:none; }}
.kv-label {{ width:140px; min-width:140px; color:var(--text-muted); font-weight:500; }}
.kv-value {{ color:var(--text); flex:1; word-break:break-all; }}

/* Findings table */
.finding-row td:first-child {{ width:90px; }}

/* Badge */
.badge {{ display:inline-block; padding:0.12rem 0.5rem; border-radius:999px; font-size:0.7rem; font-weight:600; }}
.badge-critical {{ background:var(--critical); color:#fff; }}
.badge-high {{ background:var(--high); color:#fff; }}
.badge-medium {{ background:var(--medium); color:#000; }}
.badge-low {{ background:var(--low); color:#000; }}
.badge-info {{ background:var(--info); color:#fff; }}
.badge-open {{ background:var(--low); color:#000; }}
.badge-ok {{ background:rgba(34,197,94,0.15); color:var(--low); border:1px solid rgba(34,197,94,0.3); }}
.badge-warn {{ background:rgba(234,179,8,0.12); color:var(--medium); border:1px solid rgba(234,179,8,0.25); }}
.badge-fail {{ background:rgba(239,68,68,0.12); color:var(--critical); border:1px solid rgba(239,68,68,0.3); }}

ul.compact {{ list-style:none; padding:0; }}
ul.compact li {{ font-size:0.82rem; padding:0.2rem 0; color:var(--text-muted); }}
ul.compact li::before {{ content:"\\2022"; color:var(--accent); margin-right:0.5rem; }}

.footer {{ text-align:center; color:var(--text-muted); font-size:0.75rem; margin-top:3rem; padding-top:1.5rem; border-top:1px solid var(--border); }}
.footer strong {{ color:var(--text); }}

@media print {{
  body {{ background:#fff; color:#111; font-size:11px; }}
  .report {{ max-width:100%; padding:0; }}
  .cover {{ padding:2rem 0 1rem; }}
  .toc {{ display:none; }}
  .section {{ break-inside:avoid; }}
  .risk-banner {{ border:2px solid #333; }}
  tr:hover td {{ background:none; }}
}}
</style>
</head>
<body>
<div class="report">

<div class="cover">
  <div class="cover-brand">
    <div class="cover-logo"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="none" stroke="#fff" stroke-width="2"/><path d="M12 8v4M12 16h.01" stroke="#fff" stroke-width="2" stroke-linecap="round"/></svg></div>
    <span class="cover-brand-name">SPECTREX</span>
  </div>
  <h1>Vulnerability Assessment &amp; Penetration Testing</h1>
  <p style="font-size:0.9rem; color:var(--text-muted); margin-bottom:0.8rem;">Reconnaissance Report</p>
  <p class="target">{_esc(r.target)}</p>
  <div class="cover-meta">
    <span class="cover-meta-item"><strong>Report ID:</strong> RCX-{report_id}</span>
    <span class="cover-meta-item"><strong>Date:</strong> {date_str}</span>
    <span class="cover-meta-item"><strong>Duration:</strong> {r.scan_duration_seconds}s</span>
    <span class="cover-meta-item"><strong>Modules:</strong> {len(r.modules_run)}</span>
  </div>
</div>

<div class="risk-banner risk-{risk}">
  <div>
    <div class="risk-label">Overall Risk Rating</div>
    <div class="risk-value">{risk}</div>
  </div>
  <div class="sev-row">
    <span class="sev-chip sev-critical">{sc['critical']} Critical</span>
    <span class="sev-chip sev-high">{sc['high']} High</span>
    <span class="sev-chip sev-medium">{sc['medium']} Medium</span>
    <span class="sev-chip sev-low">{sc['low']} Low</span>
    <span class="sev-chip sev-info">{sc['info']} Info</span>
  </div>
</div>

{nav}
{exec_summary}
{findings_tbl}
{body}

<div class="footer">
  Generated by <strong>Spectrex v1.1.0</strong> &mdash; Automated VAPT Reconnaissance Platform<br>
  Developed by <strong>Advait Khatu</strong><br>
  This report is confidential and intended for authorized personnel only.
</div>

</div>
</body>
</html>"""

    def _nav(self) -> str:
        r = self.r
        links = []
        links.append(('<a href="#summary">Executive Summary</a>'))
        if self.findings:
            links.append('<a href="#findings">Findings</a>')
        mapping = [
            (r.subdomains, "subdomains", "Subdomains"), (r.ports, "ports", "Ports"),
            (r.http_probe, "http", "HTTP"), (r.ssl_tls, "ssl", "SSL/TLS"),
            (r.crawl, "crawl", "Crawler"), (r.js_recon, "js", "JS Recon"),
            (r.dns_recon, "dns", "DNS"), (r.headers, "headers", "Headers"),
            (r.tech, "tech", "Tech"), (r.wayback, "wayback", "Wayback"),
            (r.whois, "whois", "WHOIS"), (r.subdomain_takeover, "takeover", "Takeover"),
            (r.fuzzing, "fuzzing", "Fuzzing"), (r.sensitive_files, "sensitive", "Sensitive"),
            (r.waf, "waf", "WAF"), (r.vhosts, "vhosts", "VHosts"),
            (r.cloud_assets, "cloud", "Cloud"),
        ]
        for obj, anchor, label in mapping:
            if obj:
                links.append(f'<a href="#{anchor}">{label}</a>')
        return f'<div class="toc"><div class="toc-title">Table of Contents</div>{"".join(links)}</div>'

    def _executive_summary(self, risk, sc, date_str, report_id) -> str:
        r = self.r
        stats = []
        if r.subdomains:
            stats.append(("Subdomains", r.subdomains.total_found))
        if r.ports:
            stats.append(("Open Ports", r.ports.total_open))
        if r.http_probe:
            alive = sum(1 for x in r.http_probe.results if x.status_code > 0)
            stats.append(("Live Hosts", alive))
        if r.ssl_tls:
            stats.append(("SSL Vulns", len(r.ssl_tls.vulnerabilities)))
        if r.crawl:
            stats.append(("Pages", r.crawl.total_pages))
        if r.js_recon:
            stats.append(("JS Secrets", len(r.js_recon.secrets)))
        if r.headers:
            stats.append(("Missing Hdrs", len(r.headers.missing_headers)))
        if r.subdomain_takeover:
            stats.append(("Takeover", r.subdomain_takeover.total_vulnerable))
        if r.fuzzing:
            stats.append(("Fuzz Paths", r.fuzzing.total_found))
        if r.sensitive_files:
            stats.append(("Sensitive", r.sensitive_files.total_found))
        if r.vhosts:
            stats.append(("VHosts", r.vhosts.total_found))
        if r.cloud_assets:
            stats.append(("Cloud", r.cloud_assets.total_found))

        cards = "".join(f'<div class="stat-card"><div class="stat-val">{v}</div><div class="stat-lbl">{_esc(l)}</div></div>' for l, v in stats)
        scope = ", ".join(r.modules_run)
        return f"""<div class="section" id="summary">
<div class="section-head"><h2>Executive Summary</h2></div>
<div class="card">
<p>An automated reconnaissance assessment was performed against <strong>{_esc(r.target)}</strong> on {date_str}. The assessment covered {len(r.modules_run)} module(s): <code>{_esc(scope)}</code>.</p>
<p style="margin-top:0.4rem;">A total of <strong>{len(self.findings)}</strong> finding(s) were identified, with an overall risk rating of <strong>{risk}</strong>. {sc['critical']} critical, {sc['high']} high, {sc['medium']} medium, {sc['low']} low, and {sc['info']} informational issues were found.</p>
</div>
<div class="stat-grid">{cards}</div>
</div>"""

    def _findings_table(self) -> str:
        if not self.findings:
            return ""
        rows = ""
        for i, f in enumerate(self.findings, 1):
            rows += f'<tr class="finding-row"><td><span class="badge badge-{f["severity"]}">{f["severity"].upper()}</span></td><td><strong>{_esc(f["category"])}</strong></td><td>{_esc(f["title"])}</td><td style="color:var(--text-muted)">{_esc(f["detail"][:120])}</td></tr>'
        return f"""<div class="section" id="findings">
<div class="section-head"><h2>Consolidated Findings</h2><span class="count">{len(self.findings)}</span></div>
<div class="tbl-wrap"><table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table></div>
</div>"""

    def _subdomains(self) -> str:
        r = self.r
        if not r.subdomains or not r.subdomains.subdomains:
            return ""
        sources = {}
        for s in r.subdomains.subdomains:
            sources[s.source] = sources.get(s.source, 0) + 1
        src_chips = " ".join(f'<span class="sev-chip sev-info">{_esc(k)}: {v}</span>' for k, v in sorted(sources.items(), key=lambda x: -x[1]))
        rows = ""
        for s in r.subdomains.subdomains:
            rows += f"<tr><td><code>{_esc(s.subdomain)}</code></td><td><code>{_esc(', '.join(s.ip_addresses))}</code></td><td>{_esc(s.source)}</td></tr>"
        return f"""<div class="section" id="subdomains">
<div class="section-head"><h2>Subdomain Enumeration</h2><span class="count">{r.subdomains.total_found}</span></div>
<p style="margin-bottom:0.75rem; font-size:0.82rem; color:var(--text-muted);">Sources: {src_chips}</p>
<div class="tbl-wrap"><table><thead><tr><th>Subdomain</th><th>IP Addresses</th><th>Source</th></tr></thead><tbody>{rows}</tbody></table></div>
</div>"""

    def _ports(self) -> str:
        r = self.r
        if not r.ports or not r.ports.ports:
            return ""
        rows = ""
        for p in r.ports.ports:
            rows += f'<tr><td><strong>{p.port}</strong></td><td><span class="badge badge-open">{p.state}</span></td><td>{_esc(p.service)}</td><td><code>{_esc(p.banner[:80])}</code></td></tr>'
        return f"""<div class="section" id="ports">
<div class="section-head"><h2>Port Scan</h2><span class="count">{r.ports.total_open} open</span></div>
<p style="margin-bottom:0.75rem; font-size:0.82rem; color:var(--text-muted);">Target IP: <code>{_esc(r.ports.ip_address)}</code></p>
<div class="tbl-wrap"><table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr></thead><tbody>{rows}</tbody></table></div>
</div>"""

    def _http_probe(self) -> str:
        r = self.r
        if not r.http_probe or not r.http_probe.results:
            return ""
        rows = ""
        for h in r.http_probe.results:
            badge = "ok" if 200 <= h.status_code < 400 else "warn" if h.status_code < 500 else "fail"
            code_display = str(h.status_code) if h.status_code > 0 else "Failed"
            rows += f'<tr><td><code>{_esc(h.url)}</code></td><td><span class="badge badge-{badge}">{code_display}</span></td><td>{h.response_time_ms:.0f}ms</td><td>{_esc(h.server)}</td></tr>'
        return f"""<div class="section" id="http">
<div class="section-head"><h2>HTTP Probe</h2><span class="count">{r.http_probe.total_probed}</span></div>
<div class="tbl-wrap"><table><thead><tr><th>URL</th><th>Status</th><th>Response Time</th><th>Server</th></tr></thead><tbody>{rows}</tbody></table></div>
</div>"""

    def _ssl(self) -> str:
        r = self.r
        if not r.ssl_tls:
            return ""
        s = r.ssl_tls
        parts = [f'<div class="section" id="ssl"><div class="section-head"><h2>SSL/TLS Analysis</h2></div>']
        if s.certificate:
            c = s.certificate
            expired = ' <span class="badge badge-critical">EXPIRED</span>' if c.is_expired else ""
            self_signed = ' <span class="badge badge-high">SELF-SIGNED</span>' if c.is_self_signed else ""
            parts.append(f"""<div class="card"><h3>Certificate Details{expired}{self_signed}</h3>
<div class="kv-row"><span class="kv-label">Subject</span><span class="kv-value">{_esc(c.subject)}</span></div>
<div class="kv-row"><span class="kv-label">Issuer</span><span class="kv-value">{_esc(c.issuer)}</span></div>
<div class="kv-row"><span class="kv-label">Valid From</span><span class="kv-value">{_esc(c.not_before)}</span></div>
<div class="kv-row"><span class="kv-label">Valid Until</span><span class="kv-value">{_esc(c.not_after)}</span></div>
<div class="kv-row"><span class="kv-label">SANs</span><span class="kv-value"><code>{_esc(', '.join(c.sans[:10]))}</code></span></div>
<div class="kv-row"><span class="kv-label">SHA-256</span><span class="kv-value"><code>{_esc(c.fingerprint_sha256[:40])}...</code></span></div>
</div>""")
        if s.supported_protocols:
            chips = ""
            for p in s.supported_protocols:
                cls = "sev-low" if "1.3" in p or "1.2" in p else "sev-high"
                chips += f' <span class="sev-chip {cls}">{_esc(p)}</span>'
            parts.append(f'<p style="margin:0.75rem 0; font-size:0.85rem;"><strong>Protocols:</strong>{chips}</p>')
        if s.vulnerabilities:
            rows = "".join(f'<tr><td><span class="badge badge-{v.severity}">{v.severity.upper()}</span></td><td>{_esc(v.name)}</td><td>{_esc(v.description)}</td></tr>' for v in s.vulnerabilities)
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Severity</th><th>Vulnerability</th><th>Description</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _crawl(self) -> str:
        r = self.r
        if not r.crawl:
            return ""
        c = r.crawl
        parts = [f'<div class="section" id="crawl"><div class="section-head"><h2>Web Crawler</h2><span class="count">{c.total_pages} pages</span></div>']
        parts.append(f"""<div class="stat-grid">
<div class="stat-card"><div class="stat-val">{len(c.all_internal_links)}</div><div class="stat-lbl">Internal</div></div>
<div class="stat-card"><div class="stat-val">{len(c.all_external_links)}</div><div class="stat-lbl">External</div></div>
<div class="stat-card"><div class="stat-val">{len(c.all_emails)}</div><div class="stat-lbl">Emails</div></div>
<div class="stat-card"><div class="stat-val">{len(c.all_js_files)}</div><div class="stat-lbl">JS Files</div></div>
</div>""")
        if c.all_emails:
            items = "".join(f"<li>{_esc(e)}</li>" for e in c.all_emails[:20])
            parts.append(f'<div class="card"><h3>Emails Discovered</h3><ul class="compact">{items}</ul></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _js_recon(self) -> str:
        r = self.r
        if not r.js_recon:
            return ""
        j = r.js_recon
        parts = [f'<div class="section" id="js"><div class="section-head"><h2>JavaScript Recon</h2><span class="count">{j.total_files} files</span></div>']
        if j.secrets:
            rows = "".join(f'<tr><td><span class="badge badge-high">{_esc(s.type)}</span></td><td><code>{_esc(s.value[:60])}</code></td><td>{_esc(s.file.split("/")[-1])}</td><td>{s.line}</td></tr>' for s in j.secrets[:30])
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Type</th><th>Value</th><th>File</th><th>Line</th></tr></thead><tbody>{rows}</tbody></table></div>')
        if j.endpoints:
            rows = "".join(f'<tr><td><code>{_esc(e.url)}</code></td><td>{_esc(e.file.split("/")[-1])}</td></tr>' for e in j.endpoints[:30])
            parts.append(f'<h3 style="margin:1rem 0 0.5rem; font-size:0.9rem;">API Endpoints ({len(j.endpoints)})</h3><div class="tbl-wrap"><table><thead><tr><th>Endpoint</th><th>File</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _dns(self) -> str:
        r = self.r
        if not r.dns_recon:
            return ""
        d = r.dns_recon
        parts = [f'<div class="section" id="dns"><div class="section-head"><h2>DNS Reconnaissance</h2></div>']
        if d.records:
            rows = "".join(f"<tr><td><span class='badge badge-info'>{_esc(rec.record_type)}</span></td><td>{_esc(rec.name)}</td><td><code>{_esc(rec.value)}</code></td><td>{rec.ttl}</td></tr>" for rec in d.records)
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead><tbody>{rows}</tbody></table></div>')
        if d.misconfigurations:
            items = "".join(f'<li><span class="badge badge-medium">Warning</span> {_esc(m)}</li>' for m in d.misconfigurations)
            parts.append(f'<div class="card" style="margin-top:0.75rem;"><h3>Misconfigurations</h3><ul class="compact">{items}</ul></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _headers(self) -> str:
        r = self.r
        if not r.headers:
            return ""
        h = r.headers
        parts = [f'<div class="section" id="headers"><div class="section-head"><h2>Security Headers</h2><span class="count">Grade: {_esc(h.overall_grade)}</span></div>']
        rows = ""
        for hdr in h.headers:
            badge = "ok" if hdr.present and hdr.grade == "good" else "warn" if hdr.present else "fail"
            rows += f'<tr><td><strong>{_esc(hdr.name)}</strong></td><td><span class="badge badge-{badge}">{hdr.grade}</span></td><td><code>{_esc(hdr.value[:60]) if hdr.value else "Not set"}</code></td></tr>'
        parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Header</th><th>Status</th><th>Value</th></tr></thead><tbody>{rows}</tbody></table></div>')
        if h.cors_misconfiguration:
            parts.append(f'<div class="card" style="margin-top:0.75rem;"><span class="badge badge-high">CORS</span> {_esc(h.cors_misconfiguration)}</div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _tech(self) -> str:
        r = self.r
        if not r.tech:
            return ""
        t = r.tech
        parts = ['<div class="section" id="tech"><div class="section-head"><h2>Technology Stack</h2></div><div class="card">']
        for label, val in [("Web Server", t.web_server), ("CMS", t.cms), ("CDN", t.cdn),
                           ("Frameworks", ", ".join(t.frameworks)), ("Languages", ", ".join(t.programming_languages))]:
            if val:
                parts.append(f'<div class="kv-row"><span class="kv-label">{label}</span><span class="kv-value">{_esc(val)}</span></div>')
        parts.append("</div></div>")
        return "\n".join(parts)

    def _wayback(self) -> str:
        r = self.r
        if not r.wayback:
            return ""
        w = r.wayback
        parts = [f'<div class="section" id="wayback"><div class="section-head"><h2>Wayback Machine</h2><span class="count">{w.total_urls} URLs</span></div>']
        if w.interesting_files:
            rows = "".join(f"<tr><td><code>{_esc(f.url)}</code></td><td>{_esc(f.timestamp)}</td><td>{_esc(f.status_code)}</td></tr>" for f in w.interesting_files[:50])
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>URL</th><th>Timestamp</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _whois(self) -> str:
        r = self.r
        if not r.whois:
            return ""
        w = r.whois
        parts = ['<div class="section" id="whois"><div class="section-head"><h2>WHOIS Information</h2></div><div class="card">']
        for label, val in [("Domain", w.domain_name), ("Registrar", w.registrar),
                           ("Created", w.creation_date), ("Expires", w.expiration_date),
                           ("Organization", w.org), ("Country", w.country),
                           ("Nameservers", ", ".join(w.nameservers[:4]))]:
            if val:
                parts.append(f'<div class="kv-row"><span class="kv-label">{label}</span><span class="kv-value">{_esc(val)}</span></div>')
        parts.append("</div></div>")
        return "\n".join(parts)

    def _takeover(self) -> str:
        r = self.r
        if not r.subdomain_takeover:
            return ""
        t = r.subdomain_takeover
        parts = [f'<div class="section" id="takeover"><div class="section-head"><h2>Subdomain Takeover</h2><span class="count">{t.total_vulnerable} vulnerable</span></div>']
        if t.candidates:
            rows = ""
            for c in t.candidates:
                badge = "critical" if c.vulnerable else "info"
                rows += f'<tr><td><code>{_esc(c.subdomain)}</code></td><td><code>{_esc(c.cname)}</code></td><td>{_esc(c.service)}</td><td><span class="badge badge-{badge}">{"VULNERABLE" if c.vulnerable else "Safe"}</span></td><td style="color:var(--text-muted)">{_esc(c.evidence)}</td></tr>'
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Subdomain</th><th>CNAME</th><th>Service</th><th>Status</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _fuzzing(self) -> str:
        r = self.r
        if not r.fuzzing:
            return ""
        f = r.fuzzing
        parts = [f'<div class="section" id="fuzzing"><div class="section-head"><h2>Directory Fuzzing</h2><span class="count">{f.total_found} found</span></div>']
        if f.results:
            rows = ""
            for res in f.results[:50]:
                badge = "ok" if 200 <= res.status_code < 300 else "warn" if res.status_code < 400 else "fail"
                redirect = f' <code>{_esc(res.redirect_url)}</code>' if res.redirect_url else ''
                rows += f'<tr><td><code>{_esc(res.url)}</code></td><td><span class="badge badge-{badge}">{res.status_code}</span></td><td>{res.content_length}</td><td>{res.response_time_ms:.0f}ms</td><td>{redirect}</td></tr>'
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Path</th><th>Status</th><th>Size</th><th>Time</th><th>Redirect</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _sensitive(self) -> str:
        r = self.r
        if not r.sensitive_files:
            return ""
        s = r.sensitive_files
        parts = [f'<div class="section" id="sensitive"><div class="section-head"><h2>Sensitive Files</h2><span class="count">{s.total_found} found</span></div>']
        if s.files:
            rows = ""
            for f in s.files:
                badge = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(f.risk, "info")
                rows += f'<tr><td><span class="badge badge-{badge}">{_esc(f.risk.upper())}</span></td><td><code>{_esc(f.url)}</code></td><td>{f.content_length}</td><td>{_esc(f.category)}</td><td style="color:var(--text-muted)">{_esc(f.description)}</td></tr>'
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Risk</th><th>Path</th><th>Size</th><th>Category</th><th>Description</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _waf(self) -> str:
        r = self.r
        if not r.waf:
            return ""
        w = r.waf
        parts = ['<div class="section" id="waf"><div class="section-head"><h2>WAF Detection</h2></div>']
        if w.waf and w.waf.detected:
            evidence = "".join(f"<li>{_esc(e)}</li>" for e in (w.waf.evidence or []))
            parts.append(f'<div class="card"><h3>{_esc(w.waf.name)} <span class="badge badge-info">{_esc(w.waf.confidence)}</span></h3><ul class="compact">{evidence}</ul></div>')
            if w.bypass_suggestions:
                items = "".join(f"<li>{_esc(s)}</li>" for s in w.bypass_suggestions)
                parts.append(f'<div class="card"><h3>Bypass Suggestions</h3><ul class="compact">{items}</ul></div>')
        else:
            parts.append('<div class="card"><p>No WAF detected on the target.</p></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _vhosts(self) -> str:
        r = self.r
        if not r.vhosts:
            return ""
        v = r.vhosts
        parts = [f'<div class="section" id="vhosts"><div class="section-head"><h2>Virtual Hosts</h2><span class="count">{v.total_found} found</span></div>']
        if v.ip_address:
            parts.append(f'<p style="margin-bottom:0.75rem; font-size:0.82rem; color:var(--text-muted);">IP: <code>{_esc(v.ip_address)}</code></p>')
        if v.vhosts:
            rows = "".join(f'<tr><td><code>{_esc(vh.hostname)}</code></td><td><span class="badge badge-ok">{vh.status_code}</span></td><td>{vh.content_length}</td><td>{_esc(vh.title)}</td></tr>' for vh in v.vhosts)
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Hostname</th><th>Status</th><th>Size</th><th>Title</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)

    def _cloud(self) -> str:
        r = self.r
        if not r.cloud_assets:
            return ""
        c = r.cloud_assets
        parts = [f'<div class="section" id="cloud"><div class="section-head"><h2>Cloud Assets</h2><span class="count">{c.total_found} found</span></div>']
        if c.assets:
            rows = ""
            for a in c.assets:
                badge = "critical" if a.public else "ok"
                rows += f'<tr><td>{_esc(a.provider)}</td><td>{_esc(a.asset_type)}</td><td><code>{_esc(a.name)}</code></td><td><span class="badge badge-{badge}">{"PUBLIC" if a.public else "Private"}</span></td><td>{_esc(a.status)}</td><td>{_esc(a.region)}</td></tr>'
            parts.append(f'<div class="tbl-wrap"><table><thead><tr><th>Provider</th><th>Type</th><th>Name</th><th>Access</th><th>Status</th><th>Region</th></tr></thead><tbody>{rows}</tbody></table></div>')
        parts.append("</div>")
        return "\n".join(parts)
