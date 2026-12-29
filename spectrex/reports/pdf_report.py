from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

from fpdf import FPDF

from spectrex.core.models import ScanReport

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_COLORS = {
    "critical": (239, 68, 68), "high": (249, 115, 22), "medium": (234, 179, 8),
    "low": (34, 197, 94), "info": (59, 130, 246),
}


def _sanitize(text: str) -> str:
    replacements = {
        "\u2014": "--", "\u2013": "-", "\u2018": "'", "\u2019": "'",
        "\u201c": '"', "\u201d": '"', "\u2026": "...", "\u2022": "*",
        "\u00a0": " ", "\u2192": "->", "\u00b7": ".",
    }
    for char, repl in replacements.items():
        text = text.replace(char, repl)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _cell(pdf: FPDF, w, h, text, **kwargs):
    pdf.cell(w, h, _sanitize(str(text)), **kwargs)


def save_pdf(report: ScanReport, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf = _ReconPDF(report)
    pdf.generate()
    pdf.output(str(path))


class _ReconPDF(FPDF):
    def __init__(self, report: ScanReport):
        super().__init__()
        self.r = report
        self.set_auto_page_break(auto=True, margin=20)
        self.findings: list[dict] = []
        self._collect_findings()

    def header(self):
        self.set_font("Helvetica", "B", 7)
        self.set_text_color(140, 140, 140)
        _cell(self, 0, 5, f"SPECTREX  |  VAPT Reconnaissance Report  |  {self.r.target}  |  CONFIDENTIAL", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(220, 38, 38)
        self.set_line_width(0.3)
        self.line(10, self.get_y() + 1, 200, self.get_y() + 1)
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "", 7)
        self.set_text_color(140, 140, 140)
        _cell(self, 95, 5, "Spectrex v1.1.0 | Advait Khatu")
        _cell(self, 95, 5, f"Page {self.page_no()}/{{nb}}", align="R")

    def _collect_findings(self):
        r = self.r
        if r.ssl_tls and r.ssl_tls.vulnerabilities:
            for v in r.ssl_tls.vulnerabilities:
                self.findings.append({"severity": v.severity, "category": "SSL/TLS", "title": v.name, "detail": v.description})
        if r.ssl_tls and r.ssl_tls.certificate and r.ssl_tls.certificate.is_expired:
            self.findings.append({"severity": "critical", "category": "SSL/TLS", "title": "Expired Certificate", "detail": f"Certificate expired on {r.ssl_tls.certificate.not_after}"})
        if r.headers:
            for h in r.headers.headers:
                if not h.present:
                    sev = "high" if h.name in ("Strict-Transport-Security", "Content-Security-Policy") else "medium"
                    self.findings.append({"severity": sev, "category": "Headers", "title": f"Missing: {h.name}", "detail": f"{h.name} not set"})
            if r.headers.cors_misconfiguration:
                self.findings.append({"severity": "high", "category": "Headers", "title": "CORS Misconfiguration", "detail": r.headers.cors_misconfiguration})
        if r.js_recon and r.js_recon.secrets:
            for s in r.js_recon.secrets:
                self.findings.append({"severity": "high", "category": "JS Recon", "title": f"Exposed: {s.type}", "detail": f"File: {s.file.split('/')[-1]}"})
        if r.subdomain_takeover:
            for c in r.subdomain_takeover.candidates:
                if c.vulnerable:
                    self.findings.append({"severity": "critical", "category": "Takeover", "title": f"Takeover: {c.subdomain}", "detail": f"{c.cname} -> {c.service}"})
        if r.sensitive_files:
            for f in r.sensitive_files.files:
                self.findings.append({"severity": f.risk if f.risk in _SEVERITY_ORDER else "info", "category": "Sensitive", "title": f.url, "detail": f.description})
        if r.dns_recon and r.dns_recon.misconfigurations:
            for m in r.dns_recon.misconfigurations:
                self.findings.append({"severity": "medium", "category": "DNS", "title": "Misconfiguration", "detail": m})
        self.findings.sort(key=lambda x: _SEVERITY_ORDER.get(x["severity"], 4))

    def _severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            s = f["severity"]
            if s in counts:
                counts[s] += 1
        return counts

    def _risk_score(self) -> str:
        sc = self._severity_counts()
        if sc["critical"] > 0:
            return "CRITICAL"
        if sc["high"] > 2:
            return "HIGH"
        if sc["high"] > 0:
            return "MEDIUM"
        if sc["medium"] > 0:
            return "LOW"
        return "INFORMATIONAL"

    def _section_title(self, title: str, subtitle: str = ""):
        self.ln(4)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(220, 38, 38)
        _cell(self, 0, 8, title, new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(220, 38, 38)
        self.set_line_width(0.5)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(2)
        if subtitle:
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120, 120, 120)
            _cell(self, 0, 5, subtitle, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(40, 40, 40)
        self.ln(2)

    def _table_head(self, cols: list[str], widths: list[int]):
        self.set_font("Helvetica", "B", 7)
        self.set_fill_color(15, 23, 42)
        self.set_text_color(200, 200, 200)
        for col, w in zip(cols, widths):
            _cell(self, w, 6, col.upper(), border=0, fill=True)
        self.ln()
        self.set_text_color(40, 40, 40)

    def _table_row(self, values: list[str], widths: list[int], highlight: bool = False):
        self.set_font("Helvetica", "", 7)
        if highlight:
            self.set_fill_color(255, 245, 245)
        else:
            self.set_fill_color(248, 250, 252)
        for val, w in zip(values, widths):
            _cell(self, w, 5.5, str(val)[:int(w * 0.6)], border=0, fill=highlight)
        self.ln()

    def _sev_badge(self, severity: str, x: float, y: float, w: float = 18):
        color = _SEV_COLORS.get(severity, (100, 100, 100))
        self.set_fill_color(*color)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 6)
        self.set_xy(x, y)
        _cell(self, w, 5, severity.upper(), fill=True, align="C")
        self.set_text_color(40, 40, 40)

    def _kv_line(self, label: str, value: str):
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(100, 100, 100)
        _cell(self, 38, 5, label + ":")
        self.set_font("Helvetica", "", 8)
        self.set_text_color(40, 40, 40)
        _cell(self, 0, 5, str(value)[:90], new_x="LMARGIN", new_y="NEXT")

    def generate(self):
        self.alias_nb_pages()
        self._cover_page()
        self._executive_summary()
        if self.findings:
            self._findings_page()
        self._detail_sections()

    def _cover_page(self):
        self.add_page()
        self.ln(35)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(220, 38, 38)
        _cell(self, 0, 7, "SPECTREX", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(5)
        self.set_font("Helvetica", "B", 26)
        self.set_text_color(20, 20, 20)
        _cell(self, 0, 14, "Vulnerability Assessment &", align="C", new_x="LMARGIN", new_y="NEXT")
        _cell(self, 0, 14, "Penetration Testing Report", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(4)
        self.set_font("Helvetica", "", 11)
        self.set_text_color(100, 100, 100)
        _cell(self, 0, 8, "Reconnaissance Phase", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(12)
        self.set_draw_color(220, 38, 38)
        self.set_line_width(0.8)
        self.line(70, self.get_y(), 140, self.get_y())
        self.ln(12)
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(220, 38, 38)
        _cell(self, 0, 10, self.r.target, align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(15)

        report_id = hashlib.md5(f"{self.r.target}{self.r.scan_date}".encode()).hexdigest()[:12].upper()
        try:
            dt = datetime.fromisoformat(self.r.scan_date[:19])
            date_str = dt.strftime("%B %d, %Y")
        except Exception:
            date_str = self.r.scan_date[:19]

        self.set_font("Helvetica", "", 9)
        self.set_text_color(80, 80, 80)
        for label, val in [
            ("Report ID", f"RCX-{report_id}"),
            ("Date", date_str),
            ("Duration", f"{self.r.scan_duration_seconds} seconds"),
            ("Modules", ", ".join(self.r.modules_run)),
            ("Classification", "CONFIDENTIAL"),
        ]:
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(80, 80, 80)
            x = 55
            self.set_x(x)
            _cell(self, 35, 6, label)
            self.set_font("Helvetica", "", 9)
            self.set_text_color(40, 40, 40)
            _cell(self, 0, 6, val, new_x="LMARGIN", new_y="NEXT")

        self.ln(20)
        self.set_font("Helvetica", "", 7)
        self.set_text_color(140, 140, 140)
        _cell(self, 0, 5, "Developed by Advait Khatu", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(3)
        _cell(self, 0, 5, "This report is confidential and intended for authorized personnel only.", align="C", new_x="LMARGIN", new_y="NEXT")
        _cell(self, 0, 5, "Unauthorized distribution is prohibited.", align="C", new_x="LMARGIN", new_y="NEXT")

    def _executive_summary(self):
        self.add_page()
        self._section_title("Executive Summary")
        risk = self._risk_score()
        sc = self._severity_counts()

        self.set_font("Helvetica", "", 9)
        self.set_text_color(60, 60, 60)
        scope = ", ".join(self.r.modules_run)
        _cell(self, 0, 5, f"An automated reconnaissance assessment was performed against {self.r.target}.", new_x="LMARGIN", new_y="NEXT")
        _cell(self, 0, 5, f"The assessment covered {len(self.r.modules_run)} modules: {scope}.", new_x="LMARGIN", new_y="NEXT")
        _cell(self, 0, 5, f"A total of {len(self.findings)} findings were identified.", new_x="LMARGIN", new_y="NEXT")
        self.ln(4)

        self.set_font("Helvetica", "B", 9)
        self.set_text_color(40, 40, 40)
        _cell(self, 35, 6, "Overall Risk:")
        color = _SEV_COLORS.get(risk.lower(), (100, 100, 100))
        self.set_text_color(*color)
        self.set_font("Helvetica", "B", 12)
        _cell(self, 0, 6, risk, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

        self.set_text_color(40, 40, 40)
        self.set_font("Helvetica", "B", 8)
        _cell(self, 0, 5, "SEVERITY DISTRIBUTION", new_x="LMARGIN", new_y="NEXT")
        self.ln(1)
        y = self.get_y()
        x = 10
        for sev, label in [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("info", "Info")]:
            count = sc.get(sev, 0)
            color = _SEV_COLORS[sev]
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.set_font("Helvetica", "B", 7)
            self.set_xy(x, y)
            _cell(self, 32, 6, f"{label}: {count}", fill=True, align="C")
            x += 34
        self.set_text_color(40, 40, 40)
        self.ln(10)

        self._section_title("Key Statistics")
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
            stats.append(("SSL Vulnerabilities", len(r.ssl_tls.vulnerabilities)))
        if r.crawl:
            stats.append(("Pages Crawled", r.crawl.total_pages))
        if r.js_recon:
            stats.append(("JS Secrets", len(r.js_recon.secrets)))
        if r.headers:
            stats.append(("Missing Headers", len(r.headers.missing_headers)))
        if r.subdomain_takeover:
            stats.append(("Takeover Risks", r.subdomain_takeover.total_vulnerable))
        if r.fuzzing:
            stats.append(("Fuzzed Paths", r.fuzzing.total_found))
        if r.sensitive_files:
            stats.append(("Sensitive Files", r.sensitive_files.total_found))
        for label, val in stats:
            self.set_font("Helvetica", "", 8)
            self.set_text_color(100, 100, 100)
            _cell(self, 45, 5, label)
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(40, 40, 40)
            _cell(self, 0, 5, str(val), new_x="LMARGIN", new_y="NEXT")

    def _findings_page(self):
        self.add_page()
        self._section_title("Consolidated Findings", f"{len(self.findings)} issue(s) identified, sorted by severity")
        self._table_head(["Severity", "Category", "Finding", "Detail"], [22, 25, 55, 78])
        for f in self.findings:
            self.set_font("Helvetica", "B", 6)
            color = _SEV_COLORS.get(f["severity"], (100, 100, 100))
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            _cell(self, 22, 5.5, f["severity"].upper(), fill=True, align="C")
            self.set_text_color(40, 40, 40)
            self.set_font("Helvetica", "", 7)
            _cell(self, 25, 5.5, f["category"][:15])
            _cell(self, 55, 5.5, f["title"][:35])
            self.set_text_color(100, 100, 100)
            _cell(self, 78, 5.5, f["detail"][:50])
            self.set_text_color(40, 40, 40)
            self.ln()

    def _detail_sections(self):
        r = self.r

        if r.subdomains and r.subdomains.subdomains:
            self.add_page()
            self._section_title("Subdomain Enumeration", f"{r.subdomains.total_found} subdomains discovered")
            self._table_head(["Subdomain", "IP Addresses", "Source"], [75, 65, 40])
            for s in r.subdomains.subdomains[:100]:
                self._table_row([s.subdomain, ", ".join(s.ip_addresses)[:40], s.source], [75, 65, 40])

        if r.ports and r.ports.ports:
            self.add_page()
            self._section_title("Port Scan", f"{r.ports.total_open} open ports on {r.ports.ip_address}")
            self._table_head(["Port", "State", "Service", "Banner"], [20, 20, 40, 100])
            for p in r.ports.ports[:50]:
                self._table_row([str(p.port), p.state, p.service, p.banner[:60]], [20, 20, 40, 100])

        if r.http_probe and r.http_probe.results:
            self.add_page()
            self._section_title("HTTP Probe", f"{r.http_probe.total_probed} URLs probed")
            self._table_head(["URL", "Status", "Time", "Server"], [80, 18, 25, 57])
            for h in r.http_probe.results[:50]:
                code = str(h.status_code) if h.status_code > 0 else "Fail"
                self._table_row([h.url[:50], code, f"{h.response_time_ms:.0f}ms", h.server[:30]], [80, 18, 25, 57])

        if r.ssl_tls:
            self.add_page()
            self._section_title("SSL/TLS Analysis")
            if r.ssl_tls.certificate:
                c = r.ssl_tls.certificate
                for label, val in [("Subject", c.subject), ("Issuer", c.issuer), ("Valid From", c.not_before),
                                   ("Valid Until", f"{c.not_after}{' (EXPIRED!)' if c.is_expired else ''}"),
                                   ("Self-Signed", "Yes" if c.is_self_signed else "No"),
                                   ("SANs", ", ".join(c.sans[:6]))]:
                    self._kv_line(label, val)
                self.ln(3)
            if r.ssl_tls.supported_protocols:
                self._kv_line("Protocols", ", ".join(r.ssl_tls.supported_protocols))
            if r.ssl_tls.vulnerabilities:
                self.ln(3)
                self._table_head(["Severity", "Issue", "Description"], [22, 55, 103])
                for v in r.ssl_tls.vulnerabilities:
                    self.set_font("Helvetica", "B", 6)
                    color = _SEV_COLORS.get(v.severity, (100, 100, 100))
                    self.set_fill_color(*color)
                    self.set_text_color(255, 255, 255)
                    _cell(self, 22, 5.5, v.severity.upper(), fill=True, align="C")
                    self.set_text_color(40, 40, 40)
                    self.set_font("Helvetica", "", 7)
                    _cell(self, 55, 5.5, v.name[:35])
                    _cell(self, 103, 5.5, v.description[:65])
                    self.ln()

        if r.crawl:
            self.add_page()
            self._section_title("Web Crawler", f"{r.crawl.total_pages} pages crawled")
            self._kv_line("Internal Links", str(len(r.crawl.all_internal_links)))
            self._kv_line("External Links", str(len(r.crawl.all_external_links)))
            self._kv_line("Emails", str(len(r.crawl.all_emails)))
            self._kv_line("JS Files", str(len(r.crawl.all_js_files)))
            if r.crawl.all_emails:
                self.ln(3)
                self.set_font("Helvetica", "B", 9)
                _cell(self, 0, 5, "Emails Discovered:", new_x="LMARGIN", new_y="NEXT")
                self.set_font("Helvetica", "", 8)
                for e in r.crawl.all_emails[:15]:
                    _cell(self, 0, 5, f"  {e}", new_x="LMARGIN", new_y="NEXT")

        if r.js_recon:
            self.add_page()
            self._section_title("JavaScript Recon", f"{r.js_recon.total_files} files analyzed")
            if r.js_recon.secrets:
                self._table_head(["Type", "Value", "File"], [35, 85, 60])
                for s in r.js_recon.secrets[:20]:
                    self._table_row([s.type, s.value[:50], s.file.split("/")[-1][:30]], [35, 85, 60])
            if r.js_recon.endpoints:
                self.ln(4)
                self.set_font("Helvetica", "B", 9)
                _cell(self, 0, 5, f"API Endpoints ({len(r.js_recon.endpoints)}):", new_x="LMARGIN", new_y="NEXT")
                self.set_font("Helvetica", "", 7)
                for e in r.js_recon.endpoints[:20]:
                    _cell(self, 0, 4.5, f"  {e.url}", new_x="LMARGIN", new_y="NEXT")

        if r.dns_recon:
            self.add_page()
            self._section_title("DNS Reconnaissance")
            if r.dns_recon.records:
                self._table_head(["Type", "Name", "Value", "TTL"], [18, 48, 85, 29])
                for rec in r.dns_recon.records[:40]:
                    self._table_row([rec.record_type, rec.name[:28], rec.value[:52], str(rec.ttl)], [18, 48, 85, 29])
            if r.dns_recon.misconfigurations:
                self.ln(3)
                self.set_font("Helvetica", "B", 9)
                _cell(self, 0, 5, "Misconfigurations:", new_x="LMARGIN", new_y="NEXT")
                self.set_font("Helvetica", "", 8)
                for m in r.dns_recon.misconfigurations:
                    _cell(self, 0, 5, f"  [!] {m}", new_x="LMARGIN", new_y="NEXT")

        if r.headers:
            self.add_page()
            self._section_title(f"Security Headers", f"Grade: {r.headers.overall_grade}")
            self._table_head(["Header", "Status", "Value"], [55, 22, 103])
            for hdr in r.headers.headers:
                self._table_row([hdr.name, hdr.grade, (hdr.value[:60] if hdr.value else "Not set")], [55, 22, 103])

        if r.tech:
            self._section_title("Technology Stack")
            for label, val in [("Web Server", r.tech.web_server), ("CMS", r.tech.cms), ("CDN", r.tech.cdn),
                               ("Frameworks", ", ".join(r.tech.frameworks)),
                               ("Languages", ", ".join(r.tech.programming_languages))]:
                if val:
                    self._kv_line(label, val)

        if r.whois:
            self._section_title("WHOIS Information")
            for label, val in [("Domain", r.whois.domain_name), ("Registrar", r.whois.registrar),
                               ("Created", r.whois.creation_date), ("Expires", r.whois.expiration_date),
                               ("Organization", r.whois.org), ("Country", r.whois.country),
                               ("Nameservers", ", ".join(r.whois.nameservers[:4]))]:
                if val:
                    self._kv_line(label, val)

        if r.subdomain_takeover and r.subdomain_takeover.candidates:
            self.add_page()
            self._section_title("Subdomain Takeover", f"{r.subdomain_takeover.total_vulnerable} vulnerable")
            self._table_head(["Subdomain", "CNAME", "Service", "Status"], [52, 52, 38, 38])
            for c in r.subdomain_takeover.candidates[:30]:
                self._table_row([c.subdomain[:30], c.cname[:30], c.service, "VULNERABLE" if c.vulnerable else "Safe"], [52, 52, 38, 38])

        if r.fuzzing and r.fuzzing.results:
            self.add_page()
            self._section_title("Directory Fuzzing", f"{r.fuzzing.total_found} paths found")
            self._table_head(["Path", "Status", "Size", "Time"], [85, 20, 35, 40])
            for res in r.fuzzing.results[:40]:
                self._table_row([res.url[:50], str(res.status_code), str(res.content_length), f"{res.response_time_ms:.0f}ms"], [85, 20, 35, 40])

        if r.sensitive_files and r.sensitive_files.files:
            self.add_page()
            self._section_title("Sensitive Files", f"{r.sensitive_files.total_found} files found")
            self._table_head(["Risk", "Path", "Category", "Description"], [22, 55, 28, 75])
            for sf in r.sensitive_files.files[:30]:
                self.set_font("Helvetica", "B", 6)
                color = _SEV_COLORS.get(sf.risk, (100, 100, 100))
                self.set_fill_color(*color)
                self.set_text_color(255, 255, 255)
                _cell(self, 22, 5.5, sf.risk.upper(), fill=True, align="C")
                self.set_text_color(40, 40, 40)
                self.set_font("Helvetica", "", 7)
                _cell(self, 55, 5.5, sf.url[:33])
                _cell(self, 28, 5.5, sf.category[:17])
                _cell(self, 75, 5.5, sf.description[:45])
                self.ln()

        if r.waf:
            self._section_title("WAF Detection")
            if r.waf.waf and r.waf.waf.detected:
                self._kv_line("WAF", r.waf.waf.name)
                self._kv_line("Confidence", r.waf.waf.confidence)
                if r.waf.waf.evidence:
                    self.ln(2)
                    self.set_font("Helvetica", "B", 8)
                    _cell(self, 0, 5, "Evidence:", new_x="LMARGIN", new_y="NEXT")
                    self.set_font("Helvetica", "", 7)
                    for e in r.waf.waf.evidence[:5]:
                        _cell(self, 0, 4.5, f"  {e}", new_x="LMARGIN", new_y="NEXT")
                if r.waf.bypass_suggestions:
                    self.ln(2)
                    self.set_font("Helvetica", "B", 8)
                    _cell(self, 0, 5, "Bypass Suggestions:", new_x="LMARGIN", new_y="NEXT")
                    self.set_font("Helvetica", "", 7)
                    for s in r.waf.bypass_suggestions[:5]:
                        _cell(self, 0, 4.5, f"  {s}", new_x="LMARGIN", new_y="NEXT")
            else:
                self.set_font("Helvetica", "", 9)
                _cell(self, 0, 5, "No WAF detected", new_x="LMARGIN", new_y="NEXT")

        if r.vhosts and r.vhosts.vhosts:
            self.add_page()
            self._section_title("Virtual Hosts", f"{r.vhosts.total_found} hosts on {r.vhosts.ip_address}")
            self._table_head(["Hostname", "Status", "Size", "Title"], [60, 20, 30, 70])
            for vh in r.vhosts.vhosts[:30]:
                self._table_row([vh.hostname[:35], str(vh.status_code), str(vh.content_length), vh.title[:40]], [60, 20, 30, 70])

        if r.cloud_assets and r.cloud_assets.assets:
            self.add_page()
            self._section_title("Cloud Assets", f"{r.cloud_assets.total_found} assets found")
            self._table_head(["Provider", "Type", "Name", "Public", "Status"], [28, 32, 55, 22, 43])
            for a in r.cloud_assets.assets[:30]:
                self._table_row([a.provider, a.asset_type, a.name[:30], "YES" if a.public else "No", a.status], [28, 32, 55, 22, 43])

        if r.wayback:
            self.add_page()
            self._section_title("Wayback Machine", f"{r.wayback.total_urls} URLs discovered")
            if r.wayback.interesting_files:
                self._table_head(["URL", "Timestamp", "Status"], [100, 50, 30])
                for f in r.wayback.interesting_files[:40]:
                    self._table_row([f.url[:60], f.timestamp[:20], str(f.status_code)], [100, 50, 30])
