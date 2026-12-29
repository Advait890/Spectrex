# ReconX

**Enterprise VAPT Reconnaissance Platform**

ReconX is an all-in-one automated reconnaissance tool built for security professionals conducting Vulnerability Assessment and Penetration Testing (VAPT). It combines 17 reconnaissance modules with a CLI interface and a full-featured web application, generating enterprise-grade reports in JSON, HTML, and PDF.

Developed by **Advait Khatu**

---

## Features

| Module | Description |
|---|---|
| **Subdomain Enumeration** | crt.sh, DNS brute-force, zone transfer, subfinder integration |
| **HTTP Probe** | Status codes, redirects, response times |
| **Port Scanner** | TCP connect scan with banner grabbing (top 1000 or custom range) |
| **SSL/TLS Analysis** | Certificate details, expiry, weak ciphers, protocol support |
| **Web Crawler** | BFS crawl with link/form/email extraction |
| **JS Recon** | API endpoints, hardcoded secrets, source maps |
| **DNS Recon** | A, AAAA, MX, NS, TXT, SOA, CNAME, SRV + SPF/DKIM/DMARC |
| **Security Headers** | CSP, HSTS, X-Frame-Options, CORS analysis |
| **Tech Detection** | Web server, CMS, frameworks, languages |
| **Wayback Machine** | Historical URL discovery |
| **WHOIS Lookup** | Domain registration intel |
| **Subdomain Takeover** | Dangling CNAME detection |
| **Fuzzer** | Directory/path brute-force with custom wordlists |
| **Sensitive Files** | Exposed config, backup, and admin files |
| **WAF Detection** | Firewall/CDN fingerprinting |
| **Virtual Host Discovery** | Enumerate vhosts on shared IPs |
| **Cloud Assets** | S3, Azure Blob, GCP bucket discovery |

### Web Application
- Role-based access control (admin / user)
- Dark and light theme
- Scan management with background execution
- Enterprise-grade HTML and PDF reports with cover page, executive summary, severity distribution, and consolidated findings

---

## Prerequisites

- **Python 3.10+**
- **pip**
- **subfinder** (optional, for enhanced subdomain enumeration)

### Installing subfinder (optional)

```bash
# macOS (Homebrew)
brew install subfinder

# Go install
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Or download from https://github.com/projectdiscovery/subfinder/releases
```

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/reconx.git
```

```bash
cd reconx
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

On Windows:
```bash
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -e .
```

This installs ReconX in editable mode with all dependencies. The `reconx` command becomes available in your shell.

### 4. Verify installation

```bash
reconx --version
```

You should see: `ReconX v1.0.0 — Developed by Advait Khatu`

---

## Quick Start

### CLI Usage

Run a full scan with all modules:

```bash
reconx scan example.com --report json --report html --report pdf
```

Run specific modules:

```bash
reconx scan example.com --modules subdomains,ssl,ports,headers
```

Run individual modules:

```bash
reconx subdomains example.com
```

```bash
reconx ports example.com --range 1-1000
```

```bash
reconx ssl example.com
```

```bash
reconx headers https://example.com
```

```bash
reconx fuzz https://example.com -w /path/to/wordlist.txt
```

### Web Application

Launch the web app:

```bash
reconx webapp --port 5000
```

Open `http://localhost:5000` in your browser.

**Default credentials:** `admin` / `admin` (change after first login)

The web app provides:
- Dashboard with scan overview
- Module selection with categorized checkboxes
- Custom wordlist upload for fuzzing
- Real-time scan status polling
- Downloadable JSON, HTML, and PDF reports
- User management (admin role)

---

## CLI Commands

| Command | Description |
|---|---|
| `reconx scan <target>` | Full reconnaissance scan |
| `reconx subdomains <target>` | Subdomain enumeration |
| `reconx http-probe <target>` | HTTP status probing |
| `reconx ports <target>` | Port scanning |
| `reconx ssl <target>` | SSL/TLS analysis |
| `reconx crawl <target>` | Website crawling |
| `reconx js-recon <target>` | JavaScript analysis |
| `reconx dns <target>` | DNS reconnaissance |
| `reconx headers <target>` | Security header analysis |
| `reconx tech <target>` | Technology detection |
| `reconx wayback <target>` | Wayback Machine lookup |
| `reconx whois <target>` | WHOIS lookup |
| `reconx takeover <target>` | Subdomain takeover check |
| `reconx fuzz <target>` | Directory fuzzing |
| `reconx sensitive <target>` | Sensitive file scanning |
| `reconx waf <target>` | WAF/CDN detection |
| `reconx vhosts <target>` | Virtual host discovery |
| `reconx cloud <target>` | Cloud asset discovery |
| `reconx webapp` | Launch web application |
| `reconx dashboard` | Launch results dashboard |

### Common Options

```
-t, --threads    Concurrent threads (default: 50)
--timeout        Request timeout in seconds (default: 10)
-o, --output     Output directory (default: reconx_output)
--report         Report format: json, html, pdf (repeatable)
-m, --modules    Comma-separated module list (default: all)
-w, --wordlist   Path to custom wordlist (fuzz command)
```

---

## Reports

ReconX generates enterprise-grade VAPT reports:

- **JSON** — Structured data for automation and integration
- **HTML** — Single-page report with cover page, risk rating, executive summary, severity distribution, table of contents, and per-module findings
- **PDF** — Print-ready report with branded cover page, severity badges, and confidentiality notice

Reports are saved to the `reconx_output/` directory (CLI) or downloadable from the web app.

---

## Project Structure

```
reconx/
├── reconx/
│   ├── __init__.py              # Version and author
│   ├── cli.py                   # CLI entry point (Click)
│   ├── core/
│   │   ├── config.py            # Scan configuration
│   │   ├── models.py            # Pydantic data models
│   │   └── scanner.py           # Module orchestrator
│   ├── modules/                 # 17 reconnaissance modules
│   ├── reports/
│   │   ├── json_report.py       # JSON serialization
│   │   ├── html_report.py       # Enterprise HTML report
│   │   └── pdf_report.py        # Enterprise PDF report
│   ├── webapp/
│   │   ├── app.py               # Flask application factory
│   │   ├── auth.py              # Authentication & decorators
│   │   ├── views.py             # Main routes
│   │   ├── admin.py             # Admin panel
│   │   ├── database.py          # SQLite user/scan DB
│   │   ├── scan_manager.py      # Background scan execution
│   │   ├── templates/           # Jinja2 HTML templates
│   │   └── static/              # CSS and JS assets
│   ├── wordlists/               # Built-in wordlists
│   └── utils/                   # Logging, networking, rate limiting
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Disclaimer

This tool is intended for **authorized security testing only**. Always obtain proper written authorization before scanning any target. Unauthorized scanning is illegal and unethical. The developer assumes no liability for misuse of this tool.

---

## License

MIT License. See [LICENSE](LICENSE) for details.
