# Spectrex

**Enterprise VAPT Reconnaissance Platform**

Spectrex is an all-in-one automated reconnaissance tool built for security professionals conducting Vulnerability Assessment and Penetration Testing (VAPT). It combines 17 reconnaissance modules with a CLI interface and a full-featured web application, generating enterprise-grade reports in JSON, HTML, and PDF.

Developed by **Advait Khatu**

---

## Screenshots

### Login Page
![Spectrex Login](screenshots/login.webp)

### New Scan
![Spectrex New Scan](screenshots/new-scan.webp)

### Scan Dashboard
![Spectrex Dashboard](screenshots/dashboard.webp)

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
git clone https://github.com/Advait890/Spectrex.git
```

```bash
cd Spectrex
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

This installs Spectrex in editable mode with all dependencies. The `spectrex` command becomes available in your shell.

### 4. Verify installation

```bash
spectrex --version
```

You should see: `Spectrex v1.1.0 — Developed by Advait Khatu`

---

## Quick Start

### CLI Usage

Run a full scan with all modules:

```bash
spectrex scan example.com --report json --report html --report pdf
```

Run specific modules:

```bash
spectrex scan example.com --modules subdomains,ssl,ports,headers
```

Run individual modules:

```bash
spectrex subdomains example.com
```

```bash
spectrex ports example.com --range 1-1000
```

```bash
spectrex ssl example.com
```

```bash
spectrex headers https://example.com
```

```bash
spectrex fuzz https://example.com -w /path/to/wordlist.txt
```

### Web Application

Launch the web app:

```bash
spectrex webapp --port 5000
```

Open `http://localhost:5000` in your browser.

**Default credentials:** `admin` / `admin` (you will be prompted to change the password on first login)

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
| `spectrex scan <target>` | Full reconnaissance scan |
| `spectrex subdomains <target>` | Subdomain enumeration |
| `spectrex http-probe <target>` | HTTP status probing |
| `spectrex ports <target>` | Port scanning |
| `spectrex ssl <target>` | SSL/TLS analysis |
| `spectrex crawl <target>` | Website crawling |
| `spectrex js-recon <target>` | JavaScript analysis |
| `spectrex dns <target>` | DNS reconnaissance |
| `spectrex headers <target>` | Security header analysis |
| `spectrex tech <target>` | Technology detection |
| `spectrex wayback <target>` | Wayback Machine lookup |
| `spectrex whois <target>` | WHOIS lookup |
| `spectrex takeover <target>` | Subdomain takeover check |
| `spectrex fuzz <target>` | Directory fuzzing |
| `spectrex sensitive <target>` | Sensitive file scanning |
| `spectrex waf <target>` | WAF/CDN detection |
| `spectrex vhosts <target>` | Virtual host discovery |
| `spectrex cloud <target>` | Cloud asset discovery |
| `spectrex webapp` | Launch web application |
| `spectrex dashboard` | Launch results dashboard |

### Common Options

```
-t, --threads    Concurrent threads (default: 50)
--timeout        Request timeout in seconds (default: 10)
-o, --output     Output directory (default: spectrex_output)
--report         Report format: json, html, pdf (repeatable)
-m, --modules    Comma-separated module list (default: all)
-w, --wordlist   Path to custom wordlist (fuzz command)
```

---

## Reports

Spectrex generates enterprise-grade VAPT reports:

- **JSON** — Structured data for automation and integration
- **HTML** — Single-page report with cover page, risk rating, executive summary, severity distribution, table of contents, and per-module findings
- **PDF** — Print-ready report with branded cover page, severity badges, and confidentiality notice

Reports are saved to the `spectrex_output/` directory (CLI) or downloadable from the web app.

---

## Project Structure

```
Spectrex/
├── spectrex/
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
