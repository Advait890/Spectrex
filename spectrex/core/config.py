from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScanConfig:
    target: str = ""
    threads: int = 50
    timeout: int = 10
    output_dir: str = "spectrex_output"
    modules: list[str] = field(default_factory=lambda: ["all"])
    port_range: str = "top1000"
    crawl_depth: int = 3
    max_pages: int = 100
    rate_limit: float = 0.0
    user_agent: str = "Spectrex/1.0 (VAPT Reconnaissance Tool)"
    follow_redirects: bool = True
    verify_ssl: bool = False
    respect_robots: bool = True
    report_formats: list[str] = field(default_factory=lambda: ["json"])
    wordlist_path: str | None = None

    TOP_1000_PORTS: list[int] = field(default_factory=lambda: [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 162, 199,
        443, 445, 465, 514, 548, 554, 587, 631, 646, 873, 990, 993, 995,
        1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900,
        2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
        5000, 5001, 5003, 5009, 5050, 5051, 5060, 5101, 5190, 5357, 5432,
        5631, 5666, 5800, 5900, 5901, 6000, 6001, 6646, 7000, 7002, 7070,
        8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9001, 9090, 9100,
        9200, 9999, 10000, 11211, 27017, 27018, 28017, 50000, 50070, 50075,
    ])

    def get_ports(self) -> list[int]:
        if self.port_range == "top1000":
            return self.TOP_1000_PORTS
        if "-" in self.port_range:
            start, end = self.port_range.split("-", 1)
            return list(range(int(start), int(end) + 1))
        return [int(p.strip()) for p in self.port_range.split(",")]

    def get_output_path(self) -> Path:
        path = Path(self.output_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path
