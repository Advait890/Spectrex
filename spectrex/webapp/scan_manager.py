from __future__ import annotations

import asyncio
import json
import threading
import uuid
from pathlib import Path

from spectrex.core.config import ScanConfig
from spectrex.core.scanner import run_scan
from spectrex.reports.json_report import save_json
from spectrex.reports.html_report import save_html
from spectrex.reports.pdf_report import save_pdf
from spectrex.webapp.database import update_scan_status


class ScanManager:
    def __init__(self):
        self.active: dict[str, dict] = {}

    def start(self, scan_id: str, config: ScanConfig, db_path: str):
        self.active[scan_id] = {
            "status": "running",
            "target": config.target,
            "modules": config.modules,
        }
        t = threading.Thread(
            target=self._run, args=(scan_id, config, db_path), daemon=True
        )
        t.start()

    def _run(self, scan_id: str, config: ScanConfig, db_path: str):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            report = loop.run_until_complete(run_scan(config))

            output = Path(config.output_dir)
            output.mkdir(parents=True, exist_ok=True)
            safe_target = config.target.replace(".", "_").replace("/", "_")
            json_path = output / f"{safe_target}_{scan_id[:8]}.json"
            save_json(report, json_path)

            html_path = output / f"{safe_target}_{scan_id[:8]}.html"
            save_html(report, html_path)

            pdf_path = output / f"{safe_target}_{scan_id[:8]}.pdf"
            save_pdf(report, pdf_path)

            update_scan_status(db_path, scan_id, "completed", str(json_path))
            self.active[scan_id]["status"] = "completed"
            self.active[scan_id]["result_path"] = str(json_path)

        except Exception as e:
            update_scan_status(db_path, scan_id, "failed", error_message=str(e))
            self.active[scan_id]["status"] = "failed"
            self.active[scan_id]["error"] = str(e)
        finally:
            loop.close()

    def get_status(self, scan_id: str) -> dict:
        return self.active.get(scan_id, {"status": "unknown"})

    @staticmethod
    def new_id() -> str:
        return uuid.uuid4().hex[:16]


scan_manager = ScanManager()
