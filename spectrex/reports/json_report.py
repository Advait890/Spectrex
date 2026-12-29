from __future__ import annotations

import json
from pathlib import Path

from spectrex.core.models import ScanReport


def save_json(report: ScanReport, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = report.model_dump(exclude_none=True)
    path.write_text(json.dumps(data, indent=2, default=str))
