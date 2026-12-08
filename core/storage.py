import json
import uuid
from datetime import datetime
from pathlib import Path

SCANS_DIR = Path("data/scans")


def save_scan(parsed_data: dict, sbom: dict, vulnerabilities: list[dict]) -> dict:
    """Tarama sonucunu data/scans altina JSON dosyasi olarak kaydeder."""
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

    record = {
        "scan_id": scan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "project_name": parsed_data["project_name"],
        "ecosystem": parsed_data["ecosystem"],
        "component_count": len(parsed_data["components"]),
        "vulnerability_count": len(vulnerabilities),
        "parsed_data": parsed_data,
        "sbom": sbom,
        "vulnerabilities": vulnerabilities,
    }

    file_path = SCANS_DIR / f"{scan_id}.json"
    with file_path.open("w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)

    return record


def list_scans() -> list[dict]:
    """Kaydedilmis tum taramalari en yeniden en eskiye dogru listeler."""
    if not SCANS_DIR.exists():
        return []

    records = []
    for path in sorted(SCANS_DIR.glob("*.json"), reverse=True):
        try:
            with path.open("r", encoding="utf-8") as f:
                records.append(json.load(f))
        except (json.JSONDecodeError, OSError):
            continue
    return records