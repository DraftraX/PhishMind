# app/suspicious_writer.py
from pathlib import Path
import csv
import json
from datetime import datetime

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
SUSPICIOUS_FILE = DATA_DIR / "suspicious_urls.csv"

def save_suspicious(url: str, score: int, details: dict | None = None) -> None:
    """
    Append a suspicious record to app/data/suspicious_urls.csv
    Columns: timestamp, url, score, details(json)
    """
    header = ["timestamp", "url", "score", "details"]
    row = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "url": url,
        "score": score,
        "details": json.dumps(details or {}, ensure_ascii=False)
    }
    write_header = not SUSPICIOUS_FILE.exists() or SUSPICIOUS_FILE.stat().st_size == 0
    with SUSPICIOUS_FILE.open("a", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        if write_header:
            writer.writeheader()
        writer.writerow(row)
