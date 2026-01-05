# app/legit_loader.py
from pathlib import Path
import tldextract

def load_legit_domains(path: str | Path | None = None) -> set:
    """
    Load list of popular/legit domains and normalize to registrable domain (eTLD+1).
    Returns a set of domains like 'example.com' or 'unsm.edu.pe'.
    """
    if path is None:
        path = Path(__file__).parent / "data" / "top-1m.csv"
    else:
        path = Path(path)

    domains = set()
    if not path.exists():
        return domains

    with path.open("r", encoding="utf-8", newline="") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # file may be "rank,domain" or just "domain"
            parts = line.split(",")
            domain = parts[-1].strip()
            ext = tldextract.extract(domain)
            if not ext.domain:
                continue
            registrable = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
            domains.add(registrable.lower())
    return domains
