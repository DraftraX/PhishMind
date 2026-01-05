# app/routers/check.py
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from pathlib import Path
from ..phishing import phishing_score
from ..legit_loader import load_legit_domains
from ..suspicious_writer import save_suspicious

router = APIRouter()

# Load top-1m once at startup
BASE_DIR = Path(__file__).resolve().parents[1]
TOP_1M_PATH = BASE_DIR / "app" / "data" / "top-1m.csv"
LEGIT_DOMAINS = load_legit_domains(TOP_1M_PATH)

class CheckRequest(BaseModel):
    url: str

@router.post("/check")
def check_url(req: CheckRequest):
    url = req.url
    score, details = phishing_score(url, LEGIT_DOMAINS)

    # If suspicious (you can tune threshold), persist
    if score < 40:
        try:
            save_suspicious(url, score, details)
        except Exception:
            # no raise, but log in real app
            pass

    # Standard JSON response structure consumed by frontend
    return {"score": score, "details": details}
