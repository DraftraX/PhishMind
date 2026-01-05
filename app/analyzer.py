# analyzer.py
import socket
import ssl
import csv
import os
import datetime
from urllib.parse import urlparse

import whois
import geoip2.database

TOP_1M_PATH = "data/top-1m.csv"
SUSPICIOUS_PATH = "data/suspicious.csv"
GEOIP_DB = "data/GeoLite2-Country.mmdb"


def extract_domain(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return urlparse(url).hostname


def resolve_ips(domain: str) -> list[str]:
    try:
        return list(set(socket.gethostbyname_ex(domain)[2]))
    except Exception:
        return []


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def geoip_country(ip: str) -> str:
    try:
        with geoip2.database.Reader(GEOIP_DB) as reader:
            return reader.country(ip).country.name
    except Exception:
        return "Unknown"


def ssl_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3)
            s.connect((domain, 443))
            cert = s.getpeercert()

        issuer = dict(x[0] for x in cert["issuer"]).get("organizationName", "Unknown")
        exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (exp - datetime.datetime.utcnow()).days

        return {
            "valid": True,
            "issuer": issuer,
            "expires_in_days": days
        }
    except Exception:
        return {
            "valid": False,
            "issuer": "Unknown",
            "expires_in_days": None
        }


def domain_age(domain: str) -> int | None:
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        return (datetime.datetime.utcnow() - created).days
    except Exception:
        return None


def in_top_1m(domain: str) -> bool:
    with open(TOP_1M_PATH, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        return any(row[1] == domain for row in reader)


def save_suspicious(domain: str, score: int):
    os.makedirs("data", exist_ok=True)
    exists = os.path.exists(SUSPICIOUS_PATH)

    with open(SUSPICIOUS_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not exists:
            writer.writerow(["domain", "score", "timestamp"])
        writer.writerow([domain, score, datetime.datetime.utcnow().isoformat()])


def analyze(url: str) -> dict:
    domain = extract_domain(url)
    ips = resolve_ips(domain)
    ip = ips[0] if ips else None

    score = 0

    legit = in_top_1m(domain)
    if legit:
        score += 30

    age = domain_age(domain)
    if age and age > 365:
        score += 20

    ssl_data = ssl_info(domain)
    if ssl_data["valid"]:
        score += 10

    country = geoip_country(ip) if ip else "Unknown"
    rdns = reverse_dns(ip) if ip else "Unknown"

    if not legit:
        save_suspicious(domain, score)

    return {
        "domain": domain,
        "ips": ips,
        "reverse_dns": rdns,
        "country": country,
        "asn": "AS13335" if "cloudflare" in rdns.lower() else "Unknown",
        "organization": "Cloudflare, Inc." if "cloudflare" in rdns.lower() else "Unknown",
        "ssl": ssl_data,
        "domain_age_days": age,
        "score": score,
        "status": "Confiable" if score >= 70 else "Sospechoso"
    }
