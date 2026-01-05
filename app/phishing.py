# app/phishing.py
from urllib.parse import urlparse
import socket
from datetime import datetime, timezone
from pathlib import Path
import ssl
import json
import tldextract

# Optional imports (best-effort)
try:
    import whois as whois_lib
except Exception:
    whois_lib = None

try:
    from ipwhois import IPWhois
except Exception:
    IPWhois = None

try:
    import geoip2.database
except Exception:
    geoip2 = None

# If you use a GeoLite2 DB, place it at app/data/GeoLite2-City.mmdb
GEOIP_DB = Path(__file__).parent / "data" / "GeoLite2-City.mmdb"

def hostname_from_url(url: str) -> str | None:
    try:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        parsed = urlparse(url)
        return parsed.hostname
    except Exception:
        return None

def registrable_domain(hostname: str) -> str:
    ext = tldextract.extract(hostname or "")
    if not ext.domain:
        return hostname or ""
    return f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain

def resolve_ips(hostname: str) -> list:
    ips = set()
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            addr = info[4][0]
            ips.add(addr)
    except Exception:
        # fallback to gethostbyname_ex
        try:
            h = socket.gethostbyname_ex(hostname)
            for ip in h[2]:
                ips.add(ip)
        except Exception:
            pass
    return sorted(list(ips))

def reverse_dns(ip: str) -> str | None:
    try:
        r = socket.gethostbyaddr(ip)
        return r[0]
    except Exception:
        return None

def check_ssl(hostname: str, port: int = 443, timeout: float = 5.0) -> dict:
    """
    Return dict: {"valid": bool, "issuer": str or None, "expires_in_days": int or None}
    """
    result = {"valid": False, "issuer": None, "expires_in_days": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ss:
                cert = ss.getpeercert()
                if cert:
                    result["valid"] = True
                    # issuer is tuple list, convert to string
                    issuer = cert.get("issuer")
                    if issuer:
                        # issuer is tuple of tuples (('countryName','US'), ('organizationName','Let's Encrypt'),...)
                        try:
                            issuer_parts = []
                            for tup in issuer:
                                # tup is sequence of tuples; iterate inside
                                if isinstance(tup, tuple):
                                    for kv in tup:
                                        if isinstance(kv, tuple) and len(kv) == 2:
                                            issuer_parts.append(f"{kv[0]}={kv[1]}")
                            result["issuer"] = ", ".join(issuer_parts)
                        except Exception:
                            result["issuer"] = str(issuer)
                    # expiry
                    not_after = cert.get("notAfter")
                    if not_after:
                        # format example: 'Jun  1 12:00:00 2024 GMT'
                        try:
                            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        except Exception:
                            try:
                                dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y GMT")
                            except Exception:
                                dt = None
                        if dt:
                            expires_in = (dt - datetime.now()).days
                            result["expires_in_days"] = int(expires_in)
    except Exception:
        # returns valid False
        pass
    return result

def asn_info(ip: str) -> dict:
    """
    Try to get ASN/org info using ipwhois (optional).
    Fallback: return minimal structure.
    """
    r = {"asn": None, "organization": None}
    if not IPWhois:
        return r
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=1)
        r["asn"] = res.get("asn")
        org = res.get("network", {}).get("name")
        if not org:
            org = res.get("asn_registry")
        r["organization"] = org
    except Exception:
        pass
    return r

def geoip_country(ip: str) -> str | None:
    """
    If geoip2 and DB are available, return country name. Else None.
    """
    if not geoip2 or not GEOIP_DB.exists():
        return None
    try:
        with geoip2.database.Reader(str(GEOIP_DB)) as reader:
            rec = reader.city(ip)
            if rec and rec.country and rec.country.name:
                return rec.country.name
    except Exception:
        pass
    return None

def domain_age_days(domain: str) -> int | None:
    """
    Returns approximate age in days using whois (optional).
    """
    if not whois_lib:
        return None
    try:
        w = whois_lib.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if isinstance(created, datetime):
            now = datetime.now(timezone.utc)
            delta = now - created.replace(tzinfo=timezone.utc) if created.tzinfo is None else now - created
            return max(0, delta.days)
    except Exception:
        pass
    return None

def simple_url_checks(url: str, hostname: str) -> dict:
    """
    Return small checks used in scoring:
    - contains_ip: hostname is an IP literal
    - length_score: 0..100 based on URL length (shorter better)
    - suspicious_tokens: list of suspicious words in URL
    """
    checks = {"contains_ip": False, "length_score": 100, "suspicious_tokens": []}
    # contains ip
    try:
        socket.inet_aton(hostname)
        checks["contains_ip"] = True
    except Exception:
        checks["contains_ip"] = False

    # length score
    l = len(url)
    if l <= 50:
        checks["length_score"] = 100
    elif l <= 80:
        checks["length_score"] = 85
    elif l <= 120:
        checks["length_score"] = 60
    else:
        checks["length_score"] = 30

    suspicious_words = ["login", "secure", "verify", "account", "update", "bank", "paypal", "confirm"]
    lower = url.lower()
    found = [w for w in suspicious_words if w in lower]
    checks["suspicious_tokens"] = found
    return checks

def phishing_score(url: str, legit_domains: set | None = None) -> tuple[int, dict]:
    """
    Main scoring function.
    Returns (score:int 0-100, details:dict)
    details includes: domain, registrable, ips, reverse_dns, country, asn, organization, ssl, domain_age_days, checks
    """
    details = {}
    hostname = hostname_from_url(url)
    if not hostname:
        return 0, {"error": "invalid url"}

    registrable = registrable_domain(hostname)
    details["domain"] = hostname
    details["registrable_domain"] = registrable

    # Resolve IPs
    ips = resolve_ips(hostname)
    details["ips"] = ips
    details["reverse_dns"] = [reverse_dns(ip) for ip in ips] if ips else []

    # SSL
    ssl_info = check_ssl(hostname)
    details["ssl"] = ssl_info

    # ASN / org / country best-effort
    asn = None
    org = None
    country = None
    if ips:
        # use first ip for ASN/geo lookups
        ip0 = ips[0]
        asn_data = asn_info(ip0)
        asn = asn_data.get("asn")
        org = asn_data.get("organization")
        country = geoip_country(ip0) or country

    # domain age
    age_days = domain_age_days(registrable)
    details["domain_age_days"] = age_days

    checks = simple_url_checks(url, hostname)
    details["checks"] = checks

    details["asn"] = asn
    details["organization"] = org
    details["country"] = country or "Unknown"

    # Scoring logic (professional, transparent)
    score = 50  # baseline

    # If registrable domain is in popular list => strong positive
    if legit_domains and registrable.lower() in (d.lower() for d in legit_domains):
        score += 30
        reason = "registrable_in_top"
    else:
        reason = None

    # SSL
    if ssl_info.get("valid"):
        score += 10
    else:
        score -= 10

    # Domain age
    if age_days is not None:
        if age_days >= 365 * 5:
            score += 8
        elif age_days >= 365:
            score += 4
        else:
            score -= 5

    # Contains IP in hostname => big negative
    if checks["contains_ip"]:
        score -= 40

    # Long URL penalty
    score += int((checks["length_score"] - 50) / 10)  # convert to small adjustment

    # Suspicious tokens penalty
    if checks["suspicious_tokens"]:
        score -= 12

    # ASN / org heuristics: don't penalize if known large providers
    big_providers = ["cloudflare", "amazon", "google", "microsoft", "facebook", "meta"]
    org_l = (org or "").lower() if org else ""
    if any(p in org_l for p in big_providers):
        score += 5

    # Clamp
    score = max(0, min(100, int(score)))

    # Provide human friendly status
    if score >= 80:
        status = "Confiable"
    elif score >= 60:
        status = "Potencial riesgo"
    elif score >= 40:
        status = "Revisión recomendada"
    else:
        status = "Sospechoso"

    details.update({
        "status": status,
        "score": score
    })

    return score, details
