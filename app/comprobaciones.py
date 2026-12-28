"""Comprobaciones con red. Cada una puede fallar sola: entonces dice «No se pudo comprobar»."""
import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import quote, urljoin

from . import direccion, red, reglas
from .direccion import Direccion
from .senal import AVISO, INFO, OK, PELIGRO, Senal, sin_dato

MIRO_DNS = "Si el dominio existe y a qué IP apunta."
MIRO_TLS = "El certificado del puerto 443: validez, emisor y vencimiento."
MIRO_SALTOS = "A dónde te lleva el enlace, revisando cada salto sin descargar la página."
MIRO_EDAD = "La fecha de registro en el registro público (RDAP o WHOIS)."
MIRO_RED = "Quién opera la IP y en qué país está registrada la red."
MAXIMO_SALTOS = 4


def dns(d: Direccion, ips: list[str] | None, existe: bool | None) -> Senal:
    if d.es_ip:
        return Senal("dns", "conexion", "Nombre en Internet", MIRO_DNS,
                     "No aplica: la dirección ya es una IP.", INFO)
    if ips:
        resto = f" y {len(ips) - 1} más" if len(ips) > 1 else ""
        return Senal("dns", "conexion", "Nombre en Internet", MIRO_DNS,
                     f"Existe y apunta a {ips[0]}{resto}.", OK)
    if existe is False:
        return Senal("dns", "conexion", "Nombre en Internet", MIRO_DNS,
                     "El dominio no existe o no tiene dirección. No hay un sitio que visitar.",
                     PELIGRO, -20, 50)
    return sin_dato("dns", "conexion", "Nombre en Internet", MIRO_DNS, "El DNS no respondió a tiempo.")


def tls(d: Direccion, ips: list[str], limite: float) -> list[Senal]:
    titulo = "Certificado de seguridad"

    def s(texto: str, estado: str, puntos: int, tope: int | None = None) -> list[Senal]:
        return [Senal("tls", "conexion", titulo, MIRO_TLS, texto, estado, puntos, tope)]

    try:
        cert = red.certificado(d.host, ips[0], limite)
    except ssl.SSLCertVerificationError as e:
        motivos = {10: "Está vencido.", 18: "Lo firmó el propio sitio.", 19: "Lo firmó una entidad desconocida.",
                   20: "No se reconoce quién lo emitió.", 62: "Es de otro dominio."}
        motivo = motivos.get(e.verify_code, "No pasa la verificación.")
        return s(f"El certificado no es válido. {motivo}", PELIGRO, -30, 45)
    except ConnectionRefusedError:
        return s("El sitio no ofrece conexión cifrada en el puerto 443.", AVISO, -12)
    except (OSError, ValueError, red.FalloRed):
        return [sin_dato("tls", "conexion", titulo, MIRO_TLS, "El puerto 443 no respondió como se esperaba.")]

    emisor = dict(x[0] for x in cert.get("issuer", ()))
    nombre = emisor.get("organizationName") or emisor.get("commonName") or "emisor sin nombre"
    dias = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    if dias < 7:
        return s(f"Válido, emitido por {nombre}, pero vence en {dias} días.", AVISO, 0)
    return s(f"Válido. Emitido por {nombre}; vence en {dias} días. Cifra la conexión, "
             "pero no garantiza que el sitio sea honesto.", OK, 6)


def redirecciones(d: Direccion, ips: list[str], limite: float) -> list[Senal]:
    titulo = "Redirecciones"

    def s(texto: str, estado: str, puntos: int = 0, tope: int | None = None) -> list[Senal]:
        return [Senal("saltos", "conexion", titulo, MIRO_SALTOS, texto, estado, puntos, tope)]

    actual, ip, cadena = d, ips[0], [d.host]
    try:
        for _ in range(MAXIMO_SALTOS + 1):
            ruta = quote(actual.ruta or "/", safe="/%:@!$&'()*+,;=-._~")
            if actual.consulta:
                ruta += "?" + quote(actual.consulta, safe="/?%:@!$&'()*+,;=-._~")
            estado, cabeceras, _ = red.pedir("HEAD", actual.esquema, actual.host, ip, ruta, limite)
            destino = cabeceras.get("location")
            if estado not in (301, 302, 303, 307, 308) or not destino:
                break
            if len(cadena) > MAXIMO_SALTOS:
                return s(f"Encadena más de {MAXIMO_SALTOS} saltos: {' → '.join(cadena)}.", AVISO, -10)
            actual = direccion.leer(urljoin(actual.url, destino.strip()))
            ip = red.resolver(actual.host)[0]
            if actual.host != cadena[-1]:
                cadena.append(actual.host)
    except red.DestinoBloqueado:
        return s("Redirige a una red interna o privada. No seguimos ese salto.", PELIGRO, -30, 35)
    except direccion.DireccionInvalida:
        return s("Redirige a una dirección que no es una web normal. No seguimos ese salto.", AVISO, -15)
    except Exception:  # sin respuesta, respuesta rara o destino inexistente
        return [sin_dato("saltos", "conexion", titulo, MIRO_SALTOS, "El sitio no respondió a la consulta.")]

    if actual.registrable == d.registrable:
        return s("No te saca del dominio que escribiste.", OK)
    camino = " → ".join(cadena)
    graves = [x for x in reglas.analizar(actual) if x.estado == PELIGRO]
    if graves:
        return s(f"Termina en otro sitio con señales de riesgo: {camino}. {graves[0].hallazgo}", PELIGRO, -25, 35)
    return s(f"Te lleva a otro dominio: {camino}.", AVISO, -4)


def _edad(creado: datetime, fuente: str) -> list[Senal]:
    dias = max(0, (datetime.now(timezone.utc) - creado).days)
    fecha = creado.strftime("%d/%m/%Y")

    def s(texto: str, estado: str, puntos: int, tope: int | None = None) -> list[Senal]:
        return [Senal("edad", "historial", "Antigüedad del dominio", MIRO_EDAD,
                      f"{texto} Registrado el {fecha} (según {fuente}).", estado, puntos, tope)]

    if dias < 30:
        return s(f"Es muy nuevo: {dias} días.", PELIGRO, -30, 45)
    if dias < 180:
        return s(f"Es reciente: {dias} días.", AVISO, -15, 74)
    if dias < 365:
        return s("Tiene menos de un año.", AVISO, -5)
    anios = int(dias / 365.25) or 1
    texto = f"Tiene {anios} {'año' if anios == 1 else 'años'}."
    if dias < 365 * 2:
        return s(texto, OK, 3)
    return s(texto, OK, 10 if dias >= 365 * 5 else 8)


def puntuar_edad(creado: datetime | None, fuente: str = "el registro") -> list[Senal]:
    if creado is None:
        return [sin_dato("edad", "historial", "Antigüedad del dominio", MIRO_EDAD,
                         "El registro de esta terminación no publicó la fecha o no respondió.")]
    return _edad(creado, fuente)


def leer_fecha(texto: str) -> datetime | None:
    m = re.match(r"\s*(\d{4})[-./](\d{2})[-./](\d{2})", texto)
    if not m:
        m2 = re.match(r"\s*(\d{2})-([A-Za-z]{3})-(\d{4})", texto)
        if not m2:
            return None
        try:
            return datetime.strptime("-".join(m2.groups()), "%d-%b-%Y").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    try:
        return datetime(*map(int, m.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None


def _rdap(dominio: str, limite: float) -> datetime | None:
    url = f"https://rdap.org/domain/{dominio}"
    for _ in range(3):
        d = direccion.leer(url)
        if d.esquema != "https":
            return None
        ruta = d.ruta + (f"?{d.consulta}" if d.consulta else "")
        estado, cabeceras, cuerpo = red.pedir("GET", "https", d.host, red.resolver(d.host)[0], ruta,
                                              limite, maximo=300_000)
        if estado in (301, 302, 303, 307, 308) and cabeceras.get("location"):
            url = urljoin(d.url, cabeceras["location"])
            continue
        if estado != 200:
            return None
        for evento in json.loads(cuerpo).get("events", []):
            if evento.get("eventAction") == "registration":
                return leer_fecha(str(evento.get("eventDate", "")))
        return None
    return None


def _whois(dominio: str, limite: float) -> datetime | None:
    tld = dominio.rsplit(".", 1)[-1]
    iana = red.whois("whois.iana.org", tld, limite)
    m = re.search(r"^\s*(?:refer|whois):\s*([A-Za-z0-9.-]+)\s*$", iana, re.M)
    if not m:
        return None
    texto = red.whois(m.group(1).lower(), dominio, limite)
    f = re.search(r"^\s*(?:creation date|created on|created|registered on|registration time|domain registration date)"
                  r"\s*\.*\s*:\s*(.+)$", texto, re.I | re.M)
    return leer_fecha(f.group(1)) if f else None


def edad(d: Direccion, limite: float) -> list[Senal]:
    if d.es_ip:
        return [sin_dato("edad", "historial", "Antigüedad del dominio", MIRO_EDAD, "Una IP no se registra como dominio.")]
    # En subdominios de servicios como github.io, el registro es el del servicio.
    dominio = direccion.registro_publico(d.host)
    mitad = time.monotonic() + max(0.0, limite - time.monotonic()) * 0.6
    for consulta, fuente, hasta in ((_rdap, "RDAP", mitad), (_whois, "WHOIS", limite)):
        try:
            creado = consulta(dominio, hasta)
        except Exception:  # red caída, formato inesperado: se informa como «no se pudo»
            creado = None
        if creado:
            return puntuar_edad(creado, fuente)
    return puntuar_edad(None)


def servidor(d: Direccion, ips: list[str], limite: float) -> list[Senal]:
    ip = ips[0]
    pais = sin_dato("red", "servidor", "Red y país", MIRO_RED, "El servicio de consulta no respondió.")
    try:
        texto = red.whois("whois.cymru.com", f" -v {ip}", limite)
        campos = [c.strip() for c in texto.strip().splitlines()[-1].split("|")]
        asn, _, _, cc, _, _, operador = campos
        if asn.isdigit():
            donde = f", red registrada en {cc}" if re.fullmatch(r"[A-Z]{2}", cc) else ""
            pais = Senal("red", "servidor", "Red y país", MIRO_RED,
                         f"{ip} pertenece a {operador} (AS{asn}){donde}. No indica dónde está el dueño del sitio.", INFO)
    except Exception:
        pass
    titulo, miro = "Nombre inverso", "El nombre que la IP declara tener (DNS inverso)."
    try:
        nombre = socket.gethostbyaddr(ip)[0]
        inverso = Senal("rdns", "servidor", titulo, miro, f"{ip} responde como {nombre}.", INFO)
    except OSError:
        inverso = sin_dato("rdns", "servidor", titulo, miro, "La IP no declara un nombre.")
    return [pais, inverso]
