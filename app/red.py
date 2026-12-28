"""Acceso a la red protegido contra SSRF.

Regla: primero se resuelve el nombre, se validan TODAS sus IP y solo se conecta a una IP
ya validada (el nombre no se vuelve a resolver, así que no hay DNS rebinding).
"""
import http.client
import ipaddress
import json
import socket
import ssl
import struct
import threading
import time
import zlib
from contextlib import contextmanager
from urllib.parse import quote, urlsplit

import certifi

AGENTE = "PhishMind/3.0 (+https://phishmind.archity.pe)"
PUERTOS_PERMITIDOS = {80, 443, 43, 853}  # 43 (WHOIS) y 853 (DNS cifrado) nunca los elige quien consulta

_REDES_BLOQUEADAS = tuple(ipaddress.ip_network(r) for r in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10",
    "ff00::/8",
))


def contexto_tls() -> ssl.SSLContext:
    """Mismo almacén de raíces en todas partes (el de Windows viene incompleto para Python)."""
    return ssl.create_default_context(cafile=certifi.where())


class DestinoBloqueado(Exception):
    pass


class NoExiste(Exception):
    pass


class FalloRed(Exception):
    pass


def ip_publica(ip: str) -> bool:
    try:
        d = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if d.version == 6 and (d.scope_id or d not in ipaddress.ip_network("2000::/3")):
        return False
    if any(d.version == r.version and d in r for r in _REDES_BLOQUEADAS):
        return False
    return d.is_global


def _no_existe_segun_dns_publico(nombre: str) -> bool:
    """Segunda opinión a dns.google, siempre en una IP fija. Solo es True con un NXDOMAIN claro."""
    try:
        estado, _, cuerpo = pedir("GET", "https", "dns.google", "8.8.8.8",
                                  f"/resolve?type=A&name={quote(nombre, safe='')}", time.monotonic() + 1.8, 16_000)
        return estado == 200 and json.loads(cuerpo).get("Status") == 3
    except (OSError, FalloRed, DestinoBloqueado, http.client.HTTPException, ValueError, AttributeError):
        return False


def resolver(host: str) -> list[str]:
    """IP públicas del host (IPv4 primero). Si alguna es interna, se rechaza el host entero."""
    nombre = host.rstrip(".").lower()
    if nombre == "localhost" or nombre.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        raise DestinoBloqueado(host)
    try:
        info = socket.getaddrinfo(nombre, None, type=socket.SOCK_STREAM)
    except UnicodeError:
        raise FalloRed("El DNS no respondió.") from None
    except OSError as e:  # incluye socket.gaierror
        ausente = (socket.EAI_NONAME, 11001, 11004, getattr(socket, "EAI_NODATA", -5))
        # Hay entornos (Vercel) que dan un error genérico del sistema cuando el nombre no existe.
        if (isinstance(e, socket.gaierror) and e.errno in ausente) or _no_existe_segun_dns_publico(nombre):
            raise NoExiste(host) from None
        raise FalloRed("El DNS no respondió.") from None
    ips = list(dict.fromkeys(i[4][0] for i in info))
    if not ips:
        raise NoExiste(host)
    if not all(ip_publica(ip) for ip in ips):
        raise DestinoBloqueado(host)
    return sorted(ips, key=lambda ip: ":" in ip)


def _restante(limite: float) -> float:
    r = limite - time.monotonic()
    if r <= 0.05:
        raise FalloRed("Se agotó el tiempo.")
    return r


@contextmanager
def conexion(ip: str, puerto: int, limite: float):
    """Socket a una IP validada. Se corta al llegar al límite aunque el servidor gotee datos."""
    if not ip_publica(ip) or puerto not in PUERTOS_PERMITIDOS:
        raise DestinoBloqueado(ip)
    s = socket.create_connection((ip, puerto), timeout=_restante(limite))

    def cortar() -> None:
        try:
            socket.socket.shutdown(s, socket.SHUT_RDWR)
        except OSError:
            pass

    reloj = threading.Timer(_restante(limite), cortar)
    reloj.daemon = True
    reloj.start()
    try:
        yield s
    finally:
        reloj.cancel()
        s.close()


def certificado(host: str, ip: str, limite: float) -> dict:
    """Certificado verificado de ip:443. Lanza ssl.SSLCertVerificationError si no es válido."""
    ctx = contexto_tls()
    with conexion(ip, 443, limite) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        return t.getpeercert()


def _leer(r: http.client.HTTPResponse, maximo: int, cortar: bool) -> bytes:
    """Con cortar=True se queda con el principio; si no, pasarse del máximo es un fallo."""
    if not cortar:
        cuerpo = r.read(maximo + 1)
        if len(cuerpo) > maximo:
            raise FalloRed("Respuesta demasiado grande.")
        return cuerpo
    partes, total = [], 0
    try:
        while total < maximo and (trozo := r.read(min(16_384, maximo - total))):
            partes.append(trozo)
            total += len(trozo)
    except (OSError, http.client.HTTPException):
        if not partes:
            raise
    return b"".join(partes)


def pedir(metodo: str, esquema: str, host: str, ip: str, ruta: str, limite: float, maximo: int = 0,
          extra: dict[str, str] | None = None, solo_html: bool = False) -> tuple[int, dict[str, str], bytes]:
    """Una sola petición HTTP, sin seguir redirecciones. Con maximo=0 no se lee el cuerpo.

    Con solo_html=True se lee el principio del cuerpo únicamente si es HTML: nunca se bajan archivos.
    """
    lineas = "".join(f"{k}: {v}\r\n" for k, v in {"Accept": "*/*", **(extra or {})}.items())
    with conexion(ip, 443 if esquema == "https" else 80, limite) as s:
        canal = contexto_tls().wrap_socket(s, server_hostname=host) if esquema == "https" else s
        try:
            cabecera_host = f"[{host}]" if ":" in host else host
            canal.sendall((f"{metodo} {ruta} HTTP/1.1\r\nHost: {cabecera_host}\r\nUser-Agent: {AGENTE}\r\n"
                           f"{lineas}Connection: close\r\n\r\n").encode("ascii"))
            r = http.client.HTTPResponse(canal, method=metodo)
            r.begin()
            if solo_html and "html" not in (r.getheader("content-type") or "").lower():
                maximo = 0
            cuerpo = _leer(r, maximo, solo_html) if maximo else b""
            return r.status, {k.lower(): v for k, v in r.getheaders()}, cuerpo
        finally:
            canal.close()


def descomprimir(datos: bytes, maximo: int, cortar: bool = False) -> bytes:
    """gzip o deflate con tamaño de salida acotado (contra bombas de descompresión)."""
    d = zlib.decompressobj(wbits=47)
    try:
        salida = d.decompress(datos, maximo + 1)
    except zlib.error:
        raise FalloRed("Datos comprimidos dañados.") from None
    if cortar:
        return salida[:maximo]
    if len(salida) > maximo or not d.eof:
        raise FalloRed("Respuesta demasiado grande o cortada.")
    return salida


def descargar(url: str, limite: float, maximo: int, etag: str = "") -> tuple[bytes | None, dict[str, str]]:
    """Descarga completa de una lista (URL fija del código). None si no cambió desde ese ETag."""
    u = urlsplit(url)
    extra = {"Accept-Encoding": "gzip"}
    if etag:
        extra["If-None-Match"] = etag
    estado, cabeceras, cuerpo = pedir("GET", "https", u.hostname, resolver(u.hostname)[0],
                                      u.path + (f"?{u.query}" if u.query else ""), limite, maximo, extra)
    _restante(limite)  # si el reloj cortó la conexión, lo recibido no es fiable
    if estado == 304 and etag:
        return None, cabeceras
    if estado != 200:
        raise FalloRed(f"Respondió {estado}.")
    largo = cabeceras.get("content-length", "")
    if largo.isdigit() and int(largo) != len(cuerpo):
        raise FalloRed("Descarga cortada.")
    if cabeceras.get("content-encoding", "").lower() == "gzip":
        cuerpo = descomprimir(cuerpo, maximo)
    return cuerpo, cabeceras


def dns_cifrado(nombre: str, servidor: str, ip: str, limite: float) -> dict:
    """Consulta A por DNS sobre TLS (RFC 7858). Devuelve las banderas que distinguen un bloqueo."""
    etiquetas = b"".join(bytes([len(e)]) + e.encode("ascii") for e in nombre.split("."))
    mensaje = struct.pack(">6H", 0x504D, 0x0100, 1, 0, 0, 0) + etiquetas + b"\0" + struct.pack(">2H", 1, 1)
    with conexion(ip, 853, limite) as s, contexto_tls().wrap_socket(s, server_hostname=servidor) as t:
        t.sendall(struct.pack(">H", len(mensaje)) + mensaje)
        datos = b""
        while len(datos) < 2 or len(datos) < 2 + struct.unpack(">H", datos[:2])[0]:
            trozo = t.recv(4096)
            if not trozo:
                raise FalloRed("El DNS cerró la conexión.")
            datos += trozo
    if len(datos) < 14:
        raise FalloRed("Respuesta de DNS incompleta.")
    ident, banderas, _, respuestas, autoridad, _ = struct.unpack(">6H", datos[2:14])
    if ident != 0x504D or not banderas & 0x8000:
        raise FalloRed("Respuesta de DNS inesperada.")
    return {"codigo": banderas & 15, "recursivo": bool(banderas & 0x80),
            "respuestas": respuestas, "autoridad": autoridad}


def whois(servidor: str, consulta: str, limite: float, maximo: int = 64_000) -> str:
    ip = resolver(servidor)[0]
    with conexion(ip, 43, limite) as s:
        s.sendall(f"{consulta}\r\n".encode("ascii"))
        datos = b""
        while len(datos) < maximo:
            trozo = s.recv(4096)
            if not trozo:
                break
            datos += trozo
    _restante(limite)
    return datos.decode("utf-8", "replace")
