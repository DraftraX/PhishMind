"""Lectura y validación de la URL, sin tocar la red."""
import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import idna
import tldextract

LARGO_MAXIMO = 2048
PUERTOS = {None, 80, 443}

# Alojamientos donde cada subdominio es de una persona distinta y que la Public Suffix List no
# incluye. Así, una página mala en uno de ellos no mancha (ni un sitio famoso avala) a las demás.
ALOJAMIENTOS = (
    "weebly.com", "weeblysite.com", "wordpress.com", "tumblr.com", "000webhostapp.com", "godaddysites.com",
    "surge.sh", "gitbook.io", "web.core.windows.net", "webcindario.com", "edgeone.app", "edgeone.dev",
    "strikingly.com", "mystrikingly.com", "jimdosite.com", "jimdofree.com", "ucoz.com", "webnode.page",
    "zapier.app", "contaboserver.net", "hostingersite.com", "ipfs.io", "substack.com", "temporary.site",
    "wcomhost.com", "sharepoint.com", "bc.googleusercontent.com", "eu.cc", "canva.site",
)

# Lista de sufijos incluida en el paquete: sin descargas ni caché en disco.
_extraer = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True,
                                 extra_suffixes=ALOJAMIENTOS)
_extraer_publico = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class DireccionInvalida(ValueError):
    """El mensaje se muestra tal cual a quien consulta."""


@dataclass(frozen=True)
class Direccion:
    original: str
    esquema: str
    esquema_escrito: bool
    usuario: str
    host: str  # ASCII (punycode) o IP normalizada
    host_unicode: str
    es_ip: bool
    puerto: int | None
    ruta: str
    consulta: str
    subdominio: str  # unicode
    etiqueta: str  # nombre principal, unicode
    sufijo: str
    registrable: str  # ASCII

    @property
    def url(self) -> str:
        """URL reconstruida sin usuario ni fragmento."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        puerto = f":{self.puerto}" if self.puerto else ""
        consulta = f"?{self.consulta}" if self.consulta else ""
        return f"{self.esquema}://{host}{puerto}{self.ruta}{consulta}"

    def partes(self) -> list[dict]:
        p = [{"tipo": "protocolo", "texto": f"{self.esquema}://"}]
        if self.usuario:
            p.append({"tipo": "usuario", "texto": f"{self.usuario}@"})
        if self.es_ip:
            p.append({"tipo": "ip", "texto": f"[{self.host}]" if ":" in self.host else self.host})
        else:
            if self.subdominio:
                p.append({"tipo": "subdominio", "texto": f"{self.subdominio}."})
            nombre = f"{self.etiqueta}.{self.sufijo}" if self.sufijo else self.etiqueta
            p.append({"tipo": "dominio", "texto": nombre})
        if self.puerto:
            p.append({"tipo": "puerto", "texto": f":{self.puerto}"})
        if self.ruta:
            p.append({"tipo": "ruta", "texto": self.ruta})
        if self.consulta:
            p.append({"tipo": "consulta", "texto": f"?{self.consulta}"})
        return p


def registro_publico(host: str) -> str:
    """Dominio que figura en el registro (ignora sufijos privados como github.io)."""
    ext = _extraer_publico(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ".".join(host.split(".")[-2:])


def _como_ip(host: str) -> str | None:
    """Reconoce también IP escritas en decimal, octal o hexadecimal, como hace el navegador."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    ultima = host.rsplit(".", 1)[-1]
    if re.fullmatch(r"\d+|0x[0-9a-f]*", ultima):
        try:
            return socket.inet_ntoa(socket.inet_aton(host))
        except (OSError, UnicodeError):
            raise DireccionInvalida("Ese número no es una dirección IP válida.") from None
    return None


def _a_unicode(etiqueta: str) -> str:
    if etiqueta.startswith("xn--"):
        try:
            return etiqueta[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return etiqueta
    return etiqueta


def _a_ascii(host: str) -> str:
    try:
        host = idna.uts46_remap(host, std3_rules=False, transitional=False)
        etiquetas = [
            e if e.isascii() else "xn--" + e.encode("punycode").decode("ascii")
            for e in host.split(".")
        ]
    except (idna.IDNAError, UnicodeError):
        raise DireccionInvalida("El nombre del sitio tiene caracteres no válidos.") from None
    ascii_ = ".".join(etiquetas)
    if len(ascii_) > 253 or not all(re.fullmatch(r"[a-z0-9_-]{1,63}", e) for e in etiquetas):
        raise DireccionInvalida("El nombre del sitio no es válido.")
    return ascii_


def leer(texto: str) -> Direccion:
    original = (texto or "").strip()
    if not original:
        raise DireccionInvalida("Escribe o pega una dirección.")
    if len(original) > LARGO_MAXIMO:
        raise DireccionInvalida(f"La dirección es demasiado larga (máximo {LARGO_MAXIMO} caracteres).")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in original):
        raise DireccionInvalida("La dirección no puede tener espacios ni saltos de línea.")

    if any(unicodedata.category(c) in ("Cs", "Cf") for c in original):  # invisibles o rotos
        raise DireccionInvalida("La dirección tiene caracteres invisibles. Cópiala de nuevo o escríbela a mano.")

    limpio = original.replace("\\", "/")  # los navegadores tratan \ como /
    escrito = bool(re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", limpio))
    if not escrito:
        if re.match(r"(javascript|data|file|mailto|tel|vbscript|ftp|blob|about):", limpio, re.I):
            raise DireccionInvalida("Solo analizamos direcciones web (http o https).")
        limpio = "https://" + limpio

    try:
        u = urlsplit(limpio)
        puerto = u.port
        host = unquote(u.hostname or "").rstrip(".").lower()
    except ValueError:
        raise DireccionInvalida("No entendemos esa dirección. Revisa que esté completa.") from None
    if u.scheme.lower() not in ("http", "https"):
        raise DireccionInvalida("Solo analizamos direcciones web (http o https).")
    if puerto not in PUERTOS:
        raise DireccionInvalida("Solo analizamos los puertos web 80 y 443.")

    usuario = u.netloc.rpartition("@")[0]
    if any(unicodedata.category(c).startswith(("C", "Z")) for c in host):
        raise DireccionInvalida("El nombre del sitio tiene caracteres no válidos.")
    if not host:
        raise DireccionInvalida("Falta el nombre del sitio, por ejemplo example.com.")

    ip = _como_ip(host) if "%" not in host else None
    if ip is None:
        ascii_ = _a_ascii(host)
        ip = _como_ip(ascii_)  # dígitos de ancho completo y similares
    if ip:
        return Direccion(original, u.scheme.lower(), escrito, usuario, ip, ip, True, puerto,
                         u.path, u.query, "", ip, "", ip)
    if ascii_ == "localhost":  # se deja pasar para que la red lo rechace como destino interno
        return Direccion(original, u.scheme.lower(), escrito, usuario, ascii_, ascii_, False, puerto,
                         u.path, u.query, "", ascii_, "", ascii_)
    if "." not in ascii_:
        raise DireccionInvalida("Falta la terminación del dominio, por ejemplo .com o .pe.")

    ext = _extraer(ascii_)
    if ext.domain and ext.suffix:
        sub, etiqueta, sufijo = ext.subdomain, ext.domain, ext.suffix
    elif ext.suffix == ascii_ and ascii_.count(".") > 1:  # comodines como *.my.canva.site
        sub, (etiqueta, sufijo) = "", ascii_.split(".", 1)
    else:  # sufijo desconocido o reservado (.invalid, .example)
        trozos = ascii_.split(".")
        sub, etiqueta, sufijo = ".".join(trozos[:-2]), trozos[-2], trozos[-1]

    def uni(s: str) -> str:
        return ".".join(_a_unicode(e) for e in s.split(".")) if s else ""

    return Direccion(original, u.scheme.lower(), escrito, usuario, ascii_, uni(ascii_), False, puerto,
                     u.path, u.query, uni(sub), uni(etiqueta), uni(sufijo), f"{etiqueta}.{sufijo}")
