"""Abre la dirección como lo haría un navegador, pero sin ejecutar nada y validando cada salto."""
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin

from . import direccion, red
from .direccion import Direccion

MAXIMO_SALTOS = 4
MAXIMO_HTML = 400_000
DEMASIADOS, INTERNA, INVALIDA, CAIDA = "demasiados", "interna", "invalida", "caida"


@dataclass
class Visita:
    saltos: list[tuple[Direccion, int]] = field(default_factory=list)  # dirección y código HTTP
    fin: str = ""  # vacío si se llegó a una respuesta final
    cabeceras: dict[str, str] = field(default_factory=dict)
    cuerpo: bytes = b""

    @property
    def final(self) -> Direccion:
        return self.saltos[-1][0]

    @property
    def estado(self) -> int:
        return self.saltos[-1][1]

    def hosts(self) -> list[str]:
        cadena: list[str] = []
        for d, _ in self.saltos:
            if not cadena or cadena[-1] != d.host:
                cadena.append(d.host)
        return cadena


def abrir(d: Direccion, ips: list[str], limite: float) -> Visita:
    v = Visita()
    actual, ip = d, ips[0]
    try:
        while True:
            ruta = quote(actual.ruta or "/", safe="/%:@!$&'()*+,;=-._~")
            if actual.consulta:
                ruta += "?" + quote(actual.consulta, safe="/?%:@!$&'()*+,;=-._~")
            estado, v.cabeceras, v.cuerpo = red.pedir(
                "GET", actual.esquema, actual.host, ip, ruta, limite, MAXIMO_HTML,
                extra={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5", "Accept-Language": "es,en;q=0.7"},
                solo_html=True)
            v.saltos.append((actual, estado))
            destino = v.cabeceras.get("location")
            if estado not in (301, 302, 303, 307, 308) or not destino:
                return v
            if len(v.saltos) > MAXIMO_SALTOS:
                v.fin = DEMASIADOS
                return v
            actual = direccion.leer(urljoin(actual.url, destino.strip()))
            ip = red.resolver(actual.host)[0]  # rechaza redes internas antes de conectar
    except red.DestinoBloqueado:
        v.fin = INTERNA
    except direccion.DireccionInvalida:
        v.fin = INVALIDA
    except Exception:  # sin respuesta, respuesta rara o destino inexistente
        v.fin = CAIDA
    return v
