"""Orquesta las comprobaciones en paralelo y entrega el avance como eventos."""
import asyncio
import time
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor

from . import amenazas, comprobaciones, pagina, red, reglas
from .direccion import Direccion
from .puntaje import calcular
from .senal import Senal, sin_dato

LIMITE_TOTAL = 8.6
LIMITE_DNS = 2.5
_hilos = ThreadPoolExecutor(max_workers=32)

PASOS = (
    ("amenazas", "Buscando en las bases de phishing y malware"),
    ("direccion", "Leyendo la dirección"),
    ("reputacion", "Buscando en la lista de dominios conocidos"),
    ("dns", "Preguntando al DNS"),
    ("tls", "Revisando el certificado"),
    ("saltos", "Abriendo la página sin ejecutarla"),
    ("edad", "Consultando la antigüedad"),
    ("servidor", "Ubicando el servidor"),
)

_SIN_RESPUESTA = {
    "amenazas": ("amenazas", "amenazas", "Bases de amenazas", amenazas.MIRO),
    "tls": ("tls", "conexion", "Certificado de seguridad", comprobaciones.MIRO_TLS),
    "saltos": ("saltos", "conexion", "Redirecciones", comprobaciones.MIRO_SALTOS),
    "edad": ("edad", "historial", "Antigüedad del dominio", comprobaciones.MIRO_EDAD),
    "servidor": ("red", "servidor", "Red y país", comprobaciones.MIRO_RED),
}


class Destino:
    """Resultado del DNS, resuelto una sola vez y ya validado."""

    def __init__(self, ips: list[str], existe: bool | None):
        self.ips, self.existe = ips, existe


async def resolver(d: Direccion) -> Destino:
    """Lanza red.DestinoBloqueado si apunta a una red interna."""
    bucle = asyncio.get_running_loop()
    try:
        ips = await asyncio.wait_for(bucle.run_in_executor(_hilos, red.resolver, d.host), LIMITE_DNS)
        return Destino(ips, True)
    except red.NoExiste:
        return Destino([], False)
    except (red.FalloRed, TimeoutError):
        return Destino([], None)


def _paso(id_: str, senales: list[Senal]) -> dict:
    return {"tipo": "paso", "id": id_, "senales": [s.dict() for s in senales]}


def _seguro(id_: str, funcion, *args) -> list[Senal]:
    try:
        return funcion(*args)
    except Exception:  # una comprobación rota no tumba el análisis
        return [sin_dato(*_SIN_RESPUESTA[id_])]


def _amenazas(d: Direccion, limite: float, salida: dict) -> list[Senal]:
    salida["fuentes"] = amenazas.consultar(d, limite)
    return [amenazas.senal(salida["fuentes"])]


def _destinos(d: Direccion, destinos: list[Direccion]) -> list[Senal]:
    """Busca en las listas los sitios a los que lleva el enlace."""
    for x in destinos:
        if x.url != d.url and (nombres := amenazas.en_listas(x)):
            return [amenazas.senal_destino(x, nombres)]
    return []


async def analizar(d: Direccion, destino: Destino, inicio: float) -> AsyncIterator[dict]:
    limite = inicio + LIMITE_TOTAL
    yield {"tipo": "inicio", "pasos": [{"id": i, "texto": t} for i, t in PASOS], "partes": d.partes(),
           "host": d.host, "host_visible": d.host_unicode, "registrable": d.registrable}

    todas: list[Senal] = []
    salida: dict = {}  # lo que las tareas dejan además de sus señales
    for id_, senales in (("direccion", reglas.analizar(d)), ("reputacion", [reglas.lista(d)]),
                         ("dns", [comprobaciones.dns(d, destino.ips, destino.existe)])):
        todas += senales
        yield _paso(id_, senales)

    bucle = asyncio.get_running_loop()
    tareas: dict[asyncio.Future, str] = {}

    def lanzar(id_: str, funcion, *args) -> None:
        tareas[bucle.run_in_executor(_hilos, _seguro, id_, funcion, *args)] = id_

    lanzar("amenazas", _amenazas, d, limite - 0.4, salida)
    lanzar("edad", comprobaciones.edad, d, limite - 0.2 if destino.ips else min(limite, time.monotonic() + 3.5))
    if destino.ips:
        lanzar("tls", comprobaciones.tls, d, destino.ips, min(limite, time.monotonic() + 4.5))
        lanzar("saltos", pagina.revisar, d, destino.ips, limite - 0.3, salida)
        lanzar("servidor", comprobaciones.servidor, d, destino.ips, min(limite, time.monotonic() + 4))
    else:
        for id_ in ("tls", "saltos", "servidor"):
            senales = [sin_dato(*_SIN_RESPUESTA[id_], "No hay un servidor al que conectarse.")]
            todas += senales
            yield _paso(id_, senales)

    pendientes = set(tareas)
    while pendientes:
        listas, pendientes = await asyncio.wait(
            pendientes, timeout=max(0.0, limite - time.monotonic()), return_when=asyncio.FIRST_COMPLETED)
        if not listas:
            break
        for t in listas:
            todas += t.result()
            yield _paso(tareas[t], t.result())
            if any(s.confirma for s in t.result()):  # ya hay veredicto: lo demás es contexto
                limite = min(limite, time.monotonic() + 3)
    for t in pendientes:
        senales = [sin_dato(*_SIN_RESPUESTA[tareas[t]], "Tardó demasiado.")]
        todas += senales
        yield _paso(tareas[t], senales)
    if destinos := salida.get("destinos"):
        todas += await bucle.run_in_executor(_hilos, _destinos, d, destinos)

    yield {
        "tipo": "resultado",
        **calcular(todas),
        "partes": d.partes(),
        "host": d.host,
        "host_visible": d.host_unicode,
        "registrable": d.registrable,
        "existe": destino.existe,
        "senales": [s.dict() for s in todas],
        "fuentes": salida.get("fuentes", []),
        "metadatos": salida.get("metadatos"),
        "segundos": round(time.monotonic() - inicio, 1),
    }
