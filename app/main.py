"""API de PhishMind. No guarda ni registra las direcciones consultadas."""
import json
import os
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import amenazas, analisis, direccion, red, reputacion
from .limite import Limite

PUBLICO = Path(__file__).resolve().parents[1] / "public"
CUERPO_MAXIMO = 8192
NDJSON = "application/x-ndjson"

CABECERAS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
limite = Limite()
limite_fuentes = Limite(maximo=30)
reputacion.precargar()


@app.middleware("http")
async def cabeceras(peticion: Request, siguiente):
    respuesta = await siguiente(peticion)
    respuesta.headers.update(CABECERAS)
    if peticion.url.path.startswith("/api/"):
        respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


def _error(estado: int, mensaje: str, **cabeceras_extra) -> JSONResponse:
    return JSONResponse({"error": mensaje}, status_code=estado, headers=cabeceras_extra)


@app.exception_handler(Exception)
async def fallo(_: Request, __: Exception):
    return JSONResponse({"error": "Algo falló de nuestro lado. Inténtalo otra vez."}, 500, headers=CABECERAS)


def _ip_cliente(peticion: Request) -> str:
    # Solo en Vercel confiamos en la cabecera: la plataforma la escribe ella misma.
    if os.environ.get("VERCEL"):
        reenviada = peticion.headers.get("x-real-ip") or peticion.headers.get("x-forwarded-for", "")
        if reenviada:
            return reenviada.split(",")[0].strip()
    return peticion.client.host if peticion.client else "?"


def _demasiadas(espera: int) -> JSONResponse:
    return _error(429, f"Hiciste muchas consultas seguidas. Espera {espera} segundos.", **{"Retry-After": str(espera)})


@app.get("/api/fuentes")
def fuentes(peticion: Request):
    """Qué bases se consultan y de cuándo son. De paso deja las listas listas para el primer análisis."""
    if espera := limite_fuentes.permitir(_ip_cliente(peticion)):
        return _demasiadas(espera)
    return {"fuentes": amenazas.estado(time.monotonic() + 7)}


@app.post("/api/analizar")
async def analizar(peticion: Request):
    inicio = time.monotonic()
    if not peticion.headers.get("content-type", "").startswith("application/json"):
        return _error(415, "Envía la dirección en formato JSON.")
    cuerpo = b""
    async for trozo in peticion.stream():
        cuerpo += trozo
        if len(cuerpo) > CUERPO_MAXIMO:
            return _error(413, "La consulta es demasiado grande.")
    try:
        url = json.loads(cuerpo)["url"]
        if not isinstance(url, str):
            raise TypeError
    except (ValueError, KeyError, TypeError, RecursionError):
        return _error(400, "Falta la dirección que quieres analizar.")

    espera = limite.permitir(_ip_cliente(peticion))
    if espera:
        return _demasiadas(espera)
    try:
        d = direccion.leer(url)
        destino = await analisis.resolver(d)
    except direccion.DireccionInvalida as e:
        return _error(400, str(e))
    except red.DestinoBloqueado:
        return _error(400, "Esa dirección apunta a una red privada o interna, así que no la analizamos. "
                           "Si te llegó en un mensaje, no la abras.")

    eventos = analisis.analizar(d, destino, inicio)
    if NDJSON in peticion.headers.get("accept", ""):
        async def lineas():
            try:
                async for e in eventos:
                    yield json.dumps(e, ensure_ascii=False) + "\n"
            except Exception:
                yield json.dumps({"tipo": "error", "error": "El análisis se interrumpió. Inténtalo otra vez."}) + "\n"

        return StreamingResponse(lineas(), media_type=NDJSON)
    ultimo = None
    async for ultimo in eventos:
        pass
    return JSONResponse(ultimo)


if PUBLICO.is_dir():  # en local; en Vercel lo sirve la CDN
    app.mount("/", StaticFiles(directory=PUBLICO, html=True), name="publico")
