"""Bases públicas de phishing y malware, consultadas en cada análisis.

Dos clases de fuente:
- Listas: se descargan enteras y se buscan aquí, así que su editor no sabe qué dirección consultas.
- Filtros DNS: se les pregunta en vivo solo por el nombre del dominio, nunca por la dirección completa.

Una fuente que falla dice «no respondió». Nunca cuenta como «limpio».
"""
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from . import red, reputacion
from .direccion import ALOJAMIENTOS, Direccion
from .puntaje import TOPE_CONFIRMADO
from .reglas import ACORTADORES, ALOJAMIENTO_DE_TERCEROS
from .senal import AVISO, CREDENCIALES, CRIPTO, INFO, MALWARE, OK, PELIGRO, Senal, sin_dato

COINCIDE, MISMO_SITIO, MISMO_DOMINIO, NADA, CAIDA, NO_APLICA = (
    "coincide", "mismo_sitio", "mismo_dominio", "sin_coincidencia", "no_respondio", "no_aplica")

PHISHING, PELIGROSO = "Phishing confirmado", "Sitio peligroso confirmado"
CADUCA = 24 * 3600  # una copia más vieja que esto ya no se usa
ESPERA_TRAS_FALLO = 60
LIMITE_LISTA, LIMITE_DNS = 6.0, 3.0
CARPETA = Path(tempfile.gettempdir()) / "phishmind-listas-v1"
MIRO = "Si la dirección, el sitio o su dominio figuran en bases públicas de phishing y malware."

# Sitios donde muchas personas publican bajo el mismo nombre: solo cuenta la dirección exacta.
COMPARTIDOS = ACORTADORES | ALOJAMIENTO_DE_TERCEROS | set(ALOJAMIENTOS) | {
    "github.com", "gitlab.com", "raw.githubusercontent.com", "bitbucket.org", "t.me", "medium.com", "pastebin.com",
    "facebook.com", "www.facebook.com", "youtube.com", "www.youtube.com", "canva.com", "www.canva.com",
    "dropbox.com", "www.dropbox.com", "1drv.ms", "onedrive.live.com", "google.com", "www.google.com",
    "docs.googleusercontent.com", "imagizer.imageshack.com", "archive.org", "ipfs.io",
}
_hilos = ThreadPoolExecutor(max_workers=24, thread_name_prefix="amenazas")
_fechas = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fechas")


# --- Forma común de las entradas ---------------------------------------------------------------

def clave_url(host: str, ruta: str, consulta: str, puerto: int | None = None) -> str:
    """Dirección sin protocolo ni fragmento. La raíz de un sitio queda como el nombre solo."""
    ruta = unquote(ruta, errors="replace").rstrip("/")
    puerto_ = f":{puerto}" if puerto not in (None, 80, 443) else ""
    clave = f"{host.rstrip('.').lower()}{puerto_}{ruta}" + (f"?{unquote(consulta, errors='replace')}" if consulta else "")
    return re.sub(r"[\r\n]", "", clave)


def _bloque(entradas) -> bytes:
    """Una entrada por línea. Buscar en el bloque es más rápido que armar un conjunto al arrancar."""
    return b"\n" + "\n".join(entradas).encode("utf-8", "replace") + b"\n"


def _leer_dominios(datos: bytes) -> bytes:
    lineas = (x.strip().lower() for x in datos.decode("utf-8", "replace").splitlines())
    return _bloque(x for x in lineas if x and x[0] != "#" and "." in x)


def _leer_metamask(datos: bytes) -> bytes:
    j = json.loads(datos)
    permitidos = set(j.get("whitelist", ()))
    return _bloque(x.rstrip("/") for x in j["blacklist"] if isinstance(x, str) and "." in x and x not in permitidos)


def _leer_urls(datos: bytes) -> bytes:
    salida = []
    for linea in datos.decode("utf-8", "replace").splitlines():
        linea = linea.strip()
        if not linea or linea[0] == "#":
            continue
        try:
            u = urlsplit(linea if "://" in linea else f"http://{linea}")
            if u.hostname and "." in u.hostname:
                salida.append(clave_url(u.hostname, u.path, u.query, u.port))
        except ValueError:
            continue
    return _bloque(salida)


# --- Listas descargables -----------------------------------------------------------------------

@dataclass
class Copia:
    bloque: bytes
    etag: str
    publicada: str  # fecha que declara el editor, en ISO; vacía si no la publica
    comprobada: float  # última vez que confirmamos que es la versión vigente
    entradas: int


@dataclass
class Lista:
    id: str
    nombre: str
    enlace: str
    url: str
    leer: Callable[[bytes], bytes]
    vida: int  # segundos antes de preguntar si hay versión nueva
    maximo: int  # bytes ya descomprimidos
    minimo: int  # menos entradas que esto es una descarga rota
    historial: str = ""  # feed Atom del que sale la fecha si el servidor no manda Last-Modified
    por_ruta: bool = False  # una entrada con ruta abarca lo que cuelga de ella
    tipos: tuple[str, ...] = ()
    clase: str = "lista"
    copia: Copia | None = None
    _no_antes: float = 0.0
    _candado: threading.Lock = field(default_factory=threading.Lock)

    def _edad(self) -> float:
        return time.time() - self.copia.comprobada if self.copia else float("inf")

    def vigente(self) -> Copia | None:
        return self.copia if 0 <= self._edad() + 1 < CADUCA else None

    def _archivo(self) -> Path:
        return CARPETA / f"{self.id}.txt"

    def _leer_disco(self) -> None:
        try:
            cabeza, _, bloque = self._archivo().read_bytes().partition(b"\n")
            m = json.loads(cabeza)
            bloque = b"\n" + bloque
            if m["url"] == self.url and m["suma"] == hashlib.sha256(bloque).hexdigest():
                self.copia = Copia(bloque, m["etag"], m["publicada"], m["comprobada"], m["entradas"])
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def _guardar(self) -> None:
        c = self.copia
        cabeza = json.dumps({"url": self.url, "suma": hashlib.sha256(c.bloque).hexdigest(), "etag": c.etag,
                             "publicada": c.publicada, "comprobada": c.comprobada, "entradas": c.entradas})
        try:
            CARPETA.mkdir(mode=0o700, exist_ok=True)
            temporal = self._archivo().with_suffix(f".{os.getpid()}-{threading.get_ident()}")
            temporal.write_bytes(cabeza.encode() + c.bloque)  # el bloque ya empieza con salto de línea
            os.replace(temporal, self._archivo())
        except OSError:  # sin disco se sigue con la copia en memoria
            pass

    def _fecha_del_historial(self, limite: float) -> str:
        cuerpo, _ = red.descargar(self.historial, limite, 400_000)
        m = re.search(rb"<updated>(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:Z|\+00:00)</updated>", cuerpo or b"")
        return f"{m.group(1).decode()}Z" if m else ""

    def _descargar(self, limite: float) -> None:
        fecha = _fechas.submit(self._fecha_del_historial, limite) if self.historial else None
        datos, cabeceras = red.descargar(self.url, limite, self.maximo, self.copia.etag if self.copia else "")
        publicada = ""
        if cabeceras.get("last-modified"):
            try:
                publicada = parsedate_to_datetime(cabeceras["last-modified"]).astimezone(timezone.utc) \
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, TypeError):
                pass
        if fecha:
            try:
                publicada = fecha.result(timeout=max(0.0, min(1.5, limite - time.monotonic()))) or publicada
            except Exception:  # sin fecha del editor se muestra la de nuestra comprobación
                pass
        if datos is None:
            c = self.copia
            self.copia = Copia(c.bloque, c.etag, publicada or c.publicada, time.time(), c.entradas)
        else:
            bloque = self.leer(datos)
            entradas = bloque.count(b"\n") - 1
            if entradas < self.minimo:
                raise red.FalloRed("La lista llegó incompleta.")
            self.copia = Copia(bloque, cabeceras.get("etag", ""), publicada, time.time(), entradas)
        self._guardar()

    def obtener(self, limite: float) -> Copia | None:
        """La copia más reciente posible antes del límite, o None."""
        if self._edad() < self.vida:
            return self.copia
        if not self._candado.acquire(timeout=max(0.0, limite - time.monotonic())):
            return self.vigente()
        try:
            if self.copia is None:
                self._leer_disco()
            if self._edad() >= self.vida and time.monotonic() >= self._no_antes:
                if self.vigente():  # hay con qué responder: no se espera mucho por la nueva
                    limite = min(limite, time.monotonic() + 2.5)
                try:
                    self._descargar(limite)
                except Exception:  # red caída, formato inesperado: se usa la copia o «no respondió»
                    self._no_antes = time.monotonic() + ESPERA_TRAS_FALLO
            return self.vigente()
        finally:
            self._candado.release()

    def ficha(self) -> dict:
        c = self.copia
        return {"id": self.id, "nombre": self.nombre, "enlace": self.enlace, "clase": self.clase,
                "publicada": c.publicada if c else "", "entradas": c.entradas if c else None,
                "comprobada": _iso(c.comprobada) if c else ""}

    def buscar(self, d: Direccion, bloque: bytes) -> tuple[str, str]:
        def esta(texto: str) -> bool:
            return b"\n" + texto.encode("utf-8", "replace") + b"\n" in bloque

        compartido = d.host in COMPARTIDOS
        sin_www = d.host.removeprefix("www.")
        hosts = [d.host] if d.es_ip else list(dict.fromkeys((d.host, sin_www, f"www.{sin_www}")))
        ruta = unquote(d.ruta, errors="replace").rstrip("/")

        for h in hosts:
            if (ruta or d.consulta) and esta(clave_url(h, d.ruta, d.consulta)):
                return COINCIDE, "Figura esta dirección exacta."
            if self.por_ruta:
                trozos = ruta.split("/")
                if any(esta(h + "/".join(trozos[:n])) for n in range(2, len(trozos) + 1)):
                    return COINCIDE, "Figura esta página."
        if compartido:
            return NADA, "No figura esta dirección."
        for h in hosts:
            if esta(h):
                return COINCIDE, f"Figura el sitio {h}."
        if not d.es_ip:
            # Si figura un dominio, también caen sus subdominios. Nunca al revés, ni por encima del
            # dominio registrable (que en github.io o vercel.app es el de cada persona).
            trozos = d.host.split(".")
            for n in range(1, len(trozos)):
                padre = ".".join(trozos[n:])
                if len(padre) < len(d.registrable):
                    break
                if padre not in COMPARTIDOS and reputacion.puesto(padre) is None and esta(padre):
                    return COINCIDE, f"Figura su dominio, {padre}."
        if reputacion.puesto(d.registrable) is not None:
            return NADA, "No figura esta dirección."
        if any(b"\n" + f"{h}{x}".encode() in bloque for h in hosts for x in "/?"):
            return MISMO_SITIO, "Figura otra página de este mismo sitio."
        if not d.es_ip and any(f".{d.registrable}{x}".encode() in bloque for x in "\n/?"):
            return MISMO_DOMINIO, f"Figura otro sitio del dominio {d.registrable}."
        return NADA, "No figura."

    def consultar(self, d: Direccion, limite: float) -> dict:
        copia = self.obtener(limite)
        if not copia:
            return {**self.ficha(), "estado": CAIDA, "detalle": "No respondió."}
        estado, detalle = self.buscar(d, copia.bloque)
        return {**self.ficha(), "estado": estado, "detalle": detalle}


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- Fuentes que se consultan en vivo ----------------------------------------------------------

@dataclass
class EnVivo:
    id: str
    nombre: str
    enlace: str
    preguntar: Callable[[Direccion, float], tuple[str, str, tuple[str, ...]]]
    clase: str = "dns"
    tipos: tuple[str, ...] = ()

    def ficha(self) -> dict:
        return {"id": self.id, "nombre": self.nombre, "enlace": self.enlace, "clase": self.clase,
                "publicada": "", "entradas": None, "comprobada": _iso(time.time())}

    def consultar(self, d: Direccion, limite: float) -> dict:
        try:
            estado, detalle, tipos = self.preguntar(d, min(limite, time.monotonic() + LIMITE_DNS))
        except Exception:  # sin respuesta o respuesta rara: jamás se toma como limpio
            return {**self.ficha(), "estado": CAIDA, "detalle": "No respondió."}
        return {**self.ficha(), "estado": estado, "detalle": detalle, "tipos": tipos}


_SIN_NOMBRE = (NO_APLICA, "La dirección es una IP: no hay un nombre que consultar.", ())


def _quad9(d: Direccion, limite: float) -> tuple[str, str, tuple[str, ...]]:
    """Quad9 marca un bloqueo con NXDOMAIN sin autoridad; un dominio que no existe sí la trae."""
    if d.es_ip:
        return _SIN_NOMBRE

    def bloquea(r: dict) -> bool:
        return r["codigo"] == 3 and r["autoridad"] == 0 and not r["recursivo"]

    r = red.dns_cifrado(d.host, "dns.quad9.net", "9.9.9.9", limite)
    if r["codigo"] not in (0, 3):
        raise red.FalloRed("El DNS dio un error.")
    if not bloquea(r):
        return NADA, "No lo bloquea.", ()
    if bloquea(red.dns_cifrado(d.host, "dns10.quad9.net", "9.9.9.10", limite)):
        raise red.FalloRed("El servidor sin filtro responde igual.")
    return COINCIDE, "Lo bloquea por seguridad; su servidor sin filtro no.", ()


def _doh(servidor: str, ip: str, nombre: str, limite: float) -> tuple[int, set[str]]:
    estado, _, cuerpo = red.pedir("GET", "https", servidor, ip, f"/dns-query?type=A&name={quote(nombre, safe='')}",
                                  limite, 32_000, {"Accept": "application/dns-json"})
    datos = json.loads(cuerpo)
    if estado != 200 or datos["Status"] not in (0, 3):
        raise red.FalloRed("El DNS dio un error.")
    return datos["Status"], {r.get("data") for r in datos.get("Answer", []) if r.get("type") == 1}


def _cloudflare(d: Direccion, limite: float) -> tuple[str, str, tuple[str, ...]]:
    """1.1.1.2 responde 0.0.0.0 a lo que bloquea."""
    if d.es_ip:
        return _SIN_NOMBRE
    if _doh("security.cloudflare-dns.com", "1.1.1.2", d.host, limite)[1] != {"0.0.0.0"}:
        return NADA, "No lo bloquea.", ()
    if _doh("cloudflare-dns.com", "1.1.1.1", d.host, limite)[1] == {"0.0.0.0"}:
        return NADA, "El dominio no apunta a ningún servidor.", ()
    return COINCIDE, "Lo bloquea por seguridad; su servidor sin filtro no.", ()


def _safe_browsing(d: Direccion, limite: float) -> tuple[str, str, tuple[str, ...]]:
    """Google Safe Browsing v5. Recibe la dirección completa: por eso está apagado de fábrica."""
    host = "safebrowsing.googleapis.com"
    ruta = f"/v5/urls:search?alt=json&urls={quote(d.url, safe='')}"
    estado, _, cuerpo = red.pedir("GET", "https", host, red.resolver(host)[0], ruta, limite, 64_000,
                                  {"X-Goog-Api-Key": os.environ["GOOGLE_SAFE_BROWSING_API_KEY"].strip()})
    if estado != 200:
        raise red.FalloRed(f"Respondió {estado}.")
    amenazas = {t for a in json.loads(cuerpo or b"{}").get("threats", []) for t in a.get("threatTypes", [])}
    if not amenazas:
        return NADA, "No figura.", ()
    if "SOCIAL_ENGINEERING" in amenazas:
        return COINCIDE, "Figura como página de engaño.", (CREDENCIALES,)
    return COINCIDE, "Figura como sitio con software dañino.", (MALWARE,)


_GITHUB = "https://raw.githubusercontent.com"
LISTAS = (
    Lista("cert_pl", "CERT Polska", "https://cert.pl/en/warning-list/", "https://hole.cert.pl/domains/v2/domains.txt",
          _leer_dominios, vida=900, maximo=12_000_000, minimo=10_000),
    Lista("phishing_database", "Phishing.Database", "https://github.com/Phishing-Database/Phishing.Database",
          f"{_GITHUB}/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/phishing-links-ACTIVE1.txt",
          _leer_urls, vida=3 * 3600, maximo=16_000_000, minimo=5_000,
          historial="https://github.com/Phishing-Database/Phishing.Database/commits/master/phishing-links-ACTIVE.atom"),
    Lista("metamask", "MetaMask eth-phishing-detect", "https://github.com/MetaMask/eth-phishing-detect",
          f"{_GITHUB}/MetaMask/eth-phishing-detect/main/src/config.json",
          _leer_metamask, vida=1800, maximo=14_000_000, minimo=10_000, por_ruta=True, tipos=(CRIPTO,),
          historial="https://github.com/MetaMask/eth-phishing-detect/commits/main/src/config.json.atom"),
)
_DNS = (
    EnVivo("quad9", "Quad9", "https://quad9.net/service/threat-blocking/", _quad9),
    EnVivo("cloudflare", "Cloudflare 1.1.1.2", "https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families",
           _cloudflare),
)
_GOOGLE = EnVivo("safe_browsing", "Google Safe Browsing", "https://safebrowsing.google.com/", _safe_browsing, "api")


def fuentes() -> tuple:
    return LISTAS + _DNS + ((_GOOGLE,) if os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip() else ())


# --- Uso desde el análisis ---------------------------------------------------------------------

def _en_paralelo(tareas: dict, limite: float, tarde: Callable) -> list[dict]:
    """tareas: fuente -> función sin argumentos. Las que no llegan a tiempo pasan por `tarde`."""
    futuros = {_hilos.submit(f): fuente for fuente, f in tareas.items()}
    listos, _ = wait(futuros, timeout=max(0.0, limite - time.monotonic()))
    return [fut.result() if fut in listos and not fut.exception() else tarde(fuente)
            for fut, fuente in futuros.items()]


def consultar(d: Direccion, limite: float) -> list[dict]:
    limite = min(limite, time.monotonic() + LIMITE_LISTA)
    f = {i: x for i, x in enumerate(fuentes())}
    return _en_paralelo(
        {i: (lambda x=x: x.consultar(d, limite - 0.1)) for i, x in f.items()}, limite,
        lambda i: {**f[i].ficha(), "estado": CAIDA, "detalle": "No respondió a tiempo."})


def estado(limite: float) -> list[dict]:
    """Prepara las listas y cuenta de cuándo son. Las fuentes en vivo no tienen fecha propia."""
    f = {i: x for i, x in enumerate(LISTAS)}
    listas = _en_paralelo(
        {i: (lambda x=x: {"disponible": x.obtener(limite - 0.1) is not None, **x.ficha()}) for i, x in f.items()},
        limite, lambda i: {**f[i].ficha(), "disponible": False})
    return listas + [{**x.ficha(), "comprobada": "", "disponible": None} for x in fuentes() if x not in LISTAS]


def en_listas(d: Direccion) -> list[str]:
    """Nombres de las listas ya cargadas que incluyen esta dirección. No toca la red."""
    return [x.nombre for x in LISTAS if (c := x.vigente()) and x.buscar(d, c.bloque)[0] == COINCIDE]


def _y(nombres: list[str]) -> str:
    return nombres[0] if len(nombres) == 1 else f"{', '.join(nombres[:-1])} y {nombres[-1]}"


def _s(hallazgo: str, estado_: str, **k) -> Senal:
    return Senal("amenazas", "amenazas", "Bases de amenazas", MIRO, hallazgo, estado_, **k)


def senal(resultados: list[dict]) -> Senal:
    def con(estado_: str) -> list[dict]:
        return [r for r in resultados if r["estado"] == estado_]

    tipos = {x.id: x.tipos for x in LISTAS}
    if si := con(COINCIDE):
        de_phishing = any(r["clase"] != "dns" and MALWARE not in r.get("tipos", ()) for r in si)
        hallados = [t for r in si for t in (*tipos.get(r["id"], ()), *r.get("tipos", ()))]
        detalle = f" {si[0]['detalle']}" if len(si) == 1 else ""
        return _s(f"Denunciada en {_y([r['nombre'] for r in si])}.{detalle}", PELIGRO, puntos=-70,
                  tope=TOPE_CONFIRMADO, tipos=tuple(dict.fromkeys(hallados)),
                  confirma=PHISHING if de_phishing else PELIGROSO)
    if sitio := con(MISMO_SITIO):
        return _s(f"{_y([r['nombre'] for r in sitio])} incluye otra página de este mismo sitio.", PELIGRO,
                  puntos=-35, tope=40)
    if dominio := con(MISMO_DOMINIO):
        return _s(f"{_y([r['nombre'] for r in dominio])} incluye otro sitio de este mismo dominio.", AVISO,
                  puntos=-20, tope=60)
    respondieron, caidas = con(NADA), con(CAIDA)
    if not respondieron:
        return sin_dato("amenazas", "amenazas", "Bases de amenazas", MIRO, "Ninguna base respondió.")
    faltan = f" Sin respuesta de {_y([r['nombre'] for r in caidas])}." if caidas else ""
    return _s(f"No figura en {_y([r['nombre'] for r in respondieron])}.{faltan} "
              "Un engaño recién creado puede no estar todavía.", INFO if caidas else OK)


def senal_destino(d: Direccion, nombres: list[str]) -> Senal:
    return Senal("destino", "amenazas", "Destino del enlace", "Si alguno de los sitios a los que te lleva está denunciado.",
                 f"El enlace lleva a {d.host}, que figura en {_y(nombres)}.", PELIGRO, -70, TOPE_CONFIRMADO,
                 confirma=PHISHING)
