"""Metadatos de la página: qué dice ser, qué pide y a dónde lo manda. Nunca se ejecuta su código."""
import re
import time
import unicodedata
from html.parser import HTMLParser
from urllib.parse import urljoin

from . import comprobaciones, direccion, marcas, red, reputacion, visita
from .direccion import Direccion
from .senal import AVISO, CREDENCIALES, INFO, MALWARE, MARCA, OK, PELIGRO, Senal, sin_dato

MIRO_FORMULARIO = "Si la página pide contraseñas o datos de tarjeta y a qué sitio los envía."
MIRO_MARCA = "Si el título o el nombre de la página usan una marca que no es dueña del dominio."
MIRO_REFRESCO = "Si la página te manda sola a otro sitio."
MIRO_CODIGO = "Código escondido a propósito, marcos invisibles y otros trucos para ocultar el contenido."
MIRO_ARCHIVO = "Si el enlace baja un archivo en lugar de abrir una página."
SEGUNDOS_LECTURA = 1.5

_CLAVE = re.compile(r"passw|contrase|passcode|\botp\b", re.I)
_TARJETA = re.compile(r"cc-(?:number|csc|exp)|card.?(?:num|no\b)|\bcvv|\bcvc|(?:num\w*|nro).{0,3}tarjeta|tarjeta.{0,3}(?:num|nro)", re.I)
_OFUSCADO = (
    (re.compile(r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\("), "ejecuta texto codificado"),
    (re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k"), "código empaquetado"),
    (re.compile(r"document\.write(?:ln)?\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\("), "escribe la página desde texto codificado"),
    (re.compile(r"(?:\\x[0-9a-fA-F]{2}){40}"), "texto en hexadecimal"),
    (re.compile(r"atob\s*\(\s*['\"][A-Za-z0-9+/=]{400}"), "bloque grande en base64"),
    (re.compile(r"fromCharCode\s*\((?:\s*\d{1,3}\s*,){40}"), "texto en códigos de caracteres"),
)
_EJECUTABLES = (".exe", ".msi", ".apk", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".dmg", ".iso", ".lnk", ".ps1", ".hta")
_TIPO_EJECUTABLE = re.compile(r"msdownload|android\.package|x-msi|x-dosexec|java-archive|x-apple-diskimage|x-ms-installer")


def _limpio(texto: str | None, largo: int = 200) -> str:
    """Una línea, sin controles ni marcas que cambien el sentido de lectura."""
    t = " ".join("".join(c if unicodedata.category(c)[0] != "C" else " " for c in texto or "").split())
    return t if len(t) <= largo else t[:largo - 1].rstrip() + "…"


class _Lector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.idioma = self.generador = self.descripcion = self.sitio = self.titulo_og = ""
        self.favicon = self.canonica = self.base = self.refresco = ""
        self.formularios: list[dict] = []
        self.sueltos = {"campos": 0, "clave": False, "tarjeta": False}
        self.recursos: set[str] = set()
        self.marcos_ocultos = self.scripts = self.letras = 0
        self.codigo: list[str] = []
        self._titulo: list[str] = []
        self._en = ""
        self._form: dict | None = None

    @property
    def titulo(self) -> str:
        return "".join(self._titulo)

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in reversed(attrs)}  # el primer atributo repetido es el que vale
        if tag == "html":
            self.idioma = self.idioma or a.get("lang", "")
        elif tag == "base":
            self.base = self.base or a.get("href", "")
        elif tag == "title" and not self._titulo:
            self._en = "title"
        elif tag in ("script", "style"):
            self._en = tag
            if tag == "script":
                self.scripts += 1
                self._recurso(a.get("src"))
        elif tag == "meta":
            self._meta(a)
        elif tag == "link":
            rel = a.get("rel", "").lower().split()
            if "icon" in rel and not self.favicon:
                self.favicon = a.get("href", "")
            elif "canonical" in rel and not self.canonica:
                self.canonica = a.get("href", "")
            elif "stylesheet" in rel:
                self._recurso(a.get("href"))
        elif tag == "img":
            self._recurso(a.get("src"))
        elif tag == "iframe":
            self._recurso(a.get("src"))
            estilo = a.get("style", "").replace(" ", "").lower()
            if a.get("src") and ("display:none" in estilo or "visibility:hidden" in estilo
                                 or {a.get("width"), a.get("height")} & {"0", "1"}):
                self.marcos_ocultos += 1
        elif tag == "form":
            self._form = {"campos": 0, "clave": False, "tarjeta": False, "accion": a.get("action", ""),
                          "metodo": "POST" if a.get("method", "").lower() == "post" else "GET"}
            if len(self.formularios) < 20:
                self.formularios.append(self._form)
        elif tag in ("input", "select", "textarea"):
            self._campo(a)

    def _meta(self, a: dict) -> None:
        nombre = (a.get("name") or a.get("property") or "").lower()
        texto = a.get("content", "")
        if nombre == "description":
            self.descripcion = self.descripcion or texto
        elif nombre == "generator":
            self.generador = self.generador or texto
        elif nombre == "og:site_name":
            self.sitio = self.sitio or texto
        elif nombre == "og:title":
            self.titulo_og = self.titulo_og or texto
        elif a.get("http-equiv", "").lower() == "refresh":
            self.refresco = self.refresco or texto

    def _campo(self, a: dict) -> None:
        tipo = a.get("type", "text").lower()
        if tipo in ("hidden", "submit", "button", "reset", "image"):
            return
        destino = self._form or self.sueltos
        pista = " ".join(a.get(k, "") for k in ("name", "id", "autocomplete", "placeholder", "aria-label"))
        destino["campos"] += 1
        destino["clave"] |= tipo == "password" or bool(_CLAVE.search(pista[:400]))
        destino["tarjeta"] |= bool(_TARJETA.search(pista[:400]))

    def _recurso(self, ruta: str | None) -> None:
        if ruta and len(self.recursos) < 400:
            self.recursos.add(ruta[:2048])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        if tag == self._en:
            self._en = ""
            self.codigo.append("\n")

    def handle_data(self, data):
        if self._en == "title":
            self._titulo.append(data[:500])
        elif self._en == "script":
            self.codigo.append(data)
        elif self._en != "style":
            self.letras += len(data.strip())


def _texto(v: visita.Visita) -> str:
    cuerpo = v.cuerpo
    if v.cabeceras.get("content-encoding", "").lower() in ("gzip", "deflate"):  # aunque no lo pedimos
        cuerpo = red.descomprimir(cuerpo, visita.MAXIMO_HTML, cortar=True)
    m = (re.search(r"charset=[\"']?([\w-]+)", v.cabeceras.get("content-type", ""), re.I)
         or re.search(r"charset=[\"']?([\w-]+)", cuerpo[:2048].decode("ascii", "replace"), re.I))
    try:
        return cuerpo.decode(m.group(1) if m else "utf-8", "replace")
    except LookupError:
        return cuerpo.decode("utf-8", "replace")


def _leer(html: str) -> _Lector:
    lector = _Lector()
    hasta = time.monotonic() + SEGUNDOS_LECTURA
    for i in range(0, len(html), 16_384):  # por trozos, para poder parar si la página está hecha para atascar
        lector.feed(html[i:i + 16_384])
        if time.monotonic() > hasta:
            break
    return lector


def _dir(base: str, ruta: str) -> Direccion | None:
    try:
        return direccion.leer(urljoin(base, ruta.strip()))
    except ValueError:  # incluye DireccionInvalida
        return None


def _refresco(texto: str, base: str) -> tuple[int, Direccion] | None:
    m = re.match(r"\s*(\d{1,6})[\d.]*\s*[;,]\s*(?:url\s*=\s*)?[\"']?([^\"']+)", texto[:2300], re.I)
    d = _dir(base, m.group(2)) if m else None
    return (int(m.group(1)), d) if d else None


def _sin_consulta(d: Direccion) -> str:
    return _limpio(d.url.partition("?")[0], 160)


def _archivo(v: visita.Visita) -> str:
    """Nombre del archivo si la respuesta es una descarga y no una página."""
    disposicion = v.cabeceras.get("content-disposition", "")
    tipo = v.cabeceras.get("content-type", "").lower()
    if v.estado != 200 or ("html" in tipo and "attachment" not in disposicion.lower()):
        return ""
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", disposicion, re.I)
    nombre = m.group(1) if m else v.final.ruta.rsplit("/", 1)[-1]
    peligroso = nombre.lower().endswith(_EJECUTABLES) or _TIPO_EJECUTABLE.search(tipo)
    return _limpio(nombre or "archivo", 80) if "attachment" in disposicion.lower() or peligroso else ""


def _pagina(id_: str, titulo: str, miro: str, hallazgo: str, estado: str, **k) -> Senal:
    return Senal(id_, "pagina", titulo, miro, hallazgo, estado, **k)


def examinar(v: visita.Visita) -> tuple[dict, list[Senal], list[Direccion]]:
    """Metadatos para mostrar, señales que puntúan y otros destinos a los que la página te manda."""
    d = v.final
    datos = {
        "leida": False, "motivo": "", "direccion": _sin_consulta(d), "estado_http": v.estado,
        "tipo": _limpio(v.cabeceras.get("content-type", "").split(";")[0], 60),
        "saltos": [{"direccion": _sin_consulta(x), "estado": e} for x, e in v.saltos],
        "titulo": "", "descripcion": "", "sitio": "", "generador": "", "idioma": "", "favicon": "", "canonica": "",
        "formularios": [], "marcas": [], "refresco": "", "recursos_externos": [], "ofuscacion": [], "marcos_ocultos": 0,
    }
    if archivo := _archivo(v):
        datos["motivo"] = f"El enlace descarga un archivo: {archivo}. No lo bajamos."
        famoso = reputacion.puesto(d.registrable) is not None
        ejecutable = archivo.lower().endswith(_EJECUTABLES) or _TIPO_EJECUTABLE.search(datos["tipo"])
        grave = ejecutable and not famoso
        return datos, [_pagina("archivo", "Descarga directa", MIRO_ARCHIVO,
                               f"El enlace baja «{archivo}»" + (", un programa. No lo abras." if grave else "."),
                               PELIGRO if grave else AVISO, puntos=-30 if grave else -5, tope=40 if grave else None,
                               tipos=(MALWARE,) if grave else ())], []
    if "html" not in datos["tipo"] or not v.cuerpo:
        datos["motivo"] = "La respuesta no es una página web." if datos["tipo"] and "html" not in datos["tipo"] \
            else "El sitio respondió sin contenido."
        return datos, [sin_dato("formulario", "pagina", "Contenido de la página", MIRO_FORMULARIO, datos["motivo"])], []

    p = _leer(_texto(v))
    base = urljoin(d.url, p.base) if p.base else d.url
    famoso = reputacion.puesto(d.registrable) is not None
    senales: list[Senal] = []

    # Quién dice ser
    favicon = _dir(base, p.favicon) if p.favicon and not p.favicon.lower().startswith("data:") else None
    canonica = _dir(base, p.canonica) if p.canonica else None
    # Un título que solo repite el nombre del sitio (ana.github.io) no está usando una marca.
    dice = re.sub(re.escape(d.host), " ", f"{p.titulo[:500]} | {p.sitio[:200]} | {p.titulo_og[:300]}", flags=re.I)
    nombradas = marcas.nombradas(dice)
    ajenas = [] if famoso else [m for m in nombradas if not marcas.es_de(m, d)]

    # Qué pide y a dónde lo manda
    pide_clave = pide_tarjeta = False
    externos: list[Direccion] = []
    for f in [*p.formularios, {**p.sueltos, "accion": "", "metodo": ""}]:
        if not f["campos"]:
            continue
        destino = _dir(base, f["accion"]) or d
        fuera = destino.registrable != d.registrable
        sensible = f["clave"] or f["tarjeta"]
        pide_clave |= f["clave"]
        pide_tarjeta |= f["tarjeta"]
        if fuera and sensible:
            externos.append(destino)
        datos["formularios"].append({"campos": f["campos"], "clave": f["clave"], "tarjeta": f["tarjeta"],
                                     "destino": destino.host, "externo": fuera, "metodo": f["metodo"]})
    que = " y ".join(t for t, si in (("contraseña", pide_clave), ("datos de tarjeta", pide_tarjeta)) if si)

    titulo = "Datos que pide"
    rechazo = v.estado >= 400 and not que
    desconocidos = [x for x in externos if reputacion.puesto(x.registrable) is None]
    if desconocidos:
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO,
                               f"Pide {que} y lo envía a otro sitio: {desconocidos[0].host}.", PELIGRO,
                               puntos=-30, tope=40, tipos=(CREDENCIALES,)))
    elif externos:
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO,
                               f"Pide {que} y lo envía a {externos[0].host}, un sitio conocido.", AVISO, puntos=-5))
    elif que and d.esquema == "http":
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO,
                               f"Pide {que} por una conexión sin cifrar.", PELIGRO, puntos=-20, tope=44,
                               tipos=(CREDENCIALES,)))
    elif que:
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO,
                               f"Pide {que} y se queda en {d.host}. Es normal si es el sitio que esperabas.", INFO))
    elif rechazo:
        datos["motivo"] = (f"El sitio respondió con el error {v.estado} a nuestro servidor. Lo de abajo es de esa "
                           "página de error; a tu navegador puede mostrarle otra cosa.")
        senales.append(sin_dato("formulario", "pagina", titulo, MIRO_FORMULARIO,
                                f"El sitio respondió con el error {v.estado} a nuestro servidor."))
    elif p.letras < 200 and p.scripts:
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO,
                               "La página se arma con JavaScript, que no ejecutamos: podría pedir datos sin que lo veamos.",
                               INFO))
    else:
        senales.append(_pagina("formulario", titulo, MIRO_FORMULARIO, "No pide contraseñas ni datos de tarjeta.", OK))

    titulo = "Marca que usa la página"
    if ajenas and que:
        m = ajenas[0]
        senales.append(_pagina("marca_pagina", titulo, MIRO_MARCA,
                               f"Se presenta como {m.nombre} y pide {que}, pero el sitio es {d.registrable}, "
                               f"no {m.oficiales[0]}.", PELIGRO, puntos=-45, tope=20, tipos=(MARCA, CREDENCIALES)))
    elif ajenas:
        m = ajenas[0]
        senales.append(_pagina("marca_pagina", titulo, MIRO_MARCA,
                               f"El título nombra a {m.nombre}, pero el sitio es {d.registrable}. Puede ser solo una "
                               "mención.", AVISO, puntos=-6))
    else:
        senales.append(_pagina("marca_pagina", titulo, MIRO_MARCA, "No usa el nombre de una marca ajena.", OK))

    # A dónde te manda sola
    otros: list[Direccion] = []
    if r := _refresco(p.refresco, base):
        datos["refresco"] = f"{_sin_consulta(r[1])} a los {r[0]} s"
        if r[1].registrable != d.registrable:
            otros.append(r[1])
            senales.append(_pagina("refresco", "Salto automático", MIRO_REFRESCO,
                                   f"A los {r[0]} segundos te manda a {r[1].host}.", AVISO, puntos=-8))

    # Qué esconde
    codigo = "".join(p.codigo)
    datos["ofuscacion"] = [nombre for patron, nombre in _OFUSCADO if patron.search(codigo)]
    datos["marcos_ocultos"] = p.marcos_ocultos
    trucos = [*datos["ofuscacion"], *(["marcos invisibles"] if p.marcos_ocultos else [])]
    if trucos:
        senales.append(_pagina("codigo", "Contenido escondido", MIRO_CODIGO,
                               f"Encontramos: {', '.join(trucos)}." + (" Es habitual en sitios grandes." if famoso else ""),
                               INFO if famoso else AVISO, puntos=0 if famoso else -8))
    else:
        senales.append(_pagina("codigo", "Contenido escondido", MIRO_CODIGO, "Sin código escondido a la vista.", OK))

    externos_ = {x.host for ruta in p.recursos if (x := _dir(base, ruta)) and x.registrable != d.registrable}
    datos.update(
        leida=True, titulo=_limpio(p.titulo), descripcion=_limpio(p.descripcion, 300), sitio=_limpio(p.sitio, 100),
        generador=_limpio(p.generador, 100), idioma=_limpio(p.idioma, 20), marcas=[m.nombre for m in nombradas],
        favicon=_sin_consulta(favicon) if favicon else ("incrustado en la página" if p.favicon else ""),
        canonica=_sin_consulta(canonica) if canonica else "", recursos_externos=sorted(externos_)[:12])
    return datos, senales, otros


def revisar(d: Direccion, ips: list[str], limite: float, salida: dict) -> list[Senal]:
    """Sigue el enlace y lee la página. Deja en `salida` los metadatos y los destinos."""
    v = visita.abrir(d, ips, limite)
    senales = comprobaciones.redirecciones(d, v)
    destinos = [x for x, _ in v.saltos[1:]]
    if v.fin or not v.saltos:
        motivo = "El sitio no respondió." if v.fin == visita.CAIDA else "No llegamos a una página final."
        senales.append(sin_dato("formulario", "pagina", "Contenido de la página", MIRO_FORMULARIO, motivo))
        salida.update(metadatos={"leida": False, "motivo": motivo,
                                 "saltos": [{"direccion": _sin_consulta(x), "estado": e} for x, e in v.saltos]},
                      destinos=destinos)
        return senales
    try:
        datos, de_pagina, otros = examinar(v)
    except Exception:  # HTML imposible de leer
        datos = {"leida": False, "motivo": "No pudimos leer la página.", "saltos": []}
        de_pagina, otros = [sin_dato("formulario", "pagina", "Contenido de la página", MIRO_FORMULARIO)], []
    salida.update(metadatos=datos, destinos=destinos + otros)
    return senales + de_pagina
