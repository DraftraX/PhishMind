"""Señales que salen solo de leer la dirección (sin red)."""
import unicodedata

from . import marcas, reputacion
from .direccion import Direccion
from .senal import AVISO, DOMINIO, INFO, OK, PELIGRO, Senal

ACORTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "s.id", "t.ly", "bit.do", "lnkd.in", "v.gd",
}
TLD_RAROS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work", "rest", "buzz",
    "cam", "icu", "cyou", "sbs", "cfd", "monster", "quest", "country", "stream", "gdn",
}
ALOJAMIENTO_DE_TERCEROS = {
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com", "telegra.ph", "graph.org",
    "forms.office.com", "storage.googleapis.com", "s3.amazonaws.com", "linktr.ee",
}


def _s(id_: str, titulo: str, miro: str, hallazgo: str, estado: str = OK, puntos: int = 0,
       tope: int | None = None) -> Senal:
    return Senal(id_, "direccion", titulo, miro, hallazgo, estado, puntos, tope,
                 (DOMINIO,) if estado == PELIGRO else ())


def _alfabetos(etiqueta: str) -> set[str]:
    nombres = (unicodedata.name(c, "").split(" ")[0] for c in etiqueta if c.isalpha())
    return {n for n in nombres if n in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN")}


def famoso(d: Direccion) -> bool:
    return not d.es_ip and reputacion.puesto(d.registrable) is not None


def lista(d: Direccion) -> Senal:
    def s(texto: str, estado: str, puntos: int = 0) -> Senal:
        return Senal("lista", "historial", "Dominio conocido",
                     "Si está entre los 100 000 dominios más visitados de una lista pública.",
                     texto, estado, puntos)

    if d.es_ip:
        return s("Es una IP, no un dominio: no tiene reputación propia.", INFO)
    p = reputacion.puesto(d.registrable)
    if p is None:
        return s(f"{d.registrable} no está en la lista. Eso es normal en sitios pequeños.", INFO)
    if p <= 10_000:
        return s(f"{d.registrable} está entre los 10 000 más visitados.", OK, 22)
    return s(f"{d.registrable} está entre los 100 000 más visitados.", OK, 15)


def analizar(d: Direccion) -> list[Senal]:
    es_famoso = famoso(d)
    senales = [marcas.revisar(d, es_famoso)]

    miro = "El inicio de la dirección: http o https."
    if d.esquema == "http":
        senales.append(_s("esquema", "Conexión sin cifrar", miro,
                          "Empieza con http: lo que escribas puede ser leído o cambiado en el camino.", AVISO, -15, 74))
    elif d.esquema_escrito:
        senales.append(_s("esquema", "Protocolo", miro, "Pide una conexión cifrada (https)."))
    else:
        senales.append(_s("esquema", "Protocolo", miro,
                          "No escribiste http ni https; analizamos la versión https.", INFO))

    miro = "Si en lugar de un nombre de dominio se usa un número IP."
    if d.es_ip:
        senales.append(_s("ip", "IP en vez de dominio", miro,
                          f"Lleva directo a {d.host}. Los sitios serios usan un nombre.", PELIGRO, -35, 40))
    else:
        senales.append(_s("ip", "IP en vez de dominio", miro, "Usa un nombre de dominio."))

    miro = "Si hay un @: lo que está antes no es el sitio al que entras."
    if d.usuario:
        senales.append(_s("arroba", "Símbolo @ en la dirección", miro,
                          f"Lo que está antes del @ es un señuelo. El sitio real es {d.host}.", PELIGRO, -35, 40))
    else:
        senales.append(_s("arroba", "Símbolo @ en la dirección", miro, "No hay @ antes del dominio."))

    miro = "Letras de otros alfabetos o acentos que se confunden con letras normales (punycode)."
    if any(len(_alfabetos(e)) > 1 for e in d.host_unicode.split(".")):
        senales.append(_s("idn", "Caracteres disfrazados", miro,
                          f"Mezcla alfabetos en un mismo nombre. En realidad es {d.host}.", PELIGRO, -35, 35))
    elif d.host != d.host_unicode:
        senales.append(_s("idn", "Caracteres especiales", miro,
                          f"Usa caracteres fuera del alfabeto inglés. En realidad es {d.host}.", AVISO, -8))
    else:
        senales.append(_s("idn", "Caracteres disfrazados", miro, "Solo usa letras, números y guiones comunes."))

    miro = "La terminación del dominio."
    ultimo = d.sufijo.rsplit(".", 1)[-1]
    if ultimo in TLD_RAROS:
        senales.append(_s("tld", "Terminación poco habitual", miro,
                          f".{ultimo} se usa a menudo en engaños porque es barata o confunde.", AVISO, -12))
    elif not d.es_ip:
        senales.append(_s("tld", "Terminación", miro, f".{d.sufijo} no está en nuestra lista de riesgo."))

    miro = "Largo de la dirección, cantidad de subdominios y guiones."
    rarezas, puntos = [], 0
    if len(d.original) > 100:
        rarezas.append(f"tiene {len(d.original)} caracteres")
        puntos -= 10 if len(d.original) > 200 else 6
    niveles = [e for e in d.subdominio.split(".") if e and e != "www"]
    if len(niveles) >= 3:
        rarezas.append(f"tiene {len(niveles)} subdominios encadenados")
        puntos -= 8
    if not d.es_ip and d.host_unicode.count("-") >= 3:
        rarezas.append("tiene muchos guiones")
        puntos -= 6
    if rarezas:
        senales.append(_s("forma", "Forma de la dirección", miro,
                          f"La dirección {', '.join(rarezas)}.", AVISO, puntos))
    else:
        senales.append(_s("forma", "Forma de la dirección", miro, "Largo y estructura normales."))

    miro = "Palabras que apuran o piden datos: verificar, cuenta, clave, premio."
    texto = f"{d.host_unicode}{d.ruta}".lower()
    halladas = [p for p in marcas.SENUELOS if p in texto]
    if not halladas:
        senales.append(_s("palabras", "Palabras gancho", miro, "Sin palabras gancho."))
    elif es_famoso:
        senales.append(_s("palabras", "Palabras gancho", miro, "Son habituales en un sitio conocido."))
    else:
        senales.append(_s("palabras", "Palabras gancho", miro,
                          f"Contiene: {', '.join(halladas[:4])}.", AVISO, -8))

    miro = "Si es un enlace acortado que esconde el destino."
    if d.registrable in ACORTADORES:
        senales.append(_s("acortador", "Enlace acortado", miro,
                          f"{d.registrable} acorta enlaces: no ves a dónde vas.", AVISO, -20, 65))
    elif d.host in ALOJAMIENTO_DE_TERCEROS:
        senales.append(_s("acortador", "Contenido de terceros", miro,
                          f"En {d.host} cualquiera puede publicar. Que el dominio sea conocido no avala la página.",
                          AVISO, -10, 70))
    else:
        senales.append(_s("acortador", "Enlace acortado", miro, "No es un acortador conocido."))
    return senales
