"""Parecido con marcas conocidas: letras cambiadas, homógrafos y marca fuera de su dominio."""
import re
import unicodedata
from dataclasses import dataclass

from .direccion import Direccion
from .senal import AVISO, DOMINIO, MARCA, OK, PELIGRO, Senal


@dataclass(frozen=True)
class Marca:
    nombre: str
    claves: tuple[str, ...]
    oficiales: tuple[str, ...]


MARCAS = (
    Marca("BCP", ("bcp", "viabcp"), ("viabcp.com", "bcp.com.pe")),
    Marca("BBVA", ("bbva",), ("bbva.pe", "bbva.com", "bbva.es", "bbva.mx")),
    Marca("Interbank", ("interbank",), ("interbank.pe", "interbank.com.pe")),
    Marca("Scotiabank", ("scotiabank",), ("scotiabank.com.pe", "scotiabank.com")),
    Marca("Banco de la Nación", ("bancodelanacion",), ("bn.com.pe",)),
    Marca("MiBanco", ("mibanco",), ("mibanco.com.pe",)),
    Marca("Yape", ("yape",), ("yape.com.pe",)),
    Marca("SUNAT", ("sunat",), ("sunat.gob.pe",)),
    Marca("RENIEC", ("reniec",), ("reniec.gob.pe",)),
    Marca("Mercado Libre", ("mercadolibre", "mercadopago"),
          ("mercadolibre.com", "mercadolibre.com.pe", "mercadopago.com", "mercadopago.com.pe")),
    Marca("Google", ("google", "gmail"),
          ("google.com", "google.com.pe", "gmail.com", "googleapis.com", "youtube.com", "goo.gl")),
    Marca("Microsoft", ("microsoft", "outlook"),
          ("microsoft.com", "outlook.com", "live.com", "office.com", "microsoftonline.com")),
    Marca("Apple", ("apple", "icloud"), ("apple.com", "icloud.com")),
    Marca("PayPal", ("paypal",), ("paypal.com", "paypal.me")),
    Marca("Amazon", ("amazon",), ("amazon.com", "amazon.es", "amazonaws.com")),
    Marca("Facebook", ("facebook",), ("facebook.com", "fb.com")),
    Marca("Instagram", ("instagram",), ("instagram.com",)),
    Marca("WhatsApp", ("whatsapp",), ("whatsapp.com", "whatsapp.net", "wa.me")),
    Marca("Netflix", ("netflix",), ("netflix.com",)),
    Marca("GitHub", ("github",), ("github.com", "github.io", "githubusercontent.com")),
    Marca("Binance", ("binance",), ("binance.com",)),
    Marca("LinkedIn", ("linkedin",), ("linkedin.com",)),
    Marca("Dropbox", ("dropbox",), ("dropbox.com",)),
    Marca("Telegram", ("telegram",), ("telegram.org", "t.me")),
    Marca("TikTok", ("tiktok",), ("tiktok.com",)),
    Marca("Roblox", ("roblox",), ("roblox.com",)),
    Marca("Steam", ("steamcommunity", "steampowered"), ("steamcommunity.com", "steampowered.com")),
)

SENUELOS = ("login", "signin", "verify", "verifica", "secure", "seguro", "account", "cuenta", "update",
            "actualiza", "confirm", "password", "clave", "premio", "bono", "gratis", "bloque",
            "suspend", "wallet", "soporte", "support")

_PARECIDAS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "ɡ": "g", "ı": "i",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
})


def esqueleto(texto: str) -> str:
    """Reduce un nombre a como se ve a simple vista."""
    plano = "".join(c for c in unicodedata.normalize("NFKD", texto.lower()) if not unicodedata.combining(c))
    return plano.translate(_PARECIDAS).replace("rn", "m").replace("vv", "w")


def distancia_uno(a: str, b: str) -> bool:
    """Una letra de más, de menos, cambiada o dos vecinas invertidas."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        cambiada = a[i + 1:] == b[i + 1:]
        invertida = a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
        return cambiada or invertida
    corta, larga = sorted((a, b), key=len)
    return corta[i:] == larga[i + 1:]


def _oficial(d: Direccion) -> bool:
    return any(d.registrable in m.oficiales for m in MARCAS)


def nombradas(texto: str) -> list[Marca]:
    """Marcas que un texto menciona como palabra completa (o con sus palabras separadas)."""
    plano = "".join(c for c in unicodedata.normalize("NFKD", texto.lower()) if not unicodedata.combining(c))
    palabras = re.findall(r"[a-z0-9]+", plano)
    sueltas = set(palabras) | {"".join(p) for n in (2, 3, 4) for p in zip(*(palabras[i:] for i in range(n)))}
    return [m for m in MARCAS if sueltas & set(m.claves)]


def es_de(m: Marca, d: Direccion) -> bool:
    """El sitio es de la marca, o al menos su dominio se llama exactamente igual en otra terminación."""
    return d.registrable in m.oficiales or d.etiqueta in m.claves


def _senal(hallazgo: str, estado: str, puntos: int, tope: int | None = None) -> Senal:
    return Senal("marca", "direccion", "Parecido con marcas conocidas",
                 "Si el nombre imita a una marca o la usa fuera de su dominio oficial.",
                 hallazgo, estado, puntos, tope, (MARCA, DOMINIO) if estado == PELIGRO else ())


def revisar(d: Direccion, famoso: bool) -> Senal:
    """Devuelve la coincidencia más grave."""
    if d.es_ip:
        return _senal("No aplica: la dirección es un número IP.", OK, 0)
    if _oficial(d):
        return _senal(f"{d.registrable} es un dominio oficial de una marca conocida.", OK, 0)

    nombre = d.etiqueta
    forma = esqueleto(nombre)
    trozos = [t for t in nombre.split("-") if t]
    sub = [t for t in re.split(r"[.-]", d.subdominio) if t]
    ruta = re.split(r"[^a-z0-9]+", d.ruta.lower())
    hallazgos: list[Senal] = []

    for m in MARCAS:
        real = m.oficiales[0]
        for clave in m.claves:
            objetivo = esqueleto(clave)
            if nombre != clave and forma == objetivo and (not famoso or not nombre.isascii()):
                hallazgos.append(_senal(
                    f"«{nombre}» se ve como «{clave}» pero usa otros caracteres. El dominio de {m.nombre} es {real}.",
                    PELIGRO, -40, 25))
            if any(esqueleto(t) == objetivo for t in sub):
                hallazgos.append(_senal(
                    f"Aparece {m.nombre} delante del dominio, pero el sitio real es {d.registrable}, no {real}.",
                    AVISO if famoso else PELIGRO, -10 if famoso else -35, None if famoso else 35))
            if famoso:
                continue
            if nombre == clave:
                hallazgos.append(_senal(
                    f"Usa el nombre de {m.nombre} con otra terminación. El dominio oficial es {real}.",
                    AVISO, -20, 55))
            elif len(trozos) > 1 and any(esqueleto(t) == objetivo for t in trozos):
                hallazgos.append(_senal(
                    f"El dominio junta «{clave}» con otras palabras. El dominio de {m.nombre} es {real}.",
                    PELIGRO, -30, 40))
            elif len(clave) >= 5 and distancia_uno(forma, objetivo):
                hallazgos.append(_senal(
                    f"«{nombre}» se diferencia en una sola letra de «{clave}». El dominio de {m.nombre} es {real}.",
                    PELIGRO, -30, 40))
            elif len(clave) >= 5 and objetivo in forma and any(p in nombre for p in SENUELOS):
                hallazgos.append(_senal(
                    f"El dominio mezcla «{clave}» con una palabra gancho. El dominio de {m.nombre} es {real}.",
                    PELIGRO, -30, 40))
            elif clave in ruta:
                hallazgos.append(_senal(
                    f"La ruta menciona a {m.nombre}, pero el sitio es {d.registrable}.", AVISO, -8))

    if hallazgos:
        return min(hallazgos, key=lambda s: (s.puntos, s.tope or 101))
    return _senal("No encontramos imitaciones de las marcas que revisamos.", OK, 0)
