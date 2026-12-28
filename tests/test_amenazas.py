"""Bases de amenazas: coincidencias, hosting compartido y fuentes que fallan. Todo simulado."""
import json
import threading
import time

import pytest

from app import amenazas, direccion, red
from app.amenazas import CAIDA, COINCIDE, MISMO_DOMINIO, MISMO_SITIO, NADA, NO_APLICA
from app.puntaje import calcular
from app.senal import OK, Senal

CERT, PDB, MM = amenazas.LISTAS
DOMINIOS = amenazas._leer_dominios(b"""# comentario
malo.example
login.banco-falso.example
estafa.github.io
trampa.weebly.com
bit.ly
""")
URLS = amenazas._leer_urls("""http://hackeado.example/wp-content/x/login.php?id=1
http://raiz.example/
https://usuario.github.io/Netflix_front_page
http://192.0.2.7/banco/index.html
https://docs.google.com/forms/d/abc/viewform
http://ruta.example/a%20b/
http://otro.example:8080/x
sin-esquema.example/p
""".encode())


def buscar(url, bloque=DOMINIOS, lista=CERT):
    return lista.buscar(direccion.leer(url), bloque)[0]


@pytest.mark.parametrize("url,esperado", [
    ("https://malo.example", COINCIDE),
    ("http://MALO.example/cualquier/ruta?x=1", COINCIDE),
    ("https://www.malo.example", COINCIDE),
    ("https://a.b.malo.example/", COINCIDE),  # caen los subdominios de lo listado
    ("https://nomalo.example", NADA),  # mismo final, otro dominio
    ("https://malo.example.org", NADA),
    ("https://login.banco-falso.example", COINCIDE),
    ("https://banco-falso.example", MISMO_DOMINIO),  # pero no el dominio padre
    ("https://otro.banco-falso.example", MISMO_DOMINIO),
])
def test_dominios(url, esperado):
    assert buscar(url) == esperado


@pytest.mark.parametrize("url,esperado", [
    ("https://estafa.github.io/pagina", COINCIDE),
    ("https://honesto.github.io", NADA),
    ("https://github.io", NADA),
    ("https://trampa.weebly.com", COINCIDE),
    ("https://honesto.weebly.com", NADA),
    ("https://www.weebly.com", NADA),
    ("https://bit.ly/abc", NADA),  # un acortador entero en la lista no condena a cada enlace
])
def test_hosting_compartido(url, esperado):
    assert buscar(url) == esperado


@pytest.mark.parametrize("sufijo", ["github.io", "vercel.app", "web.app", "blogspot.com", "pages.dev", "netlify.app",
                                    "weebly.com", "my.canva.site", "workers.dev", "s3.amazonaws.com"])
def test_una_pagina_mala_no_mancha_el_hosting(sufijo):
    bloque = amenazas._leer_dominios(f"malvado.{sufijo}\nbajo.malvado2.{sufijo}".encode())
    assert buscar(f"https://malvado.{sufijo}/x", bloque) == COINCIDE
    assert buscar(f"https://vecino.{sufijo}", bloque) == NADA


@pytest.mark.parametrize("url,esperado", [
    ("http://hackeado.example/wp-content/x/login.php?id=1", COINCIDE),
    ("https://hackeado.example/wp-content/x/login.php?id=1#ancla", COINCIDE),  # da igual http o https
    ("https://hackeado.example/wp-content/x/login.php?id=2", MISMO_SITIO),
    ("https://hackeado.example/", MISMO_SITIO),
    ("https://raiz.example/lo/que/sea", COINCIDE),  # denunciaron el sitio entero
    ("https://usuario.github.io/Netflix_front_page/", COINCIDE),
    ("https://vecino.github.io/Netflix_front_page", NADA),
    ("http://192.0.2.7/banco/index.html", COINCIDE),
    ("http://192.0.2.7/", MISMO_SITIO),
    ("https://docs.google.com/forms/d/abc/viewform", COINCIDE),
    ("https://docs.google.com/forms/d/otro/viewform", NADA),
    ("http://ruta.example/a b".replace(" ", "%20"), COINCIDE),
    ("http://sin-esquema.example/p", COINCIDE),
    ("https://google.com", NADA),
])
def test_urls(url, esperado):
    assert buscar(url, URLS, PDB) == esperado


def test_metamask_por_ruta_y_lista_blanca():
    datos = json.dumps({"blacklist": ["sites.google.com/view/estafa", "cartera.example", "bueno.example"],
                        "whitelist": ["bueno.example"]}).encode()
    bloque = amenazas._leer_metamask(datos)
    assert buscar("https://sites.google.com/view/estafa/home", bloque, MM) == COINCIDE
    assert buscar("https://sites.google.com/view/estafador", bloque, MM) == NADA
    assert buscar("https://sites.google.com/view/otra", bloque, MM) == NADA
    assert buscar("https://bueno.example", bloque, MM) == NADA


def poner(monkeypatch, lista, bloque):
    monkeypatch.setattr(lista, "copia", amenazas.Copia(bloque, "", "2026-01-02T03:04:05Z", time.time(), 3))


def sin_dns(monkeypatch, respuesta=None):
    r = respuesta or {"codigo": 0, "recursivo": True, "respuestas": 1, "autoridad": 0}
    monkeypatch.setattr(red, "dns_cifrado", lambda *a: r)
    monkeypatch.setattr(amenazas, "_doh", lambda *a: (0, {"93.184.215.14"}))


def consultar(url, segundos=2.0):
    return {r["id"]: r for r in amenazas.consultar(direccion.leer(url), time.monotonic() + segundos)}


def test_coincidencia_confirma_y_cita_la_fuente(monkeypatch):
    sin_dns(monkeypatch)
    for lista, bloque in ((CERT, DOMINIOS), (PDB, URLS), (MM, b"\nx.example\n")):
        poner(monkeypatch, lista, bloque)
    r = consultar("https://malo.example/entrar")
    assert r["cert_pl"]["estado"] == COINCIDE and r["cert_pl"]["publicada"] == "2026-01-02T03:04:05Z"
    s = amenazas.senal(list(r.values()))
    assert "CERT Polska" in s.hallazgo
    nota = calcular([s, Senal("lista", "historial", "t", "m", "h", OK, 22)])
    assert nota["veredicto"] == "confirmado" and nota["veredicto_texto"] == "Phishing confirmado" and nota["nota"] <= 5


def test_fuente_caida_nunca_es_limpio(monkeypatch):
    sin_dns(monkeypatch)
    poner(monkeypatch, CERT, DOMINIOS)
    monkeypatch.setattr(red, "descargar", lambda *a, **k: (_ for _ in ()).throw(red.FalloRed("caída")))
    r = consultar("https://tranquilo.example")
    assert r["cert_pl"]["estado"] == NADA
    assert r["phishing_database"]["estado"] == r["metamask"]["estado"] == CAIDA
    s = amenazas.senal(list(r.values()))
    assert "Sin respuesta de Phishing.Database y MetaMask" in s.hallazgo and s.estado == "info"


def test_todas_caidas_impiden_decir_sin_senales(monkeypatch):
    def cae(*a, **k):
        raise OSError
    for nombre in ("descargar", "dns_cifrado", "pedir"):
        monkeypatch.setattr(red, nombre, cae)
    r = consultar("https://tranquilo.example")
    assert {x["estado"] for x in r.values()} == {CAIDA}
    s = amenazas.senal(list(r.values()))
    assert s.estado == "sin_dato"
    assert calcular([s, Senal("lista", "historial", "t", "m", "h", OK, 30)])["veredicto"] == "precaucion"


def test_una_fuente_lenta_no_bloquea(monkeypatch):
    sin_dns(monkeypatch)
    soltar = threading.Event()
    monkeypatch.setattr(red, "descargar", lambda *a, **k: soltar.wait(5) and (None, {}))
    inicio = time.monotonic()
    r = consultar("https://tranquilo.example", 0.5)
    soltar.set()
    assert time.monotonic() - inicio < 1.5
    assert r["cert_pl"]["estado"] == CAIDA and r["quad9"]["estado"] == NADA


def cuerpo_cert(n=10_001):
    return "\n".join(f"d{i}.example" for i in range(n)).encode()


def test_descarga_guarda_y_revalida(monkeypatch):
    pedidos = []

    def descargar(url, limite, maximo, etag=""):
        pedidos.append(etag)
        cabeceras = {"etag": '"v1"', "last-modified": "Mon, 28 Dec 2026 08:00:00 GMT"}
        return (None if etag else cuerpo_cert()), cabeceras

    monkeypatch.setattr(red, "descargar", descargar)
    c = CERT.obtener(time.monotonic() + 2)
    assert c.publicada == "2026-12-28T08:00:00Z" and c.entradas == 10_001
    assert CERT.obtener(time.monotonic() + 2) is c and pedidos == [""]  # fresca: no se vuelve a pedir

    monkeypatch.setattr(CERT, "copia", None)  # otra instancia con el mismo disco
    assert CERT.obtener(time.monotonic() + 2).bloque == c.bloque and pedidos == [""]

    CERT.copia.comprobada -= CERT.vida + 1  # caducó: se revalida con el ETag
    vieja = CERT.copia
    nueva = CERT.obtener(time.monotonic() + 2)
    assert pedidos == ["", '"v1"'] and nueva is not vieja and nueva.bloque == vieja.bloque


def test_copia_vieja_sirve_un_dia_y_no_mas(monkeypatch):
    monkeypatch.setattr(red, "descargar", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    poner(monkeypatch, CERT, DOMINIOS)
    CERT.copia.comprobada -= 3600 * 5
    assert CERT.obtener(time.monotonic() + 1) is not None
    CERT.copia.comprobada -= 3600 * 24
    assert CERT.obtener(time.monotonic() + 1) is None


@pytest.mark.parametrize("cuerpo", [b"", b"<html>error</html>", b"solo.example\nuno.example"])
def test_lista_incompleta_se_descarta(monkeypatch, cuerpo):
    monkeypatch.setattr(red, "descargar", lambda *a, **k: (cuerpo, {}))
    assert CERT.obtener(time.monotonic() + 1) is None


def test_disco_alterado_se_ignora(monkeypatch):
    monkeypatch.setattr(red, "descargar", lambda *a, **k: (cuerpo_cert(), {}))
    CERT.obtener(time.monotonic() + 1)
    archivo = amenazas.CARPETA / "cert_pl.txt"
    archivo.write_bytes(archivo.read_bytes().replace(b"d5.example", b"google.com"))
    monkeypatch.setattr(CERT, "copia", None)
    CERT._leer_disco()
    assert CERT.copia is None


BLOQUEO = {"codigo": 3, "recursivo": False, "respuestas": 0, "autoridad": 0}
NO_EXISTE = {"codigo": 3, "recursivo": True, "respuestas": 0, "autoridad": 1}
EXISTE = {"codigo": 0, "recursivo": True, "respuestas": 1, "autoridad": 0}


@pytest.mark.parametrize("filtrado,libre,esperado", [
    (EXISTE, EXISTE, NADA), (NO_EXISTE, NO_EXISTE, NADA), (BLOQUEO, EXISTE, COINCIDE), (BLOQUEO, NO_EXISTE, COINCIDE),
    (BLOQUEO, BLOQUEO, CAIDA), ({**EXISTE, "codigo": 2}, EXISTE, CAIDA),
])
def test_quad9(monkeypatch, filtrado, libre, esperado):
    visto = []

    def dns(nombre, servidor, ip, limite):
        visto.append(nombre)
        return filtrado if ip == "9.9.9.9" else libre

    monkeypatch.setattr(red, "dns_cifrado", dns)
    quad9 = amenazas._DNS[0]
    d = direccion.leer("https://usuario:clave@sitio.example/privado?token=1")
    assert quad9.consultar(d, time.monotonic() + 1)["estado"] == esperado
    assert set(visto) == {"sitio.example"}  # solo sale el nombre del sitio


@pytest.mark.parametrize("filtrado,libre,esperado", [
    ("0.0.0.0", "93.184.215.14", COINCIDE), ("93.184.215.14", "93.184.215.14", NADA), ("0.0.0.0", "0.0.0.0", NADA)])
def test_cloudflare(monkeypatch, filtrado, libre, esperado):
    rutas = []

    def pedir(metodo, esquema, host, ip, ruta, *a, **k):
        rutas.append(ruta)
        dato = filtrado if ip == "1.1.1.2" else libre
        return 200, {}, json.dumps({"Status": 0, "Answer": [{"type": 1, "data": dato}]}).encode()

    monkeypatch.setattr(red, "pedir", pedir)
    d = direccion.leer("https://sitio.example/privado?token=1")
    assert amenazas._DNS[1].consultar(d, time.monotonic() + 1)["estado"] == esperado
    assert all("privado" not in r and "token" not in r for r in rutas)


def test_bloqueo_solo_por_dns_no_afirma_el_tipo(monkeypatch):
    s = amenazas.senal([{"id": "quad9", "nombre": "Quad9", "clase": "dns", "estado": COINCIDE, "detalle": "x"}])
    assert s.confirma == "Sitio peligroso confirmado"


def test_dns_no_aplica_a_una_ip():
    d = direccion.leer("http://93.184.215.14/")
    assert [x.consultar(d, time.monotonic() + 1)["estado"] for x in amenazas._DNS] == [NO_APLICA, NO_APLICA]


def test_safe_browsing_solo_con_clave(monkeypatch):
    assert "safe_browsing" not in {f.id for f in amenazas.fuentes()}
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "clave-de-prueba")
    google = amenazas.fuentes()[-1]
    vistos = []

    def pedir(metodo, esquema, host, ip, ruta, limite, maximo, extra):
        vistos.append((ruta, extra))
        return 200, {}, b'{"threats":[{"url":"x","threatTypes":["SOCIAL_ENGINEERING"]}]}'

    monkeypatch.setattr(red, "resolver", lambda h: ["93.184.215.14"])
    monkeypatch.setattr(red, "pedir", pedir)
    r = google.consultar(direccion.leer("https://malo.example/a?b=1"), time.monotonic() + 1)
    assert r["estado"] == COINCIDE and "clave-de-prueba" not in vistos[0][0]
    monkeypatch.setattr(red, "pedir", lambda *a: (200, {}, b"{}"))
    assert google.consultar(direccion.leer("https://a.example"), time.monotonic() + 1)["estado"] == NADA
    monkeypatch.setattr(red, "pedir", lambda *a: (403, {}, b"{}"))
    assert google.consultar(direccion.leer("https://a.example"), time.monotonic() + 1)["estado"] == CAIDA


def test_bomba_de_descompresion():
    import gzip
    with pytest.raises(red.FalloRed):
        red.descomprimir(gzip.compress(b"0" * 5_000_000), 100_000)
    with pytest.raises(red.FalloRed):  # cortada a la mitad
        red.descomprimir(gzip.compress(bytes(range(256)) * 50)[:-20], 100_000)
