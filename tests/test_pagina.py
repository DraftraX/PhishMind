"""Metadatos: lectura del HTML, formularios, marca ajena, descargas y destinos. Sin red."""
import time

import pytest

from app import amenazas, analisis, direccion, pagina, red
from app.puntaje import calcular
from app.visita import MAXIMO_HTML, Visita

CLAVE = '<form action="{a}" method="post"><input name="u"><input type="password" name="p"></form>'


def ver(html, url="https://tienda.example/entrar", **cabeceras):
    v = Visita([(direccion.leer(url), 200)], cabeceras={"content-type": "text/html; charset=utf-8", **cabeceras},
               cuerpo=html if isinstance(html, bytes) else html.encode())
    datos, senales, otros = pagina.examinar(v)
    return datos, {s.id: s for s in senales}, otros


def test_extrae_metadatos():
    datos, s, _ = ver("""<!doctype html><html lang="es-PE"><head><title>
      Mi   tienda &amp; más </title><meta name="description" content="Ropa"><meta property="og:site_name" content="Tienda">
      <meta name="generator" content="WordPress 6"><link rel="shortcut icon" href="/f.ico">
      <link rel="canonical" href="https://tienda.example/"><script src="https://cdn.tercero.example/a.js"></script></head>
      <body>""" + "hola " * 80 + "</body></html>")
    assert datos["leida"] and datos["titulo"] == "Mi tienda & más" and datos["idioma"] == "es-PE"
    assert datos["descripcion"] == "Ropa" and datos["sitio"] == "Tienda" and datos["generador"] == "WordPress 6"
    assert datos["favicon"] == "https://tienda.example/f.ico" and datos["canonica"] == "https://tienda.example/"
    assert datos["recursos_externos"] == ["cdn.tercero.example"]
    assert all(x.puntos == 0 for x in s.values())


def test_marca_ajena_con_clave_es_suplantacion():
    datos, s, _ = ver("<title>BBVA | Banca por Internet</title>" + CLAVE.format(a=""))
    assert datos["marcas"] == ["BBVA"] and s["marca_pagina"].tope == 20
    r = calcular(s.values())
    assert r["veredicto"] == "sospechoso" and r["tipos"] == ["Suplantación de marca", "Robo de credenciales"]


@pytest.mark.parametrize("url", ["https://www.bbva.pe/", "https://bbva.example/"])
def test_marca_en_su_dominio(url):
    assert ver("<title>BBVA</title>" + CLAVE.format(a=""), url)[1]["marca_pagina"].puntos == 0


def test_mencionar_una_marca_no_es_suplantarla():
    r = calcular(ver("<title>Cómo usar Yape sin riesgos</title>" + "texto " * 100)[1].values())
    assert r["veredicto"] != "sospechoso" and r["tipos"] == []


def test_titulo_que_repite_el_nombre_del_sitio():
    assert ver("<title>Ana.github.io</title>", "https://ana.github.io")[1]["marca_pagina"].puntos == 0


def test_pagina_de_error_no_se_da_por_revisada():
    v = Visita([(direccion.leer("https://a.example"), 403)], cabeceras={"content-type": "text/html"}, cuerpo=b"<p>no")
    datos, senales, _ = pagina.examinar(v)
    assert "403" in datos["motivo"] and {s.id: s for s in senales}["formulario"].estado == "sin_dato"


@pytest.mark.parametrize("accion,puntos", [
    ("/login", 0), ("https://cuentas.tienda.example/x", 0), ("https://ladron.example/robar.php", -30),
    ("//ladron.example/x", -30), ("https://accounts.google.com/", -5)])
def test_destino_del_formulario(accion, puntos):
    assert ver(CLAVE.format(a=accion))[1]["formulario"].puntos == puntos


def test_base_cambia_el_destino():
    assert ver('<base href="https://ladron.example/">' + CLAVE.format(a="x.php"))[1]["formulario"].puntos == -30


def test_tarjeta_y_campos_sueltos():
    datos, s, _ = ver('<title>Pago</title><input name="card_number"><input id="cvv">', "http://tienda.example/")
    assert datos["formularios"][0]["tarjeta"] and s["formulario"].tope == 44


def test_refresco_a_otro_sitio():
    datos, s, otros = ver('<meta http-equiv="refresh" content="0; url=\'https://otra.example/x?secreto=1\'">')
    assert otros[0].host == "otra.example" and s["refresco"].puntos < 0 and "secreto" not in datos["refresco"]


@pytest.mark.parametrize("codigo", ["eval(atob('YWxlcnQ='))", "document.write(unescape('%3C'))", "x='" + r"\x41" * 50 + "'"])
def test_codigo_ofuscado(codigo):
    assert ver(f"<script>{codigo}</script>")[0]["ofuscacion"]


def test_pagina_de_javascript_se_avisa():
    assert "JavaScript" in ver('<div id="root"></div><script src="/a.js"></script>')[1]["formulario"].hallazgo


@pytest.mark.parametrize("cabeceras,url,grave", [
    ({"content-type": "application/vnd.android.package-archive"}, "https://a.example/banco.apk", True),
    ({"content-type": "application/octet-stream", "content-disposition": 'attachment; filename="f.exe"'}, "https://a.example/d", True),
    ({"content-type": "application/zip", "content-disposition": "attachment"}, "https://a.example/f.zip", False)])
def test_descarga(cabeceras, url, grave):
    s = ver(b"", url, **cabeceras)[1]["archivo"]
    assert (s.estado == "peligro") == grave and ("Posible malware" in s.tipos) == grave


@pytest.mark.parametrize("html", [b"", b"\xff\xfe\x00<title>", b"<" * 200_000, b"<!--" * 90_000, b"<a " * 100_000,
                                  b"<title>" + b"x" * 300_000, b"<script>" * 50_000, b"&#x" * 100_000])
def test_html_hostil_termina(html):
    inicio = time.monotonic()
    ver(html)
    assert time.monotonic() - inicio < 6


def test_texto_sin_controles_ni_inversores():
    datos = ver("<title>a\u202egpj.exe\x07 <b></title>")[0]
    assert "\u202e" not in datos["titulo"] and "\x07" not in datos["titulo"]


def test_solo_se_baja_el_principio_y_solo_si_es_html(monkeypatch):
    """El cuerpo de un archivo que no es HTML no se lee nunca."""
    pedidos = {}

    def pedir(*a, **k):
        pedidos.update(k, maximo=a[6])
        return 200, {"content-type": "text/html"}, b"<title>x</title>"

    monkeypatch.setattr(red, "pedir", pedir)
    salida = {}
    pagina.revisar(direccion.leer("https://a.example"), ["93.184.215.14"], time.monotonic() + 1, salida)
    assert pedidos["solo_html"] and pedidos["maximo"] == MAXIMO_HTML and salida["metadatos"]["titulo"] == "x"


def test_metadatos_no_leen_redes_internas(monkeypatch):
    """Cada salto se valida antes de conectar: al interno no llega ninguna petición."""
    conectados = []

    def pedir(metodo, esquema, host, ip, *a, **k):
        conectados.append((host, ip))
        if host == "uno.example":
            return 302, {"location": "https://dos.example/"}, b""
        return 302, {"location": "http://169.254.169.254/latest/meta-data/"}, b"<title>secreto</title>"

    monkeypatch.setattr(red, "pedir", pedir)
    original = red.resolver
    monkeypatch.setattr(red, "resolver", lambda h: ["93.184.215.15"] if h == "dos.example" else original(h))
    salida = {}
    s = pagina.revisar(direccion.leer("https://uno.example"), ["93.184.215.14"], time.monotonic() + 1, salida)
    assert conectados == [("uno.example", "93.184.215.14"), ("dos.example", "93.184.215.15")]
    assert s[0].estado == "peligro" and not salida["metadatos"]["leida"] and "secreto" not in str(salida["metadatos"])


def test_destino_denunciado_confirma(monkeypatch):
    lista = amenazas.LISTAS[0]
    monkeypatch.setattr(lista, "copia", amenazas.Copia(b"\nmalo.example\n", "", "", time.time(), 1))
    origen = direccion.leer("https://bit.ly/abc")
    [s] = analisis._destinos(origen, [direccion.leer("https://malo.example/x")])
    assert "malo.example" in s.hallazgo and calcular([s])["veredicto"] == "confirmado"
    assert analisis._destinos(origen, [direccion.leer("https://limpio.example")]) == []
