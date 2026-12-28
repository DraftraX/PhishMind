"""La nota, sin red: casos legítimos y sospechosos (dominios reservados .example/.invalid)."""
from datetime import datetime, timedelta, timezone

import pytest

from app import comprobaciones, direccion, reglas
from app.puntaje import calcular
from app.senal import OK, Senal, sin_dato

TLS_OK = Senal("tls", "conexion", "t", "m", "h", OK, 6)
SIN_TLS = sin_dato("tls", "conexion", "t", "m")


def nota(url: str, dias: int | None = 2000, tls: Senal = TLS_OK) -> dict:
    d = direccion.leer(url)
    creado = None if dias is None else datetime.now(timezone.utc) - timedelta(days=dias)
    return calcular([*reglas.analizar(d), reglas.lista(d), tls, *comprobaciones.puntuar_edad(creado)])


@pytest.mark.parametrize("url", [
    "https://google.com", "github.com/openai", "https://www.viabcp.com/", "https://www.sunat.gob.pe",
    "https://example.com", "https://mitienda.example/productos", "https://es.wikipedia.org/wiki/Phishing",
    "https://www.bn.com.pe", "https://accounts.google.com/signin",
])
def test_legitimos(url):
    assert nota(url)["veredicto"] == "sin_senales"


@pytest.mark.parametrize("url", ["google.com", "https://www.viabcp.com", "github.com"])
def test_famoso_no_es_sospechoso_si_falla_whois(url):
    r = nota(url, dias=None)
    assert r["veredicto"] == "sin_senales" and r["nota"] >= 90


@pytest.mark.parametrize("url", [
    "http://paypal.com.cuenta.invalid/login",
    "https://paypa1.example",
    "https://rnicrosoft.example",
    "https://viabcp-seguro.example/verificar",
    "https://paypalsecure.example",
    "http://192.0.2.10/bbva/login",
    "http://3232235777/",
    "https://google.com@premio.invalid/",
    "https://раypal.example",  # con letras cirílicas
    "https://xn--ypal-43d9g.example",
    "https://interbánk.example",
])
def test_sospechosos(url):
    r = nota(url, dias=None, tls=SIN_TLS)
    assert r["veredicto"] == "sospechoso", r


def test_dominio_muy_nuevo():
    assert nota("https://tienda.example", dias=5)["veredicto"] != "sin_senales"


def test_acortador_pide_cuidado():
    assert nota("https://bit.ly/abc")["veredicto"] == "precaucion"


def test_sin_pruebas_no_es_confiable():
    r = nota("https://algo.example", dias=None, tls=SIN_TLS)
    assert r["incompleto"] and r["veredicto"] == "precaucion"


def test_funcion_pura_y_acotada():
    senales = [Senal("x", "direccion", "t", "m", "h", OK, 500)]
    assert calcular(senales) == calcular(senales)
    assert calcular(senales)["nota"] == 95  # nunca 100
    assert calcular([Senal("x", "direccion", "t", "m", "h", OK, -500)])["nota"] == 0


def test_sin_dato_no_penaliza():
    assert calcular([sin_dato("edad", "historial", "t", "m")])["nota"] == 70


@pytest.mark.parametrize("url", [
    "", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "https://example.com:8080",
    "https://exa mple.com", "https://a%00.1", "https://a\u200db.com", "https://x.com/\ud800", "https://a" + "a" * 2100 + ".com", "nodominio", "https://[::1",
])
def test_entradas_invalidas(url):
    with pytest.raises(direccion.DireccionInvalida):
        direccion.leer(url)


def test_partes_de_la_url():
    d = direccion.leer("http://u@login.banco.example:80/a?b=1")
    assert [p["tipo"] for p in d.partes()] == [
        "protocolo", "usuario", "subdominio", "dominio", "puerto", "ruta", "consulta"]
    assert d.registrable == "banco.example"


def test_fecha_de_registro():
    for texto in ("1997-09-15T04:00:00Z", "15-sep-1997", "1997.09.15"):
        assert comprobaciones.leer_fecha(texto).year == 1997
    assert comprobaciones.leer_fecha("antes de 1995") is None


def test_http_sin_cifrar_no_es_confiable():
    assert nota("http://google.com")["veredicto"] == "precaucion"
