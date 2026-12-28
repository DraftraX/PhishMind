"""Batería SSRF y API. Sin salida a Internet: el DNS se simula cuando hace falta."""
import json
import socket
import time

import pytest
from fastapi.testclient import TestClient

from app import comprobaciones, direccion, main, red, visita


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.8.9.1", "0.0.0.0", "10.0.0.5", "172.16.3.4", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "169.254.1.1", "100.64.0.1", "100.100.100.200", "198.18.0.1", "224.0.0.1",
    "255.255.255.255", "192.0.2.1", "::", "::1", "fe80::1", "fe80::1%eth0", "fc00::1", "fd00:ec2::254",
    "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:8.8.8.8", "::127.0.0.1",
    "64:ff9b::7f00:1", "2002:7f00:1::", "2001:0:1234::1", "2001:db8::1", "fec0::1", "no-es-ip",
])
def test_ip_interna_bloqueada(ip):
    assert not red.ip_publica(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.215.14", "2606:4700:4700::1111"])
def test_ip_publica_permitida(ip):
    assert red.ip_publica(ip)


def dns_falso(monkeypatch, *ips):
    def falso(host, puerto, *a, **k):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in ips]
    monkeypatch.setattr(socket, "getaddrinfo", falso)


@pytest.mark.parametrize("ips", [["127.0.0.1"], ["169.254.169.254"], ["8.8.8.8", "10.0.0.1"], ["::1"]])
def test_nombre_que_resuelve_a_red_interna(monkeypatch, ips):
    dns_falso(monkeypatch, *ips)
    with pytest.raises(red.DestinoBloqueado):
        red.resolver("trampa.example")


@pytest.mark.parametrize("host", ["localhost", "algo.localhost", "impresora.local", "metadata.google.internal"])
def test_nombres_internos(host):
    with pytest.raises(red.DestinoBloqueado):
        red.resolver(host)


@pytest.mark.parametrize("ip,puerto", [("127.0.0.1", 80), ("10.0.0.1", 443), ("8.8.8.8", 22), ("8.8.8.8", 6379)])
def test_conexion_rechazada_antes_de_abrir(monkeypatch, ip, puerto):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("no debe conectar"))
    with pytest.raises(red.DestinoBloqueado), red.conexion(ip, puerto, time.monotonic() + 2):
        pass


def test_se_conecta_a_la_ip_validada(monkeypatch):
    """Contra DNS rebinding: a create_connection le llega la IP, nunca el nombre."""
    vistos = []

    def falso(destino, timeout):
        vistos.append(destino)
        raise ConnectionRefusedError

    dns_falso(monkeypatch, "93.184.215.14")
    monkeypatch.setattr(socket, "create_connection", falso)
    d = direccion.leer("https://cambiante.example")
    ips = red.resolver(d.host)
    dns_falso(monkeypatch, "127.0.0.1")  # el DNS «cambia» después de validar
    comprobaciones.tls(d, ips, time.monotonic() + 2)
    assert vistos == [("93.184.215.14", 443)]


def seguir(url):
    d = direccion.leer(url)
    return comprobaciones.redirecciones(d, visita.abrir(d, ["93.184.215.14"], time.monotonic() + 2))


@pytest.mark.parametrize("destino", [
    "http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/", "http://[::1]/",
    "http://localhost/", "http://interno.example/", "//10.0.0.1/",
])
def test_redireccion_a_red_interna_no_se_sigue(monkeypatch, destino):
    pedidos = []

    def pedir(metodo, esquema, host, ip, ruta, limite, maximo=0, **_):
        pedidos.append(ip)
        return 302, {"location": destino}, b""

    def resolver(host):
        if host == "afuera.example":
            return ["93.184.215.14"]
        raise red.DestinoBloqueado(host)

    monkeypatch.setattr(red, "pedir", pedir)
    monkeypatch.setattr(red, "resolver", resolver)
    [s] = seguir("https://afuera.example")
    assert s.estado == "peligro" and pedidos == ["93.184.215.14"]


@pytest.mark.parametrize("destino", ["http://afuera.example:22/", "file:///etc/passwd", "gopher://x.example/"])
def test_redireccion_a_puerto_o_esquema_raro(monkeypatch, destino):
    monkeypatch.setattr(red, "pedir", lambda *a, **k: (301, {"location": destino}, b""))
    [s] = seguir("https://afuera.example")
    assert s.estado == "aviso"


cliente = TestClient(main.app)


@pytest.fixture(autouse=True)
def limite_nuevo(monkeypatch):
    monkeypatch.setattr(main, "limite", main.Limite())


@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://localhost", "http://[::1]/", "http://2130706433/", "http://0x7f000001/",
    "http://017700000001/", "http://127.1/", "http://0/", "http://169.254.169.254/latest/", "http://[::ffff:127.0.0.1]/",
    "http://10.1.2.3/", "http://192.168.0.1/", "http://100.64.0.1/", "http://user@127.0.0.1/", "http://①②⑦.0.0.1/",
])
def test_api_bloquea(url):
    r = cliente.post("/api/analizar", json={"url": url})
    assert r.status_code == 400, r.text
    assert "interna" in r.json()["error"] or "válid" in r.json()["error"]


@pytest.mark.parametrize("cuerpo", ['{"url": 5}', "[]", "nada", '{"otra": "x"}', ""])
def test_api_entrada_mala(cuerpo):
    r = cliente.post("/api/analizar", content=cuerpo, headers={"content-type": "application/json"})
    assert r.status_code == 400 and set(r.json()) == {"error"}


def test_api_tipo_y_tamano():
    assert cliente.post("/api/analizar", content="url=x").status_code == 415
    assert cliente.post("/api/analizar", json={"url": "a" * 9000}).status_code == 413


def test_api_limite_por_ip(monkeypatch):
    monkeypatch.setattr(main, "limite", main.Limite(maximo=2))
    estados = [cliente.post("/api/analizar", json={"url": "http://127.0.0.1"}).status_code for _ in range(3)]
    assert estados == [400, 400, 429]


def test_api_todo_falla_sin_tumbar(monkeypatch):
    def caido(*a, **k):
        raise RuntimeError("secreto interno")

    for nombre in ("resolver", "certificado", "pedir", "whois"):
        monkeypatch.setattr(red, nombre, caido if nombre != "resolver" else lambda h: ["93.184.215.14"])
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: (_ for _ in ()).throw(OSError()))
    r = cliente.post("/api/analizar", json={"url": "https://caido.example"})
    assert r.status_code == 200 and "secreto" not in r.text
    datos = r.json()
    assert sum(s["estado"] == "sin_dato" for s in datos["senales"]) >= 4
    assert datos["veredicto"] == "precaucion"
    assert {f["estado"] for f in datos["fuentes"]} == {"no_respondio"}
    lineas = cliente.post("/api/analizar", json={"url": "https://caido.example"},
                          headers={"accept": "application/x-ndjson"}).text.strip().split("\n")
    eventos = [json.loads(x) for x in lineas]
    assert eventos[0]["tipo"] == "inicio" and eventos[-1]["tipo"] == "resultado"
    assert {e["id"] for e in eventos if e["tipo"] == "paso"} == {p["id"] for p in eventos[0]["pasos"]}


def test_cabeceras_iguales_en_vercel():
    cfg = json.loads((main.PUBLICO.parent / "vercel.json").read_text(encoding="utf-8"))
    assert {h["key"]: h["value"] for h in cfg["headers"][0]["headers"]} == main.CABECERAS
    assert "unsafe-inline" not in main.CABECERAS["Content-Security-Policy"]


def test_api_fuentes_dice_cual_no_responde():
    datos = cliente.get("/api/fuentes").json()["fuentes"]
    assert [f["id"] for f in datos] == ["cert_pl", "phishing_database", "metamask", "quad9", "cloudflare"]
    assert [f["disponible"] for f in datos] == [False, False, False, None, None]


def test_paginas_y_404():
    portada = cliente.get("/")
    assert portada.status_code == 200 and "style=" not in portada.text and "<script>" not in portada.text
    assert cliente.get("/no-existe").status_code == 404
    assert cliente.get("/img/cristal.webp").status_code == 200
