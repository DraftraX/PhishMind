"""El DNS del sistema a veces responde un error genérico: se pide una segunda opinión."""
import socket

import pytest

from app import red


@pytest.fixture(params=[socket.gaierror, OSError])
def dns_roto(monkeypatch, request):
    def falla(*_, **__):
        raise request.param(16, "Device or resource busy")
    monkeypatch.setattr(red.socket, "getaddrinfo", falla)


def _responde(monkeypatch, cuerpo: bytes, estado: int = 200):
    pedidos = []

    def pedir(metodo, esquema, host, ip, ruta, limite, maximo=0):
        pedidos.append((host, ip, ruta))
        return estado, {}, cuerpo
    monkeypatch.setattr(red, "pedir", pedir)
    return pedidos


def test_nxdomain_confirmado(monkeypatch, dns_roto):
    pedidos = _responde(monkeypatch, b'{"Status":3}')
    with pytest.raises(red.NoExiste):
        red.resolver("no-existe.example")
    assert pedidos == [("dns.google", "8.8.8.8", "/resolve?type=A&name=no-existe.example")]


@pytest.mark.parametrize("cuerpo,estado", [(b'{"Status":0}', 200), (b'{"Status":2}', 200), (b"nada", 200), (b'{"Status":3}', 500), (b"[]", 200)])
def test_sin_confirmacion_no_se_afirma(monkeypatch, dns_roto, cuerpo, estado):
    _responde(monkeypatch, cuerpo, estado)
    with pytest.raises(red.FalloRed):
        red.resolver("algo.example")


def test_nombre_se_codifica(monkeypatch, dns_roto):
    pedidos = _responde(monkeypatch, b'{"Status":0}')
    with pytest.raises(red.FalloRed):
        red.resolver("a&type=b")
    assert "name=a%26type%3Db" in pedidos[0][2]
