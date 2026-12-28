"""Las pruebas no salen a Internet ni usan las listas que haya en el disco."""
import socket

import pytest

from app import amenazas


@pytest.fixture(autouse=True)
def aislado(monkeypatch, tmp_path):
    def sin_red(*_, **__):
        raise OSError("sin red en las pruebas")

    monkeypatch.setattr(socket, "create_connection", sin_red)
    monkeypatch.setattr(amenazas, "CARPETA", tmp_path / "listas")
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    for lista in amenazas.LISTAS:
        monkeypatch.setattr(lista, "copia", None)
        monkeypatch.setattr(lista, "_no_antes", 0.0)
