"""Nota de confianza. Función pura: mismas señales, misma nota."""
from collections.abc import Iterable

from .senal import SIN_DATO, Senal

BASE = 70
TOPE_INCOMPLETO = 70
UMBRAL_CONFIABLE = 75
UMBRAL_CUIDADO = 45


def veredicto(nota: int) -> tuple[str, str]:
    if nota >= UMBRAL_CONFIABLE:
        return "confiable", "Parece confiable"
    if nota >= UMBRAL_CUIDADO:
        return "cuidado", "Ten cuidado"
    return "riesgo", "Alto riesgo"


def _faltan_pruebas(senales: list[Senal]) -> bool:
    """Sin certificado, sin antigüedad y sin fama no hay base para decir que es confiable."""
    estado = {s.id: s.estado for s in senales}
    famoso = any(s.id == "lista" and s.puntos > 0 for s in senales)
    return not famoso and estado.get("tls") == SIN_DATO and estado.get("edad") == SIN_DATO


def calcular(senales: Iterable[Senal]) -> dict:
    senales = list(senales)
    suma = BASE + sum(s.puntos for s in senales)
    topes = [s.tope for s in senales if s.tope is not None]
    incompleto = _faltan_pruebas(senales)
    if incompleto:
        topes.append(TOPE_INCOMPLETO)
    nota = max(0, min(100, suma))
    tope = min(topes) if topes else None
    limitada = tope is not None and tope < nota
    if limitada:
        nota = tope
    codigo, texto = veredicto(nota)
    return {
        "nota": nota,
        "veredicto": codigo,
        "veredicto_texto": texto,
        "base": BASE,
        "tope": tope if limitada else None,
        "incompleto": incompleto,
    }
