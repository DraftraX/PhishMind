"""Nota de confianza. Función pura: mismas señales, misma nota."""
from collections.abc import Iterable

from .senal import SIN_DATO, Senal

BASE = 70
MAXIMO = 95  # nunca 100: no encontrar señales no prueba que un sitio sea seguro
TOPE_INCOMPLETO = 70
TOPE_SIN_BASES = 74
TOPE_CONFIRMADO = 5
UMBRAL_SIN_SENALES = 75
UMBRAL_PRECAUCION = 45


def veredicto(nota: int) -> tuple[str, str]:
    if nota >= UMBRAL_SIN_SENALES:
        return "sin_senales", "Sin señales conocidas"
    if nota >= UMBRAL_PRECAUCION:
        return "precaucion", "Precaución"
    return "sospechoso", "Sospechoso"


def _faltan_pruebas(senales: list[Senal]) -> bool:
    """Sin certificado, sin antigüedad y sin fama no hay base para bajar la guardia."""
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
    if any(s.id == "amenazas" and s.estado == SIN_DATO for s in senales):
        topes.append(TOPE_SIN_BASES)  # si ninguna base respondió no se puede decir «sin señales»
    confirma = next((s.confirma for s in senales if s.confirma), "")
    if confirma:
        topes.append(TOPE_CONFIRMADO)
    nota = max(0, min(MAXIMO, suma))
    tope = min(topes) if topes else None
    limitada = tope is not None and tope < nota
    if limitada:
        nota = tope
    codigo, texto = ("confirmado", confirma) if confirma else veredicto(nota)
    graves = sorted((s for s in senales if s.puntos < 0 or s.tope is not None), key=lambda s: s.puntos)
    tipos = list(dict.fromkeys(t for s in graves for t in s.tipos)) if codigo != "sin_senales" else []
    return {
        "nota": nota,
        "veredicto": codigo,
        "veredicto_texto": texto,
        "tipos": tipos,
        "base": BASE,
        "tope": tope if limitada else None,
        "incompleto": incompleto,
    }
