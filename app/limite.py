"""Límite de consultas por IP, en memoria (se reinicia con cada instancia)."""
import time
from collections import deque


class Limite:
    def __init__(self, maximo: int = 12, ventana: float = 60.0, claves: int = 5000):
        self.maximo, self.ventana, self.claves = maximo, ventana, claves
        self._usos: dict[str, deque[float]] = {}

    def permitir(self, clave: str) -> int:
        """0 si puede pasar; si no, segundos que debe esperar."""
        ahora = time.monotonic()
        if clave not in self._usos and len(self._usos) >= self.claves:
            self._usos.pop(next(iter(self._usos)))
        usos = self._usos.setdefault(clave, deque())
        while usos and ahora - usos[0] >= self.ventana:
            usos.popleft()
        if len(usos) >= self.maximo:
            return int(self.ventana - (ahora - usos[0])) + 1
        usos.append(ahora)
        return 0
