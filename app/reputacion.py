"""Lista de los 100 000 dominios más visitados, cargada una sola vez en memoria."""
import gzip
from functools import lru_cache
from pathlib import Path

ARCHIVO = Path(__file__).parent / "data" / "top-100k.txt.gz"


@lru_cache(maxsize=1)
def _lista() -> dict[str, int]:
    with gzip.open(ARCHIVO, "rt", encoding="utf-8") as f:
        return {d: i for i, d in enumerate(f.read().split("\n"), start=1)}


def puesto(dominio: str) -> int | None:
    return _lista().get(dominio)


def precargar() -> None:
    _lista()
