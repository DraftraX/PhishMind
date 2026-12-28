"""Una señal: qué se miró, qué se encontró y cuánto pesa en la nota."""
from dataclasses import asdict, dataclass

OK, AVISO, PELIGRO, INFO, SIN_DATO = "ok", "aviso", "peligro", "info", "sin_dato"


@dataclass(frozen=True)
class Senal:
    id: str
    grupo: str  # direccion | conexion | historial | servidor
    titulo: str
    miro: str
    hallazgo: str
    estado: str = INFO
    puntos: int = 0
    tope: int | None = None  # nota máxima que permite esta señal

    def dict(self) -> dict:
        return asdict(self)


def sin_dato(id_: str, grupo: str, titulo: str, miro: str, motivo: str = "") -> Senal:
    texto = "No se pudo comprobar." + (f" {motivo}" if motivo else "")
    return Senal(id_, grupo, titulo, miro, texto, SIN_DATO, 0)
