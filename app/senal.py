"""Una señal: qué se miró, qué se encontró y cuánto pesa en la nota."""
from dataclasses import asdict, dataclass

OK, AVISO, PELIGRO, INFO, SIN_DATO = "ok", "aviso", "peligro", "info", "sin_dato"

# Tipos de engaño que una señal puede sugerir.
MARCA, CREDENCIALES, DOMINIO, MALWARE, CRIPTO = (
    "Suplantación de marca", "Robo de credenciales", "Dominio engañoso", "Posible malware",
    "Estafa con criptomonedas")


@dataclass(frozen=True)
class Senal:
    id: str
    grupo: str  # amenazas | direccion | conexion | pagina | historial | servidor
    titulo: str
    miro: str
    hallazgo: str
    estado: str = INFO
    puntos: int = 0
    tope: int | None = None  # nota máxima que permite esta señal
    tipos: tuple[str, ...] = ()
    confirma: str = ""  # veredicto que impone una base de amenazas

    def dict(self) -> dict:
        return asdict(self)


def sin_dato(id_: str, grupo: str, titulo: str, miro: str, motivo: str = "") -> Senal:
    texto = "No se pudo comprobar." + (f" {motivo}" if motivo else "")
    return Senal(id_, grupo, titulo, miro, texto, SIN_DATO, 0)
