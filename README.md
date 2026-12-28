# PhishMind

Revisa un enlace antes de abrirlo: recibe una URL y devuelve una nota de confianza de 0 a 100, con cada señal explicada. Proyecto académico de ciberseguridad. No sustituye a un antivirus.

## Qué revisa

- La dirección: imitación de marcas (letras cambiadas, homógrafos y punycode, marca en el subdominio), IP en vez de dominio, `@`, terminación, largo, palabras gancho, acortadores y http sin cifrar.
- La conexión: DNS, certificado TLS y redirecciones (solo cabeceras; no se descarga la página).
- El historial: antigüedad del dominio (RDAP, con WHOIS de respaldo) y lista de los 100 000 dominios más visitados.
- El servidor: red, operador y país de registro de la IP (Team Cymru) y DNS inverso.

Lo que no se puede comprobar aparece como «No se pudo comprobar» y no suma ni resta.

## Ejecutar en local

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt   # en Linux o macOS: .venv/bin/pip
.venv/Scripts/python -m uvicorn app.main:app --port 4322
.venv/Scripts/python -m pytest
```

## API

`POST /api/analizar` con `{"url": "example.com"}`. Con `Accept: application/x-ndjson` envía el avance línea por línea.

## Despliegue en Vercel

`api/index.py` es la función Python y `public/` los archivos estáticos (ver `vercel.json`). No necesita variables de entorno ni base de datos.

## Privacidad y seguridad

- No se guardan ni se registran las direcciones consultadas. Para revisarlas, el nombre del sitio se consulta en DNS, RDAP/WHOIS y Team Cymru, y el servidor se conecta al sitio.
- Protección SSRF: solo http y https en los puertos 80 y 443, se rechazan las IP internas, se conecta a la IP ya validada y cada redirección se valida de nuevo.
- El límite de consultas por IP vive en memoria: es por instancia, no global.
