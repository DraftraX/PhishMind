<p align="center"><img src="public/favicon.svg" width="88" height="88" alt="Logo de PhishMind: un anzuelo"></p>

# PhishMind

Revisa un enlace antes de abrirlo. Pegas una dirección web y PhishMind la busca en bases públicas de phishing y malware, lee los metadatos de la página sin ejecutarla y te devuelve un veredicto con cada señal explicada.

Pruébalo en **https://phishmind.archity.pe**. Es un proyecto académico de ciberseguridad: no sustituye a un antivirus ni al filtro de tu navegador.

![Portada de PhishMind](docs/portada.jpg)

![Resultado de un dominio que imita a un banco](docs/resultado.jpg)

## Qué revisa

| Grupo | Qué mira |
|---|---|
| Bases de amenazas | Si la dirección, el sitio o su dominio figuran en las fuentes de abajo. También busca en las listas los sitios a los que redirige el enlace. |
| Dirección | Imitación de marcas (letras cambiadas, homógrafos, punycode, marca en el subdominio), IP en vez de dominio, `@`, terminación, largo, palabras gancho, acortadores y http sin cifrar. |
| Conexión | DNS, certificado TLS y redirecciones. |
| Página | Metadatos (título, descripción, `og:site_name`, generador, icono, idioma, dirección canónica), formularios que piden contraseñas o tarjetas y a dónde los envían, marca ajena, salto automático, código escondido y descargas directas. |
| Historial | Antigüedad del dominio (RDAP, con WHOIS de respaldo) y si está entre los 100 000 dominios más visitados. |
| Servidor | Red, operador y país de registro de la IP (Team Cymru) y DNS inverso. |

Lo que no se puede comprobar aparece como «No se pudo comprobar» y no suma ni resta.

## Bases de amenazas

Se consultan en cada análisis. Revisadas el 28 de diciembre de 2026.

| Fuente | Qué aporta | Cómo se usa | Condiciones |
|---|---|---|---|
| [CERT Polska, Warning List](https://cert.pl/en/warning-list/) | Unos 129 500 dominios que roban datos o dinero, de los últimos 6 meses | Lista; se comprueba si cambió cada 15 minutos | Uso libre, también comercial, sin garantía. Citarla no implica respaldo de CERT Polska ni de NASK |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Unas 60 600 direcciones exactas marcadas como activas | Lista; cada 3 horas | MIT |
| [MetaMask eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect) | Unos 125 000 sitios de estafas con criptomonedas | Lista; cada 30 minutos | [DBAD](https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE), permisiva |
| [Quad9](https://quad9.net/service/threat-blocking/) | DNS que bloquea phishing y malware | En vivo, por DNS cifrado (TLS). Un bloqueo se confirma con su servidor sin filtro | Servicio público gratuito |
| [Cloudflare 1.1.1.2](https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families) | DNS que bloquea sitios maliciosos | En vivo, por HTTPS. Un bloqueo se confirma con 1.1.1.1 | Servicio público gratuito |
| [Google Safe Browsing](https://developers.google.com/safe-browsing) | La base que usan los navegadores | Apagada. Se activa con `GOOGLE_SAFE_BROWSING_API_KEY` | Solo para uso no comercial. Recibe la dirección completa |

Gracias a quienes mantienen estas fuentes. Este repositorio no redistribuye sus datos: el servidor los descarga cuando los necesita.

Fuentes que se evaluaron y no se usan:

- **OpenPhish**: sus [condiciones](https://openphish.com/terms.html) limitan el feed gratuito al uso personal y no permiten mostrar sus datos a terceros.
- **Phishing Army**: agrega OpenPhish y otras fuentes, y aclara que no puede ceder los derechos de esos proveedores.
- **URLhaus (abuse.ch)**: desde el 21 de octubre de 2026 sus exportaciones piden una clave personal.

### Cómo se compara

1. **Dirección exacta**: sin protocolo ni fragmento, con la ruta normalizada.
2. **Sitio exacto**: el nombre completo, con o sin `www`.
3. **Dominio superior**: si figura `malo.com`, también cae `login.malo.com`, pero no al revés.

En alojamientos compartidos (`github.io`, `vercel.app`, `web.app`, `blogspot.com`, `weebly.com` y los demás de la [Public Suffix List](https://publicsuffix.org/), más una lista propia) cada subdominio se trata como un sitio distinto. En acortadores y servicios como Google Sites solo cuenta la dirección exacta. Una página denunciada no condena a sus vecinas.

Si una fuente falla se muestra «No respondió», nunca «limpio». Una copia guardada sirve hasta 24 horas; después la fuente cuenta como caída.

## Cómo se calcula el puntaje

Se parte de 70. Cada señal suma o resta, y algunas ponen un techo que la nota no puede pasar.

| Nivel | Puntaje | Cuándo |
|---|---|---|
| Phishing confirmado | 0 a 5 | La dirección o el sitio figuran en una base. Si solo lo bloquea un filtro DNS dice «Sitio peligroso confirmado», porque no informan el tipo |
| Sospechoso | 0 a 44 | Señales graves, u otra página del mismo sitio está denunciada |
| Precaución | 45 a 74 | Hay dudas, faltan pruebas o ninguna base respondió |
| Sin señales conocidas | 75 a 95 | Nada en contra. No llega a 100 porque no es una garantía |

Cuando las señales lo permiten se indica el tipo: suplantación de marca, robo de credenciales, dominio engañoso, posible malware o estafa con criptomonedas. Los pesos están en `app/reglas.py`, `app/marcas.py`, `app/pagina.py`, `app/comprobaciones.py` y `app/amenazas.py`; la suma, en `app/puntaje.py`.

## Privacidad

- No se guardan ni se registran las direcciones consultadas.
- Las listas se buscan en el servidor de PhishMind: sus editores no saben qué consultas.
- Quad9, Cloudflare, el registro del dominio (RDAP o WHOIS) y, si hace falta una segunda opinión, el DNS de Google reciben **solo el nombre del sitio**. Team Cymru recibe la IP.
- Para leer los metadatos, el servidor abre la dirección completa. El dueño del sitio ve esa visita desde el servidor, no la tuya. No pegues enlaces con claves o códigos personales.
- Google Safe Browsing, si lo activas, recibe la dirección completa.

## Seguridad

- Contra SSRF: solo http y https en los puertos 80 y 443, se rechazan las IP internas, se conecta a la IP ya validada y cada redirección se valida antes de seguirla.
- De la página se leen como máximo 400 000 bytes y solo si es HTML. No se ejecuta su código ni se descargan archivos.
- CSP sin código en línea. Todo dato externo entra en la página como texto.
- El límite es de 12 análisis por minuto por IP. Vive en memoria, así que es por instancia y no global.

## Límites

- Un engaño de hace unos minutos puede no estar en ninguna base, y las bases pueden equivocarse.
- Sin ejecutar JavaScript, un formulario armado en el navegador no se ve. Un sitio también puede mostrarle otra cosa a nuestro servidor.
- La lista de marcas es corta y está pensada para Perú.
- La lista de dominios más visitados (`app/data/top-100k.txt.gz`) es una copia fija que no se actualiza sola.

## Ejecutar en local

Necesitas Python 3.12 o posterior.

```bash
git clone https://github.com/DraftraX/PhishMind.git
cd PhishMind
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt   # en Linux o macOS: .venv/bin/pip
.venv/Scripts/python -m uvicorn app.main:app --port 4322
```

Abre http://localhost:4322. No hace falta ninguna clave.

## Pruebas

```bash
.venv/Scripts/python -m pytest
```

No salen a Internet. Cubren las coincidencias, el alojamiento compartido, las fuentes caídas o lentas, los metadatos, el puntaje y el bloqueo de redes internas, también en redirecciones.

## API

`POST /api/analizar` con `{"url": "example.com"}`. Con `Accept: application/x-ndjson` envía el avance línea por línea.

`GET /api/fuentes` dice qué bases se consultan y de cuándo son sus datos.

## Publicar en Vercel

`api/index.py` es la función Python y `public/` son los archivos estáticos; todo está en `vercel.json`. Importa el repositorio en Vercel o ejecuta `vercel --prod`. Las listas se guardan en memoria y en `/tmp` de cada instancia. La única variable de entorno, opcional, es `GOOGLE_SAFE_BROWSING_API_KEY`.

## Licencia

[MIT](LICENSE). Los datos de cada base conservan las condiciones de su editor.
