// Pinta el resultado.
import { crear, icono, ESTADOS } from "./dom.js";

const GRUPOS = [
  ["amenazas", "Bases de amenazas"],
  ["direccion", "La dirección"],
  ["conexion", "Conexión y certificado"],
  ["pagina", "Contenido de la página"],
  ["historial", "Antigüedad y reputación"],
  ["servidor", "Servidor"],
];

const PARTES = {
  protocolo: ["Protocolo", "cómo se conecta."],
  usuario: ["Señuelo", "lo que va antes del @ no es el sitio."],
  subdominio: ["Subdominio", "lo elige el dueño del dominio; puede decir cualquier cosa."],
  dominio: ["Dominio", "esto es lo que manda: a quién le estás entrando."],
  ip: ["Número IP", "un servidor sin nombre."],
  puerto: ["Puerto", "la puerta del servidor."],
  ruta: ["Ruta", "la página dentro del sitio."],
  consulta: ["Parámetros", "datos que viajan con el enlace."],
};

const GRAVES = [
  "No abras el enlace ni descargues nada de él.",
  "Si ya escribiste una clave, cámbiala desde el sitio oficial y activa la verificación en dos pasos.",
  "Si diste datos bancarios, llama a tu banco al número que figura en tu tarjeta.",
  "Borra el mensaje y avisa por otro canal a quien te lo envió.",
];
const ACCIONES = {
  sin_senales: [
    "Revisa que el dominio resaltado sea exactamente el que esperabas.",
    "Si te piden claves o pagos, entra escribiendo tú la dirección o desde la aplicación oficial.",
    "Desconfía si el enlace llegó con apuro, premios o amenazas: no tener señales conocidas no es una garantía.",
  ],
  precaucion: [
    "No escribas claves ni datos de tarjeta hasta confirmar quién está detrás.",
    "Busca el sitio oficial por tu cuenta en lugar de usar este enlace.",
    "Si te lo mandó alguien conocido, pregúntale por otro canal si fue esa persona.",
  ],
  sospechoso: GRAVES,
  confirmado: GRAVES,
};

// Resultado de cada base: icono y texto.
const FUENTE = {
  coincide: "peligro", mismo_sitio: "peligro", mismo_dominio: "aviso", sin_coincidencia: "ok",
  no_respondio: "sin_dato", no_aplica: "info",
};

const $ = (id) => document.getElementById(id);

function motivo(r) {
  const contra = r.senales
    .filter((s) => s.id !== "dns" && (s.puntos < 0 || s.tope !== null))
    .sort((a, b) => a.puntos - b.puntos);
  const ausente = "No encontramos ningún sitio con ese nombre. Puede estar mal escrito o ya no existir.";
  if (r.existe === false && !contra.some((s) => s.estado === "peligro")) return ausente;
  if (contra.length && r.veredicto !== "sin_senales") return contra[0].hallazgo;
  if (r.incompleto) return "No pudimos comprobar lo suficiente como para darlo por bueno.";
  return "Ninguna de las bases que respondieron lo denuncia y no vimos señales de engaño. No es una garantía: puede ser demasiado reciente.";
}

const cuando = new Intl.DateTimeFormat("es-PE", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const fecha = (iso) => cuando.format(new Date(iso));

function vigencia(f) {
  if (f.clase !== "lista") return f.estado === "no_respondio" || f.estado === "no_aplica" ? "" : "Consultado en vivo";
  if (f.publicada) return `Datos del ${fecha(f.publicada)}`;
  return f.comprobada ? `Copia del ${fecha(f.comprobada)}` : "";
}

function enlace(f) {
  const a = crear("a", "", f.nombre);
  a.href = f.enlace;
  a.rel = "noopener";
  return a;
}

function fuente(f) {
  const estado = FUENTE[f.estado];
  const item = crear("li", `e-${estado}`);
  item.append(icono(estado), enlace(f), crear("p", "hallado", f.detalle), crear("p", "fecha", vigencia(f)));
  return item;
}

/** Completa las fechas del catálogo de la página con lo que dice el servidor. */
export function fechar(fuentes) {
  for (const f of fuentes) {
    const item = document.querySelector(`#catalogo [data-fuente="${CSS.escape(f.id)}"]`);
    if (!item) continue;
    item.hidden = false;
    if (f.disponible === false) item.querySelector(".fecha").textContent = "No responde ahora";
    else if (f.clase === "lista") {
      item.querySelector(".fecha").textContent = `${f.entradas.toLocaleString("es-PE")} entradas. ${vigencia(f)}`;
    }
  }
}

function formulario(f) {
  const pide = [f.clave && "contraseña", f.tarjeta && "datos de tarjeta"].filter(Boolean).join(" y ");
  const campos = f.campos === 1 ? "1 campo" : `${f.campos} campos`;
  return [`${campos}${pide ? `, pide ${pide}` : ""}. Envía a ${f.destino}${f.externo ? ", otro sitio" : ""}.`, Boolean(pide && f.externo)];
}

function metadatos(m) {
  const lista = $("metadatos");
  lista.replaceChildren();
  $("nota-metadatos").textContent = !m?.leida
    ? m?.motivo || "No pudimos leer la página."
    : m.motivo || "Lo que la página dice de sí misma. Cualquiera puede escribir aquí lo que quiera.";
  if (!m) return;

  const fila = (nombre, valores) => {
    const textos = [valores].flat().filter((v) => (Array.isArray(v) ? v[0] : v));
    if (!textos.length) return;
    const caja = crear("div");
    caja.append(crear("dt", "", nombre), ...textos.map((v) => {
      const [texto, alerta] = Array.isArray(v) ? v : [v, false];
      return crear("dd", alerta ? "alerta" : "", texto);
    }));
    lista.append(caja);
  };

  if (m.saltos?.length > 1) fila("Recorrido", m.saltos.map((s, i) => `${i + 1}. ${s.direccion} (${s.estado})`));
  if (m.estado_http) fila("Respuesta", `${m.estado_http}${m.tipo ? `, ${m.tipo}` : ""}`);
  if (!m.leida) return;
  const declarados = [
    ["Título", m.titulo], ["Nombre del sitio", m.sitio], ["Descripción", m.descripcion], ["Idioma", m.idioma],
    ["Generador", m.generador], ["Icono", m.favicon], ["Dirección canónica", m.canonica],
  ];
  for (const [nombre, valor] of declarados) fila(nombre, valor);
  fila("Marcas que nombra", m.marcas.join(", "));
  fila("Formularios", m.formularios.length ? m.formularios.slice(0, 6).map((f) => [formulario(f)].flat()) : "Ninguno en el HTML.");
  fila("Salto automático", m.refresco && `A ${m.refresco}`);
  fila("Código escondido", m.ofuscacion.join(", "));
  fila("Marcos invisibles", m.marcos_ocultos ? String(m.marcos_ocultos) : "");
  fila("Carga cosas de", m.recursos_externos.join(", "));
  const faltan = declarados.filter(([, valor]) => !valor).map(([nombre]) => nombre.toLowerCase());
  if (faltan.length) fila("No declara", faltan.join(", "));
}

function anatomia(r) {
  const linea = $("anatomia");
  const leyenda = $("leyenda");
  linea.replaceChildren();
  leyenda.replaceChildren();
  for (const parte of r.partes) {
    linea.append(crear("span", `parte p-${parte.tipo}`, parte.texto), document.createElement("wbr"));
    const [nombre, explicacion] = PARTES[parte.tipo];
    const fila = crear("div");
    fila.append(crear("dt", "", `${nombre}:`), crear("dd", "", explicacion));
    leyenda.append(fila);
  }
  if (r.host !== r.host_visible) {
    const fila = crear("div");
    fila.append(crear("dt", "", "Nombre real:"), crear("dd", "", r.host));
    leyenda.append(fila);
  }
}

function fichaSenal(s) {
  const item = crear("li", `senal e-${s.estado}`);
  const cuerpo = crear("div");
  const titulo = crear("strong", "", s.titulo);
  titulo.prepend(crear("span", "solo-lector", `${ESTADOS[s.estado]}: `));
  const detalle = crear("details");
  detalle.append(crear("summary", "", "Qué se miró"), crear("p", "", s.miro));
  cuerpo.append(titulo, crear("p", "", s.hallazgo), detalle);

  const signo = s.puntos > 0 ? "mas" : s.puntos < 0 ? "menos" : "cero";
  const valor = s.puntos > 0 ? `+${s.puntos}` : s.puntos < 0 ? `−${-s.puntos}` : "0";
  const puntos = crear("p", `puntos ${signo}`, s.puntos ? valor : "");
  puntos.append(crear("span", "solo-lector", s.puntos ? " puntos" : "0 puntos"));
  if (s.tope !== null) puntos.append(crear("small", "", `techo ${s.tope}`));
  item.append(icono(s.estado), cuerpo, puntos);
  return item;
}

function listaDe(senales) {
  const lista = crear("ul");
  lista.append(...senales.map(fichaSenal));
  return lista;
}

export function pintar(r) {
  const seccion = $("resultado");
  $("resumen").className = `resumen n-${r.veredicto}`;
  $("tipos").replaceChildren(...r.tipos.map((t) => crear("li", "", t)));
  $("fuentes").replaceChildren(...r.fuentes.map(fuente));
  metadatos(r.metadatos);
  $("nota").textContent = r.nota;
  $("titulo-veredicto").textContent = r.veredicto_texto;
  $("motivo").textContent = motivo(r);
  anatomia(r);
  $("acciones").replaceChildren(...ACCIONES[r.veredicto].map((t) => crear("li", "", t)));

  const tope = r.tope !== null ? ` Una señal grave pone el techo en ${r.tope}.` : "";
  const faltan = r.senales.filter((s) => s.estado === "sin_dato").length;
  const sinDato = faltan ? ` Sin comprobar: ${faltan}.` : "";
  $("cuenta").textContent = `Partimos de ${r.base} puntos y aplicamos lo de abajo.${tope}${sinDato} Tardó ${r.segundos} s.`;

  $("grupos").replaceChildren(
    ...GRUPOS.filter(([id]) => r.senales.some((s) => s.grupo === id)).map(([id, nombre]) => {
      const caja = crear("div", "grupo");
      const orden = r.senales.filter((s) => s.grupo === id).sort((a, b) => a.puntos - b.puntos);
      const sinNovedad = (s) => s.estado === "ok" && s.puntos === 0;
      const conNovedad = orden.filter((s) => !sinNovedad(s));
      caja.append(crear("h4", "", nombre));
      if (conNovedad.length) caja.append(listaDe(conNovedad));
      const limpias = orden.filter(sinNovedad);
      if (limpias.length) {
        const plegado = crear("details", "limpias");
        const cuantas = limpias.length === 1 ? "1 comprobación" : `${limpias.length} comprobaciones`;
        plegado.append(crear("summary", "", `${cuantas} sin problemas`), listaDe(limpias));
        caja.append(plegado);
      }
      return caja;
    }),
  );
  seccion.hidden = false;
  requestAnimationFrame(() => { $("marcador").style.left = `${r.nota}%`; });
}
