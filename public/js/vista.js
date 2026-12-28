// Pinta el resultado.
import { crear, icono, ESTADOS } from "./dom.js";

const GRUPOS = [
  ["direccion", "La dirección"],
  ["conexion", "Conexión y certificado"],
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

const ACCIONES = {
  confiable: [
    "Revisa que el dominio resaltado sea exactamente el que esperabas.",
    "Si te piden claves o pagos, entra escribiendo tú la dirección o desde la aplicación oficial.",
    "Desconfía si el enlace llegó con apuro, premios o amenazas, aunque la nota sea alta.",
  ],
  cuidado: [
    "No escribas claves ni datos de tarjeta hasta confirmar quién está detrás.",
    "Busca el sitio oficial por tu cuenta en lugar de usar este enlace.",
    "Si te lo mandó alguien conocido, pregúntale por otro canal si fue esa persona.",
  ],
  riesgo: [
    "No abras el enlace ni descargues nada de él.",
    "Si ya escribiste una clave, cámbiala desde el sitio oficial y activa la verificación en dos pasos.",
    "Si diste datos bancarios, llama a tu banco al número que figura en tu tarjeta.",
    "Borra el mensaje y avisa a quien te lo envió por otro canal.",
  ],
};

const $ = (id) => document.getElementById(id);

function motivo(r) {
  const contra = r.senales
    .filter((s) => s.id !== "dns" && (s.puntos < 0 || s.tope !== null))
    .sort((a, b) => a.puntos - b.puntos);
  const ausente = "No encontramos ningún sitio con ese nombre. Puede estar mal escrito o ya no existir.";
  if (r.existe === false && !contra.some((s) => s.estado === "peligro")) return ausente;
  if (contra.length) return contra[0].hallazgo;
  if (r.incompleto) return "No pudimos comprobar lo suficiente como para darlo por bueno.";
  return "No encontramos señales de engaño en lo que pudimos revisar.";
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
  seccion.querySelector(".resumen").className = `resumen ${r.veredicto}`;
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
    ...GRUPOS.map(([id, nombre]) => {
      const caja = crear("div", "grupo");
      const orden = r.senales.filter((s) => s.grupo === id).sort((a, b) => a.puntos - b.puntos);
      const sinNovedad = (s) => s.estado === "ok" && s.puntos === 0;
      caja.append(crear("h4", "", nombre), listaDe(orden.filter((s) => !sinNovedad(s))));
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
