// Utilidades: todo el texto entra con textContent, nunca como HTML.
const SVG = "http://www.w3.org/2000/svg";

const TRAZOS = {
  ok: "M4 12.5l5 5L20 6.5",
  aviso: "M12 3.5L22 20H2zM12 10v4M12 17v.2",
  peligro: "M6 6l12 12M18 6L6 18",
  info: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v5M12 8v.2",
  sin_dato: "M6 12h12",
  espera: "M12 3a9 9 0 1 0 9 9",
};

export const ESTADOS = {
  ok: "Bien", aviso: "Atención", peligro: "Riesgo", info: "Dato", sin_dato: "No se pudo comprobar", espera: "En curso",
};

export function crear(etiqueta, clase = "", texto = "") {
  const nodo = document.createElement(etiqueta);
  if (clase) nodo.className = clase;
  if (texto) nodo.textContent = texto;
  return nodo;
}

export function icono(estado) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "marca-estado");
  svg.setAttribute("aria-hidden", "true");
  const trazo = document.createElementNS(SVG, "path");
  trazo.setAttribute("d", TRAZOS[estado]);
  svg.append(trazo);
  return svg;
}
