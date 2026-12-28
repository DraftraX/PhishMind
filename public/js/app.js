import { analizar } from "./api.js";
import { crear, icono, ESTADOS } from "./dom.js";
import { pintar } from "./vista.js";

const $ = (id) => document.getElementById(id);
const campo = $("url");
const boton = $("boton");
const ejemplos = document.querySelectorAll("[data-url]");
const GRAVEDAD = ["info", "ok", "sin_dato", "aviso", "peligro"];

function ocupar(ocupado) {
  boton.disabled = ocupado;
  boton.textContent = ocupado ? "Analizando…" : "Analizar";
  ejemplos.forEach((b) => { b.disabled = ocupado; });
}

function filaPaso(paso) {
  const li = crear("li", "e-espera");
  li.id = `paso-${paso.id}`;
  li.append(icono("espera"), crear("span", "", paso.texto), crear("span", "estado-paso", ESTADOS.espera));
  return li;
}

function alEvento(evento) {
  if (evento.tipo === "inicio") {
    $("objetivo").textContent = evento.host_visible;
    $("pasos").replaceChildren(...evento.pasos.map(filaPaso));
    $("progreso").hidden = false;
    $("progreso").scrollIntoView({ block: "nearest" });
  } else if (evento.tipo === "paso") {
    const li = $(`paso-${evento.id}`);
    if (!li) return;
    const estado = evento.senales
      .map((s) => s.estado)
      .reduce((a, b) => (GRAVEDAD.indexOf(b) > GRAVEDAD.indexOf(a) ? b : a), "info");
    li.className = `listo e-${estado}`;
    li.firstChild.replaceWith(icono(estado));
    li.lastChild.textContent = ESTADOS[estado];
  } else if (evento.tipo === "error") {
    $("error").textContent = evento.error;
  }
}

async function enviar(url) {
  if (boton.disabled) return;
  $("error").textContent = "";
  campo.removeAttribute("aria-invalid");
  if (!url) {
    $("error").textContent = "Escribe o pega una dirección.";
    campo.setAttribute("aria-invalid", "true");
    campo.focus();
    return;
  }
  ocupar(true);
  $("resultado").hidden = true;
  $("progreso").hidden = true;
  $("marcador").style.left = "0%";
  $("aviso").textContent = "Analizando la dirección.";
  try {
    const r = await analizar(url, alEvento);
    pintar(r);
    $("error").textContent = "";
    $("progreso").hidden = true;
    $("aviso").textContent = `Análisis terminado: ${r.veredicto_texto}, ${r.nota} de 100.`;
    $("titulo-veredicto").focus({ preventScroll: true });
    $("resultado").scrollIntoView({ block: "start" });
  } catch (error) {
    $("progreso").hidden = true;
    $("aviso").textContent = "";
    $("error").textContent = error.delServidor
      ? error.message
      : "No pudimos completar el análisis. Revisa tu conexión e inténtalo otra vez.";
    campo.focus();
  } finally {
    ocupar(false);
  }
}

$("formulario").addEventListener("submit", (e) => {
  e.preventDefault();
  enviar(campo.value.trim());
});
ejemplos.forEach((b) => b.addEventListener("click", () => {
  campo.value = b.dataset.url;
  enviar(campo.value);
}));
$("otra").addEventListener("click", () => {
  $("resultado").hidden = true;
  campo.value = "";
  campo.focus();
  window.scrollTo({ top: 0 });
});
