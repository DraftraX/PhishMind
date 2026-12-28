// Consulta el análisis: con avance en vivo (NDJSON) y, si no se puede, con una respuesta normal.
const RUTA = "/api/analizar";

async function pedir(url, enVivo) {
  const respuesta = await fetch(RUTA, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: enVivo ? "application/x-ndjson" : "application/json" },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(20000),
  });
  if (!respuesta.ok) {
    const cuerpo = await respuesta.json().catch(() => null);
    const error = new Error(cuerpo?.error || "El servicio no respondió. Inténtalo otra vez en un momento.");
    error.delServidor = true;
    throw error;
  }
  return respuesta;
}

async function leerLineas(respuesta, alEvento) {
  const lector = respuesta.body.pipeThrough(new TextDecoderStream()).getReader();
  let resto = "";
  let final = null;
  for (;;) {
    const { value, done } = await lector.read();
    if (done) return final;
    const lineas = (resto + value).split("\n");
    resto = lineas.pop();
    for (const linea of lineas) {
      const evento = JSON.parse(linea);
      if (evento.tipo === "resultado") final = evento;
      alEvento(evento);
    }
  }
}

export async function analizar(url, alEvento) {
  if (window.TextDecoderStream && window.ReadableStream) {
    try {
      const final = await leerLineas(await pedir(url, true), alEvento);
      if (final) return final;
    } catch (error) {
      if (error.delServidor) throw error;
    }
  }
  return (await pedir(url, false)).json();
}

export async function fuentes() {
  const respuesta = await fetch("/api/fuentes", { signal: AbortSignal.timeout(15000) });
  if (!respuesta.ok) throw new Error(String(respuesta.status));
  return (await respuesta.json()).fuentes;
}
