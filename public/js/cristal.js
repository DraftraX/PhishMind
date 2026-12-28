// Fondo de cristal: el shader original del proyecto. Lo que lo rodea decide cuándo y a qué tamaño corre.
const VERTICES = `attribute vec2 position;
void main() { gl_Position = vec4(position, 0.0, 1.0); }`;

const FRAGMENTOS = `precision highp float;

uniform float uTime;
uniform vec2 uResolution;
uniform vec2 uMouse;

#define PI 3.14159265359
#define TAU 6.28318530718
#define MAX_STEPS 80
#define MAX_DIST 50.0
#define SURF_DIST 0.001

float hash(float n) {
    return fract(sin(n) * 43758.5453123);
}

mat2 rot(float a) {
    float s = sin(a);
    float c = cos(a);
    return mat2(c, -s, s, c);
}

float sdSphere(vec3 p, float r) {
    return length(p) - r;
}
float sdBox(vec3 p, vec3 b) {
    vec3 q = abs(p) - b;
    return length(max(q, 0.0)) + min(max(q.x, max(q.y, q.z)), 0.0);
}

float sdOctahedron(vec3 p, float s) {
    p = abs(p);
    float m = p.x + p.y + p.z - s;
    vec3 q;
    if(3.0 * p.x < m) q = p.xyz;
    else if(3.0 * p.y < m) q = p.yzx;
    else if(3.0 * p.z < m) q = p.zxy;
    else return m * 0.57735027;

    float k = clamp(0.5 * (q.z - q.y + s), 0.0, s);
    return length(vec3(q.x, q.y - s + k, q.z - k));
}
float sdTriPrism(vec3 p, vec2 h) {
    vec3 q = abs(p);
    return max(q.z - h.y, max(q.x * 0.866025 + p.y * 0.5, -p.y) - h.x * 0.5);
}

float smin(float a, float b, float k) {
    float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
    return mix(b, a, h) - k * h * (1.0 - h);
}
float smax(float a, float b, float k) {
    return -smin(-a, -b, k);
}

float map(vec3 p) {
    vec3 op = p;

    vec2 m = (uMouse - 0.5) * 2.5;
    p.xy += m * 0.4;

    p.xz *= rot(uTime * 0.12);
    p.xy *= rot(uTime * 0.08);

    float d = 100.0;

    vec3 p1 = p;
    p1.yz *= rot(uTime * 0.15);

    float core_distort = sin(p1.x * 3.0 + uTime) * sin(p1.y * 3.0 + uTime) * sin(p1.z * 3.0 + uTime) * 0.1;
    float core = sdOctahedron(p1, 1.6) + core_distort;

    vec3 p2 = p1;
    p2.xy *= rot(PI * 0.25 + uTime * 0.2);
    float prism = sdTriPrism(p2, vec2(1.4, 2.0));
    core = smax(core, -prism, 0.2);

    d = core;

    float k_blend = 0.2 + 0.15 * (0.5 + 0.5 * sin(uTime * 1.5));

    for(int i = 0; i < 4; i++) {
        float fi = float(i);
        float angle = fi * TAU / 4.0 + uTime * 0.3;

        float radius = 3.0 + 0.3 * sin(uTime * 0.4 + fi);

        vec3 pos = vec3(
            cos(angle) * radius,
            sin(angle * 0.7) * 1.0,
            sin(angle) * radius
        );

        vec3 po = p - pos;
        po.xy *= rot(uTime * 0.5 + fi);

        float sat_distort = sin(po.x * 5.0 + fi) * sin(po.y * 5.0 + fi) * sin(po.z * 5.0 + fi) * 0.05;
        float satellite = sdOctahedron(po, 0.4) + sat_distort;

        d = smin(d, satellite, k_blend);
    }

    return d;
}

vec3 getNormal(vec3 p) {
    vec2 e = vec2(0.001, 0.0);
    return normalize(vec3(
        map(p + e.xyy) - map(p - e.xyy),
        map(p + e.yxy) - map(p - e.yxy),
        map(p + e.yyx) - map(p - e.yyx)
    ));
}

float raymarch(vec3 ro, vec3 rd) {
    float t = 0.0;
    for(int i = 0; i < MAX_STEPS; i++) {
        vec3 p = ro + rd * t;
        float d = map(p);
        if(abs(d) < SURF_DIST || t > MAX_DIST) break;
        t += d * 0.7;
    }
    return t;
}

vec3 getBackground(vec3 rd) {
    float stars = 0.0;
    vec3 p = rd * 100.0;
    float h = hash(dot(p, vec3(12.9898, 78.233, 54.53)));
    if(h > 0.98) stars = pow(h - 0.98, 10.0) * 20.0;
    vec3 nebula = vec3(0.0);
    nebula += vec3(0.3, 0.15, 0.5) * pow(max(0.0, sin(rd.x * 2.0 + uTime * 0.1)), 3.0) * 0.2;
    nebula += vec3(0.15, 0.3, 0.6) * pow(max(0.0, sin(rd.y * 2.5 + uTime * 0.05)), 3.0) * 0.2;

    return stars + nebula;
}

void main() {
    vec2 uv = (gl_FragCoord.xy - 0.5 * uResolution) / min(uResolution.x, uResolution.y);

    vec2 m = (uMouse - 0.5) * 0.5;
    vec3 ro = vec3(m.x * 2.0, m.y * 2.0, 5.5);
    vec3 rd = normalize(vec3(uv, -1.0));

    rd.xy *= rot(m.x * 0.2);
    rd.yz *= rot(m.y * 0.2);

    float t = raymarch(ro, rd);

    vec3 color = vec3(0.0);

    if(t < MAX_DIST) {
        vec3 p = ro + rd * t;
        vec3 normal = getNormal(p);

        vec3 viewDir = normalize(ro - p);

        float fresnel = pow(1.0 - max(dot(viewDir, normal), 0.0), 3.0);

        float ior = 1.5;
        vec3 refractDir = refract(rd, normal, 1.0 / ior);

        if(length(refractDir) > 0.0) {
            float t2 = raymarch(p - normal * 0.01, refractDir);

            if(t2 < MAX_DIST) {
                vec3 p2 = p - normal * 0.01 + refractDir * t2;
                vec3 normal2 = getNormal(p2);

                vec3 r = refract(refractDir, -normal2, ior - 0.2);
                vec3 g = refract(refractDir, -normal2, ior);
                vec3 b = refract(refractDir, -normal2, ior + 0.2);

                vec3 bgR = getBackground(r) * vec3(1.4, 0.7, 0.7);
                vec3 bgG = getBackground(g) * vec3(0.7, 1.4, 0.8);
                vec3 bgB = getBackground(b) * vec3(0.7, 0.8, 1.4);

                color = vec3(bgR.x, bgG.y, bgB.z);
                color = pow(color, vec3(0.7)) * 5.0;

            } else {
                color = getBackground(refractDir) * 2.0;
            }
        }

        vec3 lightDir = normalize(vec3(1.0, 1.0, -1.0));
        vec3 halfDir = normalize(lightDir + viewDir);
        float spec = pow(max(dot(normal, halfDir), 0.0), 150.0);
        color += spec * vec3(1.0, 1.0, 1.0) * 3.5;

        vec3 fresnelColor = vec3(
            0.5 + 0.5 * sin(fresnel * TAU + uTime),
            0.5 + 0.5 * sin(fresnel * TAU + uTime + TAU / 3.0),
            0.5 + 0.5 * sin(fresnel * TAU + uTime + TAU * 2.0 / 3.0)
        );
        color += fresnel * fresnelColor * 1.2;

        float edge = pow(1.0 - abs(dot(viewDir, normal)), 4.0);
        color += edge * vec3(0.6, 0.7, 1.0) * 0.7;

        float sss = pow(max(dot(-normal, lightDir), 0.0), 2.0);
        color += sss * vec3(1.0, 0.6, 0.8) * 0.5;

    } else {
        color = getBackground(rd);
    }

    float vignette = 1.0 - length(uv) * 0.4;
    vignette = smoothstep(0.3, 1.0, vignette);
    color *= vignette;

    color *= vec3(0.96, 0.99, 1.06);

    color = pow(color, vec3(0.88));
    color *= 1.12;

    gl_FragColor = vec4(color, 1.0);
}`;

const INICIO = 5; // segundo del que se sacó /img/cristal.webp: la imagen y el lienzo empiezan iguales
const PIXELES_MAXIMOS = 900_000;
const ESCALA_MINIMA = 0.3;
const MS_POR_CUADRO = 22; // unos 45 cuadros por segundo: suficiente y no calienta el equipo

function programa(gl) {
  const p = gl.createProgram();
  for (const [tipo, fuente] of [[gl.VERTEX_SHADER, VERTICES], [gl.FRAGMENT_SHADER, FRAGMENTOS]]) {
    const s = gl.createShader(tipo);
    gl.shaderSource(s, fuente);
    gl.compileShader(s);
    gl.attachShader(p, s);
  }
  gl.linkProgram(p);
  return gl.getProgramParameter(p, gl.LINK_STATUS) ? p : null;
}

/** Devuelve false si no se puede o no conviene animar: entonces queda la imagen fija del CSS. */
export function encender(lienzo, portada) {
  const calma = matchMedia("(prefers-reduced-motion: reduce)");
  const gl = lienzo.getContext("webgl", { alpha: false, antialias: false, powerPreference: "low-power" });
  const p = gl && programa(gl);
  if (!p) return false;

  gl.useProgram(p);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const posicion = gl.getAttribLocation(p, "position");
  gl.enableVertexAttribArray(posicion);
  gl.vertexAttribPointer(posicion, 2, gl.FLOAT, false, 0, 0);
  const [uTime, uResolution, uMouse] = ["uTime", "uResolution", "uMouse"].map((n) => gl.getUniformLocation(p, n));

  const raton = { x: 0.5, y: 0.5, haciaX: 0.5, haciaY: 0.5 };
  let escala = 1;
  let tiempo = INICIO;
  let anterior = 0;
  let pedido = 0;
  let lentos = 0;
  let cuadros = 0;
  let visible = true;
  let rendido = false;

  function medir() {
    const { innerWidth: w, innerHeight: h } = window;
    const factor = Math.min(devicePixelRatio || 1, Math.sqrt(PIXELES_MAXIMOS / (w * h)), 1) * escala;
    lienzo.width = Math.max(1, Math.round(w * factor));
    lienzo.height = Math.max(1, Math.round(h * factor));
    gl.viewport(0, 0, lienzo.width, lienzo.height);
  }

  function dibujar() {
    gl.uniform1f(uTime, tiempo);
    gl.uniform2f(uResolution, lienzo.width, lienzo.height);
    gl.uniform2f(uMouse, raton.x, raton.y);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  }

  // Si el equipo no llega, baja la resolución; si ni así, se queda quieto.
  function vigilar(paso) {
    cuadros += 1;
    if (paso > 45) lentos += 1;
    if (cuadros < 24) return;
    if (lentos > 12) {
      if (escala <= ESCALA_MINIMA) {
        rendido = true;
        lienzo.dataset.estado = "quieto";
      } else {
        escala = Math.max(ESCALA_MINIMA, escala * 0.65);
        medir();
      }
    }
    cuadros = lentos = 0;
  }

  function cuadro(ahora) {
    pedido = 0;
    if (!debeCorrer()) return;
    pedido = requestAnimationFrame(cuadro);
    const paso = ahora - anterior;
    if (paso < MS_POR_CUADRO) return;
    if (anterior) {
      tiempo += Math.min(paso, 100) / 1000;
      vigilar(paso);
    }
    anterior = ahora;
    raton.x += (raton.haciaX - raton.x) * 0.05;
    raton.y += (raton.haciaY - raton.y) * 0.05;
    dibujar();
    lienzo.classList.add("encendido");
  }

  const debeCorrer = () => !rendido && visible && !document.hidden && !calma.matches;
  function revisar() {
    if (!debeCorrer() || pedido) return;
    anterior = 0;
    pedido = requestAnimationFrame(cuadro);
  }

  medir();
  addEventListener("resize", () => {
    medir();
    if (!pedido && lienzo.classList.contains("encendido")) dibujar();
  });
  addEventListener("pointermove", (e) => {
    raton.haciaX = e.clientX / innerWidth;
    raton.haciaY = 1 - e.clientY / innerHeight;
  }, { passive: true });
  document.addEventListener("visibilitychange", revisar);
  calma.addEventListener("change", () => {
    if (calma.matches) lienzo.classList.remove("encendido");
    revisar();
  });
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; revisar(); }).observe(portada);
  lienzo.addEventListener("webglcontextlost", () => { rendido = true; lienzo.classList.remove("encendido"); });
  revisar();
  return true;
}
