const form = document.getElementById("check-form");
const input = document.getElementById("url-input");
const resultBox = document.getElementById("result");

form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const url = input.value.trim();
    if (!url) return;

    resultBox.innerHTML = "<p>Analizando URL...</p>";

    try {
        const response = await fetch("/check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        const score = data.risk_score_percent;
        const a = data.analysis;

        resultBox.innerHTML = `
            <h3>Resultado</h3>
            <p><b>Confianza:</b> ${score}%</p>
            <p><b>Dominio legítimo:</b> ${a.domain_legit ? "Sí" : "No"}</p>
            <p><b>SSL:</b> ${a.ssl ? "Válido" : "No"}</p>
            <p><b>Contiene IP:</b> ${a.contains_ip ? "Sí" : "No"}</p>
        `;

        input.value = "";

    } catch (err) {
        console.error(err);
        resultBox.innerHTML = "<p>Error al analizar la URL</p>";
    }
});
