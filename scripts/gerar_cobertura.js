// Regrava docs/img/cobertura.png com os números de docs/comparativo.md. Uso: node scripts/gerar_cobertura.js (precisa do playwright)
const { chromium } = require("playwright");
const path = require("node:path");
const linhas = [
  ["60 projetos reais em C#: assinaturas RSA e curvas elípticas", 58, 128, 137, "0.8.0", "0.9.0"],
  ["60 projetos reais em C#: SHA-2 e AES", 3, 365, 366, "0.7.1", "0.8.0"],
  ["Python, exemplos do BF-CBOM", 7, 14, 14],
  ["Go, exemplos do BF-CBOM", 8, 14, 14],
  ["Java, exemplos do BF-CBOM", 12, 14, 14],
  ["24 projetos reais em Python e Go: hashes, HMAC e AES", 49, 152, 158],
  ["4 projetos reais em Python e Go: AES e PBKDF2", 0, 19, 19],
  ["115 projetos reais em Java, JavaScript e C#: HMAC e PBKDF2", 2, 70, 80],
];
const barra = (v, t, cor, nome) => `<div class="l"><span class="n">${nome}</span><div class="t"><div style="width:${(100 * v) / t}%;background:${cor}"></div></div><b>${v} de ${t}</b></div>`;
const html = `<meta charset="utf-8"><style>
body{font:16px Inter,"Segoe UI",Arial,sans-serif;color:#1f2933;margin:0;padding:28px 32px;width:836px;background:#fff}
h1{font-size:23px;margin:0 0 4px}p{margin:0 0 20px;color:#52606d}h2{font-size:16px;margin:18px 0 6px}
.l{display:flex;align-items:center;gap:12px;margin:5px 0}.n{width:52px;color:#52606d}.t{flex:1;height:18px;background:#edf1f5;border-radius:4px;overflow:hidden}
.t div{height:100%;border-radius:4px}b{width:96px;font-variant-numeric:tabular-nums}</style>
<h1>Quantos usos de criptografia o pqscan encontra</h1><p>Mesmo código, analisado antes e depois de cada melhoria. Motor Semgrep.</p>
${linhas.map(([t, a, d, n, antes = "0.6.0", depois = "0.7.0"]) => `<h2>${t}</h2>${barra(a, n, "#9aa5b1", antes)}${barra(d, n, "#0b6e99", depois)}`).join("")}`;
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 900, height: 300 }, deviceScaleFactor: 2 });
  await p.setContent(html);
  await p.screenshot({ path: path.resolve(__dirname, "../docs/img/cobertura.png"), fullPage: true });
  await b.close();
})();
