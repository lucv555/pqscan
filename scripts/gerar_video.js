// Regrava os prints e o vídeo curto da documentação a partir de uma análise real do sistema de demonstração.
// Uso: node scripts/gerar_video.js caminho/do/pqscan      (precisa do playwright com Chromium e do ffmpeg)
const { chromium } = require("playwright");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");

const exe = path.resolve(process.argv[2] || "pqscan");
const raiz = path.resolve(__dirname, "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pqscan-video-"));
fs.cpSync(path.join(raiz, "tests/fixtures/demo-repo"), path.join(tmp, "sistema-exemplo"), { recursive: true });
fs.mkdirSync(path.join(tmp, "senha-exemplo"));
const linhaOriginal = 'chave = hashlib.md5("SENHA-FICTICIA-123".encode())';
fs.writeFileSync(path.join(tmp, "senha-exemplo/login.py"), "import hashlib\n" + linhaOriginal + "\n");
const rodar = (...a) => execFileSync(exe, a, { cwd: tmp, encoding: "utf8", env: { ...process.env, COLUMNS: "96" } });
const terminal = rodar("code", "sistema-exemplo");
rodar("code", "senha-exemplo", "--out", "s2");
const linhaLimpa = JSON.parse(fs.readFileSync(path.join(tmp, "s2/achados.json"), "utf8")).achados[0].context;

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
const T = {
  pt: {
    arquivo: "demonstracao.mp4", lang: "pt-BR",
    capa: ["pqscan", "Descubra onde seu sistema usa criptografia que já está quebrada<br>ou que o computador quântico vai quebrar."],
    instalar: ["1. Instale", "Roda no seu computador. Nada é enviado para a internet."],
    rodar: ["2. Analise uma pasta", "Saída real do sistema de demonstração, feito com criptografia ruim de propósito."],
    exec: ["3. Mostre à diretoria: executivo.html", "Nota de 0 a 100, maiores riscos e prazos, em duas páginas."],
    tec: ["4. Entregue à equipe: relatorio.html", "Comece pelos críticos. Cada linha diz o arquivo, o problema e a troca."],
    priv: ["5. Senhas não vão para o relatório", "No código analisado", "No relatório"],
    gov: ["6. Leve para outras ferramentas", ["cbom.json: inventário CycloneDX 1.6", "achados.csv: abre no Excel", "Dependency-Track 4.x: use --bibliotecas-cdx", "GitHub Actions: bloqueia criptografia fraca nova"]],
    fim: ["github.com/lucv555/pqscan", "Gratuito, código aberto (Apache-2.0).<br>Analise só sistemas seus ou com autorização."],
  },
  en: {
    arquivo: "demo-en.mp4", lang: "en",
    capa: ["pqscan", "Find where your system uses cryptography that is already broken<br>or that a quantum computer will break."],
    instalar: ["1. Install", "It runs on your computer. Nothing is sent to the internet."],
    rodar: ["2. Scan a folder", "Real output for the demo system, written with bad cryptography on purpose. Reports are in Portuguese."],
    exec: ["3. For management: executivo.html", "A 0 to 100 score, the top risks and the deadlines, on two pages."],
    tec: ["4. For the technical team: relatorio.html", "Start with “Crítico”. Each row gives the file, the problem and the replacement."],
    priv: ["5. Passwords stay out of the reports", "In the scanned code", "In the report"],
    gov: ["6. Take it to other tools", ["cbom.json: CycloneDX 1.6 inventory", "achados.csv: opens in Excel", "Dependency-Track 4.x: use --bibliotecas-cdx", "GitHub Actions: blocks new weak cryptography"]],
    fim: ["github.com/lucv555/pqscan", "Free and open source (Apache-2.0).<br>Scan only systems you own or are authorized to test."],
  },
};
const css = `*{box-sizing:border-box}body{margin:0;width:1280px;height:720px;background:#0f1b2d;color:#fff;font:24px/1.45 Inter,"DejaVu Sans",Arial,sans-serif;padding:44px 60px;display:flex;flex-direction:column;overflow:hidden}
h1{font-size:38px;margin:0 0 6px}p{margin:0;color:#c9d6e8}pre{font:16px/1.3 "DejaVu Sans Mono",monospace;background:#1c1c1c;color:#e6e6e6;padding:20px 24px;border-radius:10px;margin:18px 0 0;overflow:hidden;white-space:pre}
pre.g{font-size:25px;line-height:1.7}.capa{justify-content:center}.capa h1{font-size:84px}.capa.fim h1{font-size:52px}.capa p{font-size:30px}img{margin-top:18px;border-radius:8px;width:100%;height:530px;object-fit:cover;object-position:top}
li{margin:20px 0;font-size:30px}h2{font-size:24px;margin:34px 0 0;color:#8fc1ff}`;

(async () => {
  const nav = await chromium.launch();
  const pag = await nav.newPage({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 2 });
  const abrir = (f) => pag.goto("file://" + path.join(raiz, "docs/exemplo", f));
  await abrir("relatorio.html");
  await pag.screenshot({ path: path.join(raiz, "docs/img/relatorio.png") });
  await pag.locator("h2", { hasText: "Todos os achados" }).evaluate((e) => e.scrollIntoView());
  await pag.screenshot({ path: path.join(raiz, "docs/img/achados.png") });
  await pag.setViewportSize({ width: 1000, height: 1350 });
  await abrir("executivo.html");
  await pag.screenshot({ path: path.join(raiz, "docs/img/executivo.png") });
  const img = (f) => `<img src="data:image/png;base64,${fs.readFileSync(path.join(raiz, "docs/img", f)).toString("base64")}">`;

  const slide = await nav.newPage({ viewport: { width: 1280, height: 720 } });
  for (const t of Object.values(T)) {
    const cenas = [
      [5, `<body class="capa"><h1>${t.capa[0]}</h1><p>${t.capa[1]}</p>`],
      [8, `<h1>${t.instalar[0]}</h1><p>${t.instalar[1]}</p><pre class="g">git clone https://github.com/lucv555/pqscan.git\ncd pqscan\npipx install ".[semgrep]"\npqscan code tests/fixtures/demo-repo</pre>`],
      [11, `<h1>${t.rodar[0]}</h1><p>${t.rodar[1]}</p><pre>$ pqscan code sistema-exemplo\n${esc(terminal)}</pre>`],
      [9, `<h1>${t.exec[0]}</h1><p>${t.exec[1]}</p>${img("executivo.png")}`],
      [11, `<h1>${t.tec[0]}</h1><p>${t.tec[1]}</p>${img("achados.png")}`],
      [9, `<h1>${t.priv[0]}</h1><h2>${t.priv[1]}</h2><pre class="g">${esc(linhaOriginal)}</pre><h2>${t.priv[2]}</h2><pre class="g">${esc(linhaLimpa)}</pre>`],
      [9, `<h1>${t.gov[0]}</h1><ul>${t.gov[1].map((x) => `<li>${x}</li>`).join("")}</ul>`],
      [6, `<body class="capa fim"><h1>${t.fim[0]}</h1><p>${t.fim[1]}</p>`],
    ];
    const lista = [];
    for (const [i, [seg, html]] of cenas.entries()) {
      const f = path.join(tmp, `${t.lang}-${i}.png`);
      await slide.setContent(`<!doctype html><html lang="${t.lang}"><meta charset="utf-8"><style>${css}</style>${html}`);
      await slide.screenshot({ path: f });
      lista.push(`file '${f}'\nduration ${seg}`);
      if (i === cenas.length - 1) lista.push(`file '${f}'`);
    }
    fs.writeFileSync(path.join(tmp, "lista.txt"), lista.join("\n"));
    execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", path.join(tmp, "lista.txt"), "-vf", "fps=10,format=yuv420p",
      "-c:v", "libx264", "-crf", "24", "-movflags", "+faststart", "-map_metadata", "-1", path.join(raiz, "docs/video", t.arquivo)]);
  }
  await nav.close();
  fs.rmSync(tmp, { recursive: true });
})();
