import { verificar } from "./verificar.js";
const $ = (id) => document.getElementById(id);
const arquivos = { doc: null, selo: null, chave: null };

async function ler(input, tipo) {
  const f = input.files[0];
  if (!f) return;
  arquivos[tipo] = { nome: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
  $(tipo + "-nome").textContent = f.name;
  $(tipo + "-zona").classList.add("ok");
}
for (const t of ["doc", "selo", "chave"]) {
  $(t).addEventListener("change", (e) => ler(e.target, t).then(atualizar));
  const z = $(t + "-zona");
  z.addEventListener("dragover", (e) => { e.preventDefault(); z.classList.add("sobre"); });
  z.addEventListener("dragleave", () => z.classList.remove("sobre"));
  z.addEventListener("drop", (e) => {
    e.preventDefault(); z.classList.remove("sobre");
    $(t).files = e.dataTransfer.files; ler($(t), t).then(atualizar);
  });
}
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const json = (b) => JSON.parse(new TextDecoder().decode(b));

function atualizar() {
  const out = $("resultado");
  if (!arquivos.doc || !arquivos.selo) { out.hidden = true; return; }
  out.hidden = false;
  let r;
  try {
    r = verificar(arquivos.doc.bytes, json(arquivos.selo.bytes), arquivos.chave ? json(arquivos.chave.bytes) : null);
  } catch (e) {
    out.className = "res ruim";
    out.innerHTML = `<h2>✗ Não foi possível verificar</h2><p>${esc(e.message)}</p>`;
    return;
  }
  const a = r.assinante;
  const quando = r.assinado_em ? new Date(r.assinado_em).toLocaleString("pt-BR") : "?";
  const linha = (ok, txt) => `<li class="${ok ? "s" : "n"}">${ok ? "✓" : "✗"} ${txt}</li>`;
  out.className = "res " + (r.valido ? (r.confiavel ? "bom" : "atencao") : "ruim");
  out.innerHTML = `
    <h2>${r.valido ? "✓ Selo válido" : "✗ Selo inválido"}</h2>
    <p class="quem">Assinado por <b>${esc(a.nome)}</b>${a.organizacao ? " (" + esc(a.organizacao) + ")" : ""} em ${esc(quando)}${r.motivo ? `<br>Motivo: ${esc(r.motivo)}` : ""}</p>
    <ul>
      ${linha(r.doc, r.doc ? "Documento íntegro: idêntico ao que foi selado" : "Documento ALTERADO: diferente do que foi selado")}
      ${linha(r.ml, "Assinatura pós-quântica ML-DSA-65 (NIST FIPS 204)")}
      ${linha(r.ed, "Assinatura clássica Ed25519")}
      ${r.confiavel === undefined ? "" : linha(r.confiavel, r.confiavel ? "Chave pública de referência confere" : "Assinado por OUTRA chave, não a de referência")}
    </ul>
    ${r.problemas.length ? `<p class="prob">${r.problemas.map(esc).join("<br>")}</p>` : ""}
    <p class="fp">Impressão digital do assinante: <code>${esc(a.impressao_digital)}</code>
    ${r.valido && r.confiavel === undefined ? "<br><b>Confira se esta impressão digital é a divulgada oficialmente pelo assinante</b>, ou carregue a chave pública dele acima." : ""}</p>`;
}
