// Lógica de verificação, igual à de pqscan/selo/core.py. Sem rede: tudo roda no navegador.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const FORMATO = "pqscan-selo/1";
const CONTEXTO = new TextEncoder().encode("pqscan-selo-v1");

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unb64 = (s) => Uint8Array.from(atob(s || ""), (c) => c.charCodeAt(0));

// Igual a json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) do Python.
function str(s) {
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}
export function canonico(v) {
  if (v === null || typeof v !== "object") return typeof v === "string" ? str(v) : JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonico).join(",") + "]";
  const ks = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + ks.map((k) => str(k) + ":" + canonico(v[k])).join(",") + "}";
}

export function impressao(pkMl, pkEd) {
  const all = new Uint8Array(pkMl.length + pkEd.length);
  all.set(pkMl); all.set(pkEd, pkMl.length);
  const h = hex(sha256(all)).slice(0, 32).toUpperCase();
  return h.match(/.{4}/g).join(" ");
}

export function verificar(docBytes, selo, confiar) {
  if (!selo || selo.formato !== FORMATO) throw new Error("Arquivo não é um selo do pqscan.");
  const { assinaturas = {}, ...corpo } = selo;
  const msg = new TextEncoder().encode(canonico(corpo));
  const a = corpo.assinante || {};
  const pkMl = unb64(a.ml_dsa_65), pkEd = unb64(a.ed25519);
  const r = { problemas: [], assinante: a, assinado_em: corpo.assinado_em, motivo: corpo.motivo };
  try { r.ml = ml_dsa65.verify(unb64(assinaturas.ml_dsa_65), msg, pkMl, { context: CONTEXTO }); } catch { r.ml = false; }
  try { r.ed = ed25519.verify(unb64(assinaturas.ed25519), msg, pkEd, { zip215: false }); } catch { r.ed = false; }
  if (!r.ml) r.problemas.push("Assinatura ML-DSA-65 (pós-quântica) não confere.");
  if (!r.ed) r.problemas.push("Assinatura Ed25519 não confere.");
  if (a.impressao_digital !== impressao(pkMl, pkEd)) r.problemas.push("Impressão digital não corresponde às chaves.");
  const d = corpo.documento || {};
  r.doc = docBytes.length === d.tamanho && hex(sha512(docBytes)) === d.sha512;
  if (!r.doc) r.problemas.push("O documento foi alterado depois de selado (ou não é o mesmo arquivo).");
  if (confiar) {
    r.confiavel = confiar.ml_dsa_65 === a.ml_dsa_65 && confiar.ed25519 === a.ed25519;
    if (!r.confiavel) r.problemas.push("O selo não foi feito com a chave pública de referência.");
  }
  r.valido = r.problemas.length === 0;
  return r;
}
