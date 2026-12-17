// Uso: node teste-node.mjs documento selo.json [chave.publica.json]  -> imprime JSON do resultado
import { readFileSync } from "node:fs";
import { verificar } from "./verificar.js";
const [doc, selo, chave] = process.argv.slice(2);
const r = verificar(new Uint8Array(readFileSync(doc)), JSON.parse(readFileSync(selo, "utf8")), chave ? JSON.parse(readFileSync(chave, "utf8")) : null);
console.log(JSON.stringify({ valido: r.valido, ml: r.ml, ed: r.ed, doc: r.doc, confiavel: r.confiavel, problemas: r.problemas }));
