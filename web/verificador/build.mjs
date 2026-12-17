import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
const r = await build({ entryPoints: ["pagina.js"], bundle: true, minify: true, format: "iife", write: false, target: "es2022", legalComments: "inline" });
const js = r.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
const html = readFileSync("modelo.html", "utf8").replace("/*__SCRIPT__*/", () => js);
writeFileSync("../../pqscan/selo/verificador.html", html);
console.log("verificador.html:", html.length, "bytes");
