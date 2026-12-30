#!/usr/bin/env node
// Release kapagi: node scripts/kapak-uret.mjs <surum> "<alt satir>" [etiket]
// Kagit + murekkep + pas turuncusu; urun adi baytlarindan harflerine sokulur.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [surum, alt, etiket = surum.replace(/\.0$/, "")] = process.argv.slice(2);
if (!surum || !alt) throw new Error('kullanim: kapak-uret.mjs <surum> "<alt satir>" [etiket]');
const edge = process.env.EDGE_BIN ?? "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
const bayt = (metin, sinif = "") => [...metin].map((c) => `<li class="${sinif}"><code>${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}</code><i></i><b>${c}</b></li>`).join("");
const html = `<!DOCTYPE html><meta charset="utf-8"><style>
body{margin:0;width:1200px;height:420px;background:#f2ede3;color:#1d1a16;overflow:hidden;display:flex;flex-direction:column;justify-content:center;align-items:center}
ul{display:flex;margin:0;padding:0;list-style:none}li{display:flex;flex-direction:column;align-items:center;min-width:78px}
code{font:20px Consolas,monospace;color:#8a8173;letter-spacing:2px}i{width:1px;height:34px;background:#c9c0ae;margin:12px 0 2px}
b{font:400 124px/1.1 Georgia,serif}li.v b,li.v code{color:#b4430e}li.v i{background:#b4430e}li.bos{min-width:44px}
p{margin:42px 0 0;font:20px Georgia,serif;letter-spacing:.5px;color:#5d564b}
</style><ul>${bayt("ReaPlus")}<li class="bos"></li>${bayt(etiket, "v")}</ul><p>${alt}</p>`;
const dir = mkdtempSync(join(tmpdir(), "rea-kapak-"));
const cikti = resolve(`docs/assets/releases/rea-plus-v${surum}-cover.png`);
writeFileSync(join(dir, "kapak.html"), html);
execFileSync(edge, ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--user-data-dir=${join(dir, "profil")}`, "--window-size=1200,420", `--screenshot=${cikti}`, pathToFileURL(join(dir, "kapak.html")).href], { stdio: "ignore", timeout: 60_000 });
try { rmSync(dir, { recursive: true, force: true }); } catch { /* Edge profili henuz kilitli olabilir */ }
console.log(cikti);
