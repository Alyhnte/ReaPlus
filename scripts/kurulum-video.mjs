#!/usr/bin/env node
// Kurulum videosu: node scripts/kurulum-video.mjs   (Windows; once npm run build)
// Masaustu cizimdir. Terminaldeki sorular ve ciktilar, config dosyasi ve arac sonuclari gercek calistirmadan
// alinir; ajanin cumlesi ornek metindir. Kurulum sahte bir ev klasorunde kosar, kullanici ayarlarina dokunmaz.
import { spawn } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { cek } from "./video-cekirdek.mjs";

const dir = mkdtempSync(join(tmpdir(), "rea-kurulum-"));
const ev = join(dir, "ev");
mkdirSync(join(ev, ".cursor"), { recursive: true });

// --- etkilesimli kurulumu gercekten kostur: sorular geldikce yanitla
const tty = join(dir, "tty.mjs");
writeFileSync(tty, 'Object.defineProperty(process, "stdin", { value: { isTTY: true } });\n');
const oturum = await new Promise((coz, red) => {
  const p = spawn(process.execPath, ["--import", pathToFileURL(tty).href, resolve("dist/cli/index.js"), "setup", "--client", "cursor"],
    { env: { ...process.env, REA_PLUS_SETUP_HOME: ev, REA_PLUS_SETUP_NO_REGISTRY: "1" } });
  const parca = [""];
  let adim = 0;
  p.stdout.on("data", (d) => {
    parca[adim] += d;
    if (adim === 0 && parca[0].includes("[default: n] ")) { adim = 1; parca.push(""); p.stdin.write("n\n"); }
    else if (adim === 1 && parca[1].includes("(y/n) ")) { adim = 2; parca.push(""); p.stdin.write("y\n"); }
  });
  const sure = setTimeout(() => { p.kill(); red(new Error("kurulum yanit vermedi: " + parca.join(""))); }, 30_000);
  p.on("close", (kod) => { clearTimeout(sure); kod === 0 && parca.length === 3 ? coz(parca) : red(new Error(`kurulum cikis ${kod}: ${parca.join("")}`)); });
});
const [soru1, soru2, son] = oturum.map((s) => s.replaceAll(ev, "C:\\Users\\you").replace(/\r/g, "").replace(/^\n+|\n+$/g, "").split("\n"));
const config = readFileSync(join(ev, ".cursor", "mcp.json"), "utf8").trimEnd().split(/\r?\n/);

// --- gercek arac sonuclari
const hedef = join(dir, "notepad.exe");
copyFileSync(`${process.env.SystemRoot}/System32/notepad.exe`, hedef);
process.env.REA_WORKSPACE_ROOT = dir;
const { mcpBaglan } = await import("../tests/helpers/mcp.mjs");
const mcp = await mcpBaglan();
await mcp.cagir("reaplus_autopilot", { path: hedef });
const oto = (await mcp.cagir("reaplus_autopilot", { path: hedef })).govde;
const sert = (await mcp.cagir("reaplus_binary_hardening", { path: hedef })).govde.details;
const imza = (await mcp.cagir("reaplus_authenticode_verify", { path: hedef })).govde;
await mcp.kapat();
if (!imza.gecerli) throw new Error("imza gecerli degil; video metni bunu varsayiyor");
const yayinci = /O=([^,]+)/.exec(imza.signer.subject)[1];
const veri = {
  soru1, soru2, son, config,
  arac1: `${oto.details.executed_tools.length} tools · hardening ${sert.score}/100 · risk ${oto.details.risk.score}/100 (${oto.details.risk.level})`,
  arac2: `signature ${imza.status} · ${yayinci} (${imza.signature_type})`,
  yanit: `It looks safe to open. The ${imza.signature_type.toLowerCase()} signature from ${yayinci} is valid, hardening scores ${sert.score}/100 and static risk is ${oto.details.risk.level} (${oto.details.risk.score}/100). I inspected the file without running it.`,
};
console.log(veri);

// --- sahne (sayfada calisir; t saniye)
function sahne(V, t) {
  const c = document.querySelector("canvas").getContext("2d");
  const UI = "'Segoe UI', sans-serif", M = "'Cascadia Mono', Consolas, monospace", RUST = "#b4430e", INK = "#1d1a16", PAPER = "#f2ede3", GRI = "#8a8173";
  const k = (a, b) => { const x = Math.min(1, Math.max(0, (t - a) / (b - a))); return x * x * x * (x * (x * 6 - 15) + 10); };
  const yaz = (m, x, y, font, renk, hiza = "left") => { c.font = font; c.fillStyle = renk; c.textAlign = hiza; c.textBaseline = "alphabetic"; c.fillText(m, x, y); };
  const en = (m, font) => { c.font = font; return c.measureText(m).width; };
  const kutu = (x, y, w, h, dolgu, r = 8, kenar) => { c.beginPath(); c.roundRect(x, y, w, h, r); c.fillStyle = dolgu; c.fill(); if (kenar) { c.strokeStyle = kenar; c.lineWidth = 1; c.stroke(); } };
  // insan gibi yazim: tus araliklari degisken, kelime aralarinda kisa duraksama
  const tuslar = (m, a, b) => {
    const agir = [...m].map((h, i) => 1 + ((i * 2654435761) % 97) / 80 + (h === " " ? 1.6 : 0) + (h === "-" || h === "\\" ? 0.8 : 0));
    const toplam = agir.reduce((x, y) => x + y, 0);
    let gecen = 0, n = 0;
    while (n < m.length && a + ((gecen + agir[n]) / toplam) * (b - a) <= t) gecen += agir[n++];
    return m.slice(0, n);
  };
  const imlec = (x, y, koyu, yazarken) => { if (yazarken || Math.floor(t * 2) % 2 === 0) { c.fillStyle = koyu ? "#fff" : INK; c.fillRect(x, y - 13, koyu ? 8 : 1.5, 16); } };

  // zaman cizelgesi: fare [an, x, y] (an'da hedefe varmis olur), tiklar
  const YOL = [[0, 760, 330], [0.5, 760, 330], [1.35, 532, 606], [1.7, 532, 606], [2.4, 820, 420], [10.6, 815, 410], [11.55, 987, 55], [11.9, 987, 55], [12.45, 580, 606], [12.8, 580, 606], [13.5, 214, 176], [13.9, 214, 176], [14.6, 600, 330], [15.2, 640, 350], [15.9, 844, 111], [16.2, 844, 111], [16.9, 628, 606], [17.2, 628, 606], [18.3, 520, 483], [21.0, 560, 492], [22.0, 376, 330], [22.5, 376, 330], [23.6, 900, 420], [31, 900, 420]];
  const TIK = [1.45, 11.65, 12.55, 13.6, 16.0, 17.0, 18.4, 22.1];
  let i = YOL.findIndex((p) => p[0] > t); if (i < 1) i = YOL.length - 1;
  const [t0, x0, y0] = YOL[i - 1], [t1, x1, y1] = YOL[i], u = k(t0, t1), yay = Math.sin(Math.PI * u) * Math.hypot(x1 - x0, y1 - y0) * 0.07;
  const fx = x0 + (x1 - x0) * u + yay * Math.sign(y1 - y0 || 1) * 0.5, fy = y0 + (y1 - y0) * u - yay;
  const ustunde = (x, y, w, h) => fx >= x && fx <= x + w && fy >= y && fy <= y + h;

  // duvar kagidi ve masaustu
  c.fillStyle = "#2c3a47"; c.fillRect(0, 0, 1120, 630);
  const tepe = (renk, y, g, faz) => { c.beginPath(); c.moveTo(0, 630); for (let x = 0; x <= 1120; x += 20) c.lineTo(x, y + Math.sin(x / g + faz) * 34 + Math.sin(x / 57 + faz * 2) * 7); c.lineTo(1120, 630); c.fillStyle = renk; c.fill(); };
  c.beginPath(); c.arc(900, 130, 46, 0, 7); c.fillStyle = "#d9a26b"; c.fill();
  tepe("#3d4d5a", 360, 150, 1); tepe("#34414b", 430, 110, 3); tepe("#232c34", 505, 180, 5);
  [["notepad.exe", PAPER], ["samples", "#d9a26b"]].forEach(([ad, renk], n) => { kutu(30, 24 + n * 92, 44, 50, renk, 6); if (!n) { c.fillStyle = GRI; for (let s = 0; s < 4; s++) c.fillRect(38, 38 + s * 8, 28, 2); } yaz(ad, 52, 92 + n * 92, `12px ${UI}`, "#fff", "center"); });

  // gorev cubugu
  c.fillStyle = "rgba(22,24,28,0.95)"; c.fillRect(0, 582, 1120, 48);
  const simge = (x, tur, acik, ad) => {
    const uz = ustunde(x - 6, 586, 44, 40);
    if (acik || uz) kutu(x - 6, 586, 44, 40, uz ? "rgba(255,255,255,0.16)" : "rgba(255,255,255,0.09)", 6);
    if (acik) kutu(x + 8, 621, 16, 3, "#d9a26b", 2);
    kutu(x, 590, 32, 32, tur === "term" ? "#101215" : tur === "edit" ? "#3a6ea5" : tur === "ai" ? RUST : "#4a5058", 7);
    if (tur === "term") yaz(">_", x + 16, 611, `bold 13px ${M}`, "#fff", "center");
    if (tur === "edit") yaz("{ }", x + 16, 611, `bold 12px ${M}`, "#fff", "center");
    if (tur === "ai") yaz("AI", x + 16, 611, `bold 13px ${UI}`, "#fff", "center");
    if (tur === "ana") { c.fillStyle = "#cfd3d8"; for (let n = 0; n < 4; n++) c.fillRect(x + 8 + (n % 2) * 9, 598 + Math.floor(n / 2) * 9, 7, 7); }
    if (uz && ad && (t < 1.45 || t > 11.8)) { const g = en(ad, `12px ${UI}`) + 18; kutu(x + 16 - g / 2, 556, g, 22, "#2a2e35", 5, "#454b55"); yaz(ad, x + 16, 571, `12px ${UI}`, "#fff", "center"); }
  };
  simge(468, "ana"); simge(516, "term", t > 1.45 && t < 11.75, "Terminal"); simge(564, "edit", t > 12.55 && t < 16.1, "Editor"); simge(612, "ai", t > 17.0, "AI client");
  yaz("10:24", 1096, 604, `12px ${UI}`, "#fff", "right"); yaz("12/31/2026", 1096, 620, `12px ${UI}`, "#fff", "right");

  const pencere = (a, z, x, y, w, h, baslik, govde, ic) => {
    const g = k(a, a + 0.28) * (1 - (z ? k(z, z + 0.22) : 0));
    if (g <= 0.01) return;
    c.save(); c.globalAlpha = g; const o = 0.94 + 0.06 * g; c.translate(x + w / 2, y + h / 2 + (1 - g) * 60); c.scale(o, o); c.translate(-w / 2, -h / 2);
    c.shadowColor = "rgba(0,0,0,0.45)"; c.shadowBlur = 30; c.shadowOffsetY = 12; kutu(0, 0, w, h, govde, 10); c.shadowColor = "transparent";
    const koyu = govde !== PAPER, cizgi = koyu ? "#c9ccd1" : INK;
    const kapatUstunde = ustunde(x + w - 46, y, 46, 37);
    if (kapatUstunde) kutu(w - 46, 0, 46, 37, "#c42b1c", [0, 10, 0, 0]);
    yaz(baslik, 16, 24, `13px ${UI}`, cizgi);
    c.strokeStyle = cizgi; c.lineWidth = 1.2; c.beginPath(); c.moveTo(w - 104, 19); c.lineTo(w - 92, 19); c.rect(w - 66, 13, 11, 11); c.stroke();
    c.strokeStyle = kapatUstunde ? "#fff" : cizgi; c.beginPath(); c.moveTo(w - 29, 13); c.lineTo(w - 18, 24); c.moveTo(w - 18, 13); c.lineTo(w - 29, 24); c.stroke();
    c.fillStyle = koyu ? "#2a2e35" : "#d8d0bf"; c.fillRect(0, 37, w, 1);
    ic(w, h, x, y); c.restore();
  };

  // 1) terminal: komut, iki soru, sonuc
  pencere(1.45, 11.65, 110, 34, 900, 494, "Terminal", "#101215", () => {
    const f = `14px ${M}`, istem = "PS C:\\Users\\you> ", komut = "npx -y -p rea-plus rea-plus-cli setup --client cursor";
    let y = 66;
    const satir = (m, renk = "#c9ccd1") => { yaz(m, 18, y, f, renk); y += 22; };
    const g = tuslar(komut, 2.3, 5.0), ix = 18 + en(istem, f);
    yaz(istem, 18, y, f, "#7fb0e0"); yaz(g, ix, y, f, "#fff");
    if (t < 5.2) imlec(ix + en(g, f) + 2, y, true, t > 2.3 && t < 5.0);
    y += 28;
    if (t < 5.2) return;
    if (t < 6.3) { imlec(18, y, true); return; } // npx paketi cozerken
    const soru = (satirlar, yanit, a, gonder) => {
      satirlar.forEach((s, n) => { if (n < satirlar.length - 1) return satir(s); const v = t > a ? yanit : ""; yaz(s, 18, y, f, "#c9ccd1"); const sx = 18 + en(s, f); yaz(v, sx, y, f, "#fff"); if (t < gonder) imlec(sx + en(v, f) + 2, y, true); y += 22; });
      return t >= gonder + 0.25;
    };
    if (!soru(V.soru1, "n", 7.6, 8.0)) return;
    y += 6;
    if (!soru(V.soru2, "y", 9.2, 9.6)) return;
    y += 6;
    V.son.forEach((s, n) => satir(s, n ? "#c9ccd1" : "#8fd18a"));
    yaz(istem, 18, y + 6, f, "#7fb0e0"); imlec(18 + en(istem, f), y + 6, true);
  });

  // 2) editor: dosyayi gezginden ac
  pencere(12.55, 16.0, 140, 92, 728, 420, "Editor", "#1b1e24", (w, h) => {
    c.fillStyle = "#15171c"; c.fillRect(0, 38, 190, h - 48);
    yaz("EXPLORER", 16, 62, `11px ${UI}`, "#6b7280"); yaz("v  .cursor", 16, 88, `13px ${UI}`, "#c9ccd1");
    const acik = t > 13.6, uz = ustunde(140, 92 + 98, 190, 24);
    if (acik || uz) kutu(8, 98, 174, 24, acik ? "#2b3240" : "#20242d", 4);
    yaz("{ }  mcp.json", 34, 115, `13px ${M}`, "#e8c07a");
    if (!acik) return yaz("Select a file to open", (w + 190) / 2, h / 2 + 10, `15px ${UI}`, "#565d68", "center");
    kutu(190, 38, 110, 30, "#23272f", 0); yaz("mcp.json", 204, 58, `12px ${UI}`, "#d4d8de");
    V.config.forEach((s, n) => { yaz(String(n + 1), 224, 98 + n * 27, `14px ${M}`, "#565d68", "right"); yaz(s, 244, 98 + n * 27, `16px ${M}`, /rea-plus/.test(s) ? "#e8a06a" : "#d4d8de"); });
  });

  // 3) yapay zeka istemcisi
  pencere(17.0, null, 180, 34, 760, 494, "Your AI client", PAPER, (w) => {
    const soru = "Is C:\\Users\\you\\Desktop\\notepad.exe safe to open?";
    const gitti = t > 21.0;
    // MCP sunucusu baglanir
    const bagli = t > 18.0;
    c.beginPath(); c.arc(34, 58, 5, 0, 7); c.fillStyle = bagli ? "#3f8f4f" : "#d9a26b"; c.fill();
    yaz(bagli ? "rea-plus connected" : "connecting to rea-plus…", 46, 63, `13px ${UI}`, GRI);
    if (!gitti) yaz("What are we looking at today?", w / 2, 230, `28px Georgia, serif`, GRI, "center");
    else {
      const g = en(soru, `15px ${UI}`) + 36; kutu(w - g - 24, 76, g, 38, INK, 14); yaz(soru, w - g - 6, 100, `15px ${UI}`, PAPER);
    }
    const cagri = (y, ad, sonuc, calisiyor, bitti) => {
      kutu(24, y, w - 48, 44, "#faf7f0", 9, "#d8d0bf");
      if (!bitti && calisiyor) { c.beginPath(); c.arc(46, y + 22, 8, t * 9, t * 9 + 4.2); c.strokeStyle = RUST; c.lineWidth = 2.5; c.stroke(); }
      else yaz("✓", 39, y + 28, `bold 17px ${UI}`, "#3f8f4f");
      yaz(ad, 66, y + 27, `13px ${M}`, INK);
      if (bitti) yaz(sonuc, w - 40, y + 27, `13px ${UI}`, GRI, "right");
    };
    // arac izni
    if (t > 21.4 && t < 22.25) {
      kutu(24, 130, w - 48, 112, "#faf7f0", 12, RUST);
      yaz("Allow this tool to run?", 44, 162, `15px ${UI}`, INK); yaz("rea-plus · reaplus_autopilot  (read-only)", 44, 186, `13px ${M}`, GRI);
      const uz = ustunde(180 + 44, 34 + 200, 196, 30);
      kutu(44, 200, 196, 30, uz ? "#8f350b" : RUST, 7); yaz("Always allow rea-plus", 142, 220, `13px ${UI}`, "#fff", "center");
      kutu(252, 200, 80, 30, "#fff", 7, "#d8d0bf"); yaz("Deny", 292, 220, `13px ${UI}`, INK, "center");
    }
    if (t >= 22.25) cagri(130, "reaplus_autopilot", V.arac1, true, t > 23.1);
    if (t >= 23.5) cagri(182, "reaplus_authenticode_verify", V.arac2, true, t > 24.3);
    // yanit kelime kelime akar
    if (t > 24.7) {
      const kelime = V.yanit.split(" ").slice(0, Math.floor((t - 24.7) * 13) + 1);
      let satirM = "", y = 262;
      for (const x of kelime) { if (en(`${satirM} ${x}`, `17px ${UI}`) > w - 64) { yaz(satirM, 28, y, `17px ${UI}`, INK); y += 28; satirM = x; } else satirM = satirM ? `${satirM} ${x}` : x; }
      yaz(satirM, 28, y, `17px ${UI}`, INK);
    }
    kutu(24, 426, w - 48, 46, "#fff", 23, t > 18.4 && !gitti ? RUST : "#d8d0bf");
    const g = gitti ? "" : tuslar(soru, 18.6, 20.7);
    if (g) yaz(g, 46, 455, `16px ${UI}`, INK); else yaz("Message", 52, 455, `16px ${UI}`, "#b5ad9e");
    if (t > 18.4 && !gitti) imlec(46 + (g ? en(g, `16px ${UI}`) + 2 : 0), 454, false, t > 18.6 && t < 20.7);
    c.beginPath(); c.arc(w - 48, 449, 16, 0, 7); c.fillStyle = g ? RUST : "#d8d0bf"; c.fill(); yaz("↑", w - 48, 456, `bold 18px ${UI}`, "#fff", "center");
  });

  // altyazi
  const yazilar = [[0, "Set up ReaPlus on your PC"], [2.0, "1 · Run the setup and answer two questions"], [12.0, "2 · That is the whole configuration"], [16.4, "3 · Open your AI client and ask"], [24.7, "Tool results are real; the reply text is an example"]];
  const [bas, alt] = yazilar.filter(([a]) => t >= a).at(-1);
  c.save(); c.globalAlpha = k(bas, bas + 0.25); const gen = en(alt, `17px ${UI}`) + 44; kutu(560 - gen / 2, 540, gen, 34, "rgba(242,237,227,0.96)", 17); yaz(alt, 560, 563, `17px ${UI}`, INK, "center"); c.restore();

  // fare
  for (const tik of TIK) if (t > tik && t < tik + 0.25) { c.beginPath(); c.arc(fx, fy, 4 + (t - tik) * 60, 0, 7); c.strokeStyle = `rgba(217,162,107,${1 - (t - tik) / 0.25})`; c.lineWidth = 2; c.stroke(); }
  const basili = TIK.some((a) => t > a - 0.03 && t < a + 0.1) ? 0.9 : 1;
  c.save(); c.translate(fx, fy); c.scale(basili, basili);
  c.beginPath(); [[0, 0], [0, 19], [5, 15], [8, 22], [11, 21], [8, 14], [14, 14]].forEach(([x, y], n) => (n ? c.lineTo(x, y) : c.moveTo(x, y))); c.closePath(); c.fillStyle = "#fff"; c.fill(); c.strokeStyle = "#000"; c.lineWidth = 1.2; c.stroke(); c.restore();
}

await cek({ ad: "reaplus-setup", sahne, veri, W: 1120, H: 630, SURE: 31, FPS: 20, onizleme: [4.0, 9.4, 14.5, 21.9, 24.0, 30.5] });
rmSync(dir, { recursive: true, force: true });
