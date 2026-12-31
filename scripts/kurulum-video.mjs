#!/usr/bin/env node
// Kurulum videosu: node scripts/kurulum-video.mjs   (Windows; once npm run build)
// Masaustu cizimdir; terminaldeki komut ciktilari, config dosyasi ve arac sonucu gercek calistirmadan alinir.
// Kurulum sahte bir ev klasorunde kosar, kullanicinin ayarlarina dokunmaz.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { cek } from "./video-cekirdek.mjs";

const dir = mkdtempSync(join(tmpdir(), "rea-kurulum-"));
const ev = join(dir, "ev");
for (const d of [".cursor", ".vscode", ".codex", ".claude"]) mkdirSync(join(ev, d), { recursive: true });
const env = { ...process.env, REA_PLUS_SETUP_HOME: ev, REA_PLUS_SETUP_NO_REGISTRY: "1" };
const cli = (...args) => execFileSync(process.execPath, [resolve("dist/cli/index.js"), ...args], { env, encoding: "utf8" })
  .replaceAll(ev, "C:\\Users\\you").trimEnd().split(/\r?\n/);
const liste = cli("setup", "--list");
const yazildi = cli("setup", "--client", "cursor", "--yes");
const config = readFileSync(join(ev, ".cursor", "mcp.json"), "utf8").trimEnd().split(/\r?\n/);

const hedef = join(dir, "notepad.exe");
copyFileSync(`${process.env.SystemRoot}/System32/notepad.exe`, hedef);
process.env.REA_WORKSPACE_ROOT = dir;
const { mcpBaglan } = await import("../tests/helpers/mcp.mjs");
const mcp = await mcpBaglan();
await mcp.cagir("reaplus_autopilot", { path: hedef });
const oto = (await mcp.cagir("reaplus_autopilot", { path: hedef })).govde;
const sert = (await mcp.cagir("reaplus_binary_hardening", { path: hedef })).govde.details;
await mcp.kapat();
const veri = {
  liste, yazildi, config,
  sonuc: [
    `${oto.details.executed_tools.length} offline tools in ${(Number(/in (\d+)ms/.exec(oto.summary)?.[1]) / 1000).toFixed(2)} s`,
    `hardening ${sert.score}/100 (${sert.grade})`,
    `risk ${oto.details.risk.score}/100 (${oto.details.risk.level})`,
  ],
};
console.log(veri);

// --- sahne (sayfada calisir; t saniye)
function sahne(V, t) {
  const c = document.querySelector("canvas").getContext("2d");
  const UI = "'Segoe UI', sans-serif", M = "'Cascadia Mono', Consolas, monospace", RUST = "#b4430e", INK = "#1d1a16", PAPER = "#f2ede3";
  const k = (a, b) => { const x = Math.min(1, Math.max(0, (t - a) / (b - a))); return x < 0.5 ? 4 * x ** 3 : 1 - (-2 * x + 2) ** 3 / 2; };
  const yaz = (m, x, y, font, renk, hiza = "left") => { c.font = font; c.fillStyle = renk; c.textAlign = hiza; c.textBaseline = "alphabetic"; c.fillText(m, x, y); };
  const kutu = (x, y, w, h, dolgu, r = 8, kenar) => { c.beginPath(); c.roundRect(x, y, w, h, r); c.fillStyle = dolgu; c.fill(); if (kenar) { c.strokeStyle = kenar; c.lineWidth = 1; c.stroke(); } };
  const yazim = (m, a, b) => m.slice(0, Math.floor(Math.min(1, Math.max(0, (t - a) / (b - a))) * m.length));

  // duvar kagidi
  c.fillStyle = "#2c3a47"; c.fillRect(0, 0, 1120, 630);
  const tepe = (renk, y, g, faz) => { c.beginPath(); c.moveTo(0, 630); for (let x = 0; x <= 1120; x += 20) c.lineTo(x, y + Math.sin(x / g + faz) * 34 + Math.sin(x / 57 + faz * 2) * 7); c.lineTo(1120, 630); c.fillStyle = renk; c.fill(); };
  c.beginPath(); c.arc(900, 130, 46, 0, 7); c.fillStyle = "#d9a26b"; c.fill();
  tepe("#3d4d5a", 360, 150, 1); tepe("#34414b", 430, 110, 3); tepe("#232c34", 505, 180, 5);
  // masaustu simgeleri
  [["notepad.exe", PAPER], ["samples", "#d9a26b"]].forEach(([ad, renk], i) => { kutu(30, 24 + i * 92, 44, 50, renk, 6); c.fillStyle = "#8a8173"; if (!i) for (let s = 0; s < 4; s++) c.fillRect(38, 38 + s * 8, 28, 2); yaz(ad, 52, 92 + i * 92, `12px ${UI}`, "#fff", "center"); });
  // gorev cubugu
  c.fillStyle = "rgba(22,24,28,0.94)"; c.fillRect(0, 582, 1120, 48);
  const simge = (x, tur, acik) => {
    if (acik) { kutu(x - 6, 586, 44, 40, "rgba(255,255,255,0.10)", 6); kutu(x + 8, 621, 16, 3, "#d9a26b", 2); }
    kutu(x, 590, 32, 32, tur === "term" ? "#101215" : tur === "edit" ? "#3a6ea5" : tur === "ai" ? RUST : "#4a5058", 7);
    if (tur === "term") yaz(">_", x + 16, 611, `bold 13px ${M}`, "#fff", "center");
    if (tur === "edit") yaz("{ }", x + 16, 611, `bold 12px ${M}`, "#fff", "center");
    if (tur === "ai") yaz("AI", x + 16, 611, `bold 13px ${UI}`, "#fff", "center");
    if (tur === "ana") for (let i = 0; i < 4; i++) c.fillStyle = "#cfd3d8", c.fillRect(x + 8 + (i % 2) * 9, 598 + Math.floor(i / 2) * 9, 7, 7);
  };
  simge(468, "ana"); simge(516, "term", t > 1.2 && t < 11.2); simge(564, "edit", t > 11.2 && t < 14.6); simge(612, "ai", t > 14.6);
  yaz("10:24", 1096, 604, `12px ${UI}`, "#fff", "right"); yaz("31.12.2026", 1096, 620, `12px ${UI}`, "#fff", "right");

  // pencere: a-b arasi acilir, z'de kapanir
  const pencere = (a, z, x, y, w, h, baslik, govde, ic) => {
    const g = k(a, a + 0.45) * (1 - (z ? k(z, z + 0.35) : 0));
    if (g <= 0.01) return;
    c.save(); c.globalAlpha = g; const o = 0.92 + 0.08 * g; c.translate(x + w / 2, y + h / 2 + (1 - g) * 90); c.scale(o, o); c.translate(-w / 2, -h / 2);
    c.shadowColor = "rgba(0,0,0,0.45)"; c.shadowBlur = 30; c.shadowOffsetY = 12; kutu(0, 0, w, h, govde, 10); c.shadowColor = "transparent";
    const koyu = govde !== PAPER;
    yaz(baslik, 16, 24, `13px ${UI}`, koyu ? "#c9ccd1" : INK);
    c.strokeStyle = koyu ? "#c9ccd1" : INK; c.lineWidth = 1.2; c.beginPath(); c.moveTo(w - 104, 19); c.lineTo(w - 92, 19); c.rect(w - 66, 13, 11, 11); c.moveTo(w - 29, 13); c.lineTo(w - 18, 24); c.moveTo(w - 18, 13); c.lineTo(w - 29, 24); c.stroke();
    c.fillStyle = koyu ? "#2a2e35" : "#d8d0bf"; c.fillRect(0, 37, w, 1);
    ic(w, h); c.restore();
  };

  // terminal
  pencere(1.2, 11.0, 110, 34, 900, 494, "Terminal", "#101215", () => {
    const istem = "PS C:\\Users\\you> ";
    const komut = (y, metin, a, b) => { c.font = `14px ${M}`; yaz(istem, 18, y, `14px ${M}`, "#7fb0e0"); const x = 18 + c.measureText(istem).width; const g = yazim(metin, a, b); yaz(g, x, y, `14px ${M}`, "#fff"); if (t >= a - 0.3 && t < b + 0.3 && Math.floor(t * 3) % 2 === 0) { c.font = `14px ${M}`; c.fillStyle = "#fff"; c.fillRect(x + c.measureText(g).width + 2, y - 12, 8, 15); } };
    if (t < 7.6) {
      komut(64, "npx -y -p rea-plus rea-plus-cli setup --list", 2.0, 3.6);
      V.liste.forEach((s, i) => { if (t > 4.1 + i * 0.07) yaz(s, 18, 92 + i * 21, `13px ${M}`, s.includes("[*]") ? "#e8a06a" : "#8b929b"); });
    } else {
      komut(64, "npx -y -p rea-plus rea-plus-cli setup --client cursor --yes", 7.8, 9.3);
      V.yazildi.forEach((s, i) => { if (t > 9.8 + i * 0.2) yaz(s, 18, 96 + i * 24, `14px ${M}`, i ? "#c9ccd1" : "#8fd18a"); });
    }
  });

  // config dosyasi
  pencere(11.3, 14.4, 250, 90, 620, 400, "mcp.json  —  C:\\Users\\you\\.cursor", "#1b1e24", () => {
    V.config.forEach((s, i) => {
      if (t < 11.7 + i * 0.07) return;
      yaz(String(i + 1), 34, 72 + i * 27, `14px ${M}`, "#565d68", "right");
      yaz(s, 52, 72 + i * 27, `16px ${M}`, /rea-plus/.test(s) ? "#e8a06a" : "#d4d8de");
    });
  });

  // yapay zeka istemcisi
  pencere(14.7, null, 180, 34, 760, 494, "Your AI client", PAPER, (w) => {
    const soru = "Triage notepad.exe and tell me if it looks safe.";
    const gonderildi = t > 17.4;
    if (gonderildi) { const g = k(17.4, 17.7); c.globalAlpha *= g; kutu(w - 470, 60, 446, 46, INK, 14); yaz(soru, w - 450, 89, `16px ${UI}`, PAPER); c.globalAlpha /= g || 1; }
    else yaz("What are we looking at today?", w / 2, 230, `28px Georgia, serif`, "#8a8173", "center");
    if (t > 18.0) {
      kutu(24, 130, 520, 250, "#faf7f0", 12, "#d8d0bf");
      c.fillStyle = RUST; c.fillRect(44, 130, 44, 3);
      yaz("tool call", 44, 162, `12px ${UI}`, "#8a8173"); yaz("reaplus_autopilot", 44, 188, `19px ${M}`, INK);
      if (t < 18.9) for (let i = 0; i < 3; i++) { c.beginPath(); c.arc(52 + i * 18, 222, 4 + 2 * Math.max(0, Math.sin(t * 9 - i)), 0, 7); c.fillStyle = RUST; c.fill(); }
      V.sonuc.forEach((s, i) => { if (t > 18.9 + i * 0.35) { c.beginPath(); c.arc(52, 233 + i * 46, 5, 0, 7); c.fillStyle = RUST; c.fill(); yaz(s, 70, 241 + i * 46, `24px Georgia, serif`, INK); } });
      if (t > 20.1) yaz("The file was never executed.", 44, 362, `14px ${UI}`, "#8a8173");
    }
    kutu(24, 426, w - 48, 46, "#fff", 23, "#d8d0bf");
    yaz(gonderildi ? "" : yazim(soru, 15.5, 17.1), 46, 455, `16px ${UI}`, INK);
    c.beginPath(); c.arc(w - 48, 449, 16, 0, 7); c.fillStyle = RUST; c.fill(); yaz("↑", w - 48, 456, `bold 18px ${UI}`, "#fff", "center");
  });

  // altyazi
  const yazilar = [[0, "No setup file to edit by hand"], [1.6, "1 · See which AI clients are on this PC   ( [*] = found )"], [7.6, "2 · Add ReaPlus with one command"], [11.3, "3 · That is the whole configuration"], [14.7, "4 · Ask your agent"]];
  const [bas, alt] = yazilar.filter(([a]) => t >= a).at(-1);
  c.save(); c.globalAlpha = k(bas, bas + 0.3); c.font = `17px ${UI}`; const gen = c.measureText(alt).width + 44; kutu(560 - gen / 2, 540, gen, 34, "rgba(242,237,227,0.96)", 17); yaz(alt, 560, 563, `17px ${UI}`, INK, "center"); c.restore();

  // fare
  const yol = [[0, 800, 300], [0.4, 800, 300], [1.1, 532, 606], [1.6, 960, 440], [10.4, 940, 420], [11.1, 580, 606], [12.0, 760, 420], [14.0, 760, 420], [14.6, 628, 606], [15.3, 520, 500], [17.0, 520, 500], [17.35, 892, 483], [18.2, 900, 520], [22, 900, 520]];
  let i = yol.findIndex((p) => p[0] > t); if (i < 1) i = yol.length - 1;
  const [t0, x0, y0] = yol[i - 1], [t1, x1, y1] = yol[i], u = k(t0, t1), fx = x0 + (x1 - x0) * u, fy = y0 + (y1 - y0) * u;
  for (const tik of [1.15, 11.15, 14.65, 17.38]) if (t > tik && t < tik + 0.3) { c.beginPath(); c.arc(fx, fy, (t - tik) * 80, 0, 7); c.strokeStyle = `rgba(255,255,255,${1 - (t - tik) / 0.3})`; c.lineWidth = 2; c.stroke(); }
  c.beginPath(); [[0, 0], [0, 19], [5, 15], [8, 22], [11, 21], [8, 14], [14, 14]].forEach(([x, y], n) => (n ? c.lineTo(fx + x, fy + y) : c.moveTo(fx + x, fy + y))); c.closePath(); c.fillStyle = "#fff"; c.fill(); c.strokeStyle = "#000"; c.lineWidth = 1.2; c.stroke();
}

await cek({ ad: "reaplus-setup", sahne, veri, W: 1120, H: 630, SURE: 22, FPS: 20, onizleme: [0.8, 6.5, 10.4, 13.2, 16.6, 21.5] });
rmSync(dir, { recursive: true, force: true });
