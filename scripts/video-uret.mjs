#!/usr/bin/env node
// README videosu: node scripts/video-uret.mjs   (Windows; once npm run build; ffmpeg ve Edge gerekir)
// Ekrandaki butun sayilar, notepad.exe'nin bir kopyasi uzerinde araclar calistirilarak alinir.
// Ekran karti kullanilmaz: Edge --disable-gpu ile cizer, ffmpeg islemcide kodlar.
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as bekle } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const edge = process.env.EDGE_BIN ?? "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
const W = 960, H = 540, FPS = 15, SURE = 17;
const dir = mkdtempSync(join(tmpdir(), "rea-video-"));

// --- gercek olcumler
const hedef = join(dir, "notepad.exe");
copyFileSync(`${process.env.SystemRoot}/System32/notepad.exe`, hedef);
process.env.REA_WORKSPACE_ROOT = dir;
const { mcpBaglan } = await import("../tests/helpers/mcp.mjs");
const mcp = await mcpBaglan();
const cagir = async (ad) => {
  const r = await mcp.cagir(ad, { path: hedef });
  if (r.isError) throw new Error(`${ad}: ${r.metin.slice(0, 300)}`);
  return r.govde;
};
await cagir("reaplus_autopilot"); // isinma: sure olcumu modul yuklemesini saymasin
const oto = await cagir("reaplus_autopilot");
const sert = (await cagir("reaplus_binary_hardening")).details;
const entropi = (await cagir("reaplus_byte_entropy")).details;
const imza = await cagir("reaplus_authenticode_verify");
const dizge = (await cagir("reaplus_file_strings")).details;
const gadget = (await cagir("reaplus_binary_gadgets")).details;
const fonk = await cagir("reaplus_pe_functions");
const yetenek = (await cagir("reaplus_capability_matrix")).details;
await mcp.kapat();

const ham = readFileSync(hedef);
const veri = {
  boyut: ham.length,
  bayt: [...ham.subarray(4096, 4096 + 640)].map((b) => b.toString(16).toUpperCase().padStart(2, "0")),
  arac: oto.details.executed_tools.length,
  ms: Number(/in (\d+)ms/.exec(oto.summary)?.[1]),
  risk: oto.details.risk,
  bolumler: entropi.sections.map((s) => ({ ad: s.name, boyut: s.size, e: s.entropy })),
  kartlar: [
    [`${sert.score}/100`, "hardening grade " + sert.grade, ["ASLR", "nx", "cfg"].filter((k) => sert.mitigations[k.toLowerCase()]).map((k) => k.toUpperCase()).join(" · ")],
    [imza.gecerli ? "Valid" : String(imza.status), `${imza.signature_type.toLowerCase()} signature`, /O=([^,]+)/.exec(imza.signer.subject)?.[1] ?? ""],
    [String(fonk.toplam ?? fonk.n ?? fonk.fonksiyonlar.length), "functions found", "from unwind data"],
    [dizge.total.toLocaleString("en-US"), "strings", "with indicators tagged"],
    [String(gadget.n), "ROP gadgets", gadget.arch],
    [String(yetenek.signals_observed.apis_indexed), "imported APIs", "mapped to ATT&CK"],
  ],
};
if (!veri.ms && veri.ms !== 0) throw new Error("sure okunamadi: " + oto.summary);
console.log(JSON.stringify({ ...veri, bayt: veri.bayt.length }));

// --- sahne (sayfada calisir; t saniye)
function sahne(V, t) {
  const c = document.querySelector("canvas").getContext("2d");
  const PAPER = "#f2ede3", INK = "#1d1a16", RUST = "#b4430e", SOLUK = "#8a8173", CIZGI = "#d8d0bf", KART = "#faf7f0";
  const S = "Georgia, serif", M = "Consolas, monospace";
  const k = (a, b) => { const x = Math.min(1, Math.max(0, (t - a) / (b - a))); return 1 - (1 - x) ** 3; };
  const yaz = (m, x, y, font, renk = INK, hiza = "center", alfa = 1) => { c.globalAlpha = alfa; c.font = font; c.fillStyle = renk; c.textAlign = hiza; c.fillText(m, x, y); c.globalAlpha = 1; };
  const kutu = (x, y, w, h, dolgu, kenar, r = 8) => { c.beginPath(); c.roundRect(x, y, w, h, r); c.fillStyle = dolgu; c.fill(); if (kenar) { c.strokeStyle = kenar; c.lineWidth = 1.5; c.stroke(); } };
  c.fillStyle = PAPER; c.fillRect(0, 0, 960, 540);

  if (t < 7.2) {
    // 1-2: ham baytlar, tarama, bolum haritasi
    const cik = 1 - k(6.8, 7.2);
    const tara = k(2.6, 5.0);
    const satirY = (s) => 108 + s * 19;
    V.bayt.forEach((b, i) => {
      const sutun = i % 32, s = Math.floor(i / 32);
      if (s >= 16) return;
      const gor = k(i * 0.0017, i * 0.0017 + 0.25);
      const y = satirY(s), gecti = t > 2.6 && y < 100 + tara * 310;
      yaz(b, 64 + sutun * 26.8 + (sutun >= 16 ? 8 : 0), y, `14px ${M}`, gecti ? ((i * 7919) % 13 === 0 ? RUST : INK) : SOLUK, "center", gor * cik * (1 - k(4.9, 5.2)));
    });
    yaz("What is inside this file?", 480, 52, `34px ${S}`, INK, "center", cik * (1 - k(2.3, 2.6)));
    yaz(`notepad.exe  ·  ${V.boyut.toLocaleString("en-US")} bytes`, 480, 80, `15px ${M}`, SOLUK, "center", cik * (1 - k(2.3, 2.6)));
    if (t > 2.4) {
      const komut = '> reaplus_autopilot  notepad.exe';
      yaz(komut.slice(0, Math.floor(k(2.4, 3.2) * komut.length)), 64, 62, `24px ${M}`, INK, "left", cik);
    }
    if (t > 2.6 && t < 5.1) { c.fillStyle = RUST; c.globalAlpha = 0.85; c.fillRect(40, 100 + tara * 310, 880, 2); c.globalAlpha = 0.08; c.fillRect(40, 100 + tara * 310 - 34, 880, 34); c.globalAlpha = 1; }
    if (t > 5.0) {
      const a = k(5.0, 5.5) * cik;
      yaz(`${V.arac} offline tools. One call. ${(Math.max(V.ms, 1) / 1000).toFixed(2)} s.`, 480, 200, `34px ${S}`, INK, "center", a);
      const top = V.bolumler.reduce((n, b) => n + Math.sqrt(b.boyut), 0);
      let x = 64;
      V.bolumler.forEach((b, i) => {
        const w = (Math.sqrt(b.boyut) / top) * 832, g = k(5.2 + i * 0.09, 5.8 + i * 0.09), h = 24 + b.e * 17;
        c.globalAlpha = a; kutu(x + 2, 420 - h * g, w - 4, h * g, b.e > 6.2 ? RUST : INK, null, 3); c.globalAlpha = 1;
        yaz(b.ad, x + w / 2, 442, `12px ${M}`, SOLUK, "center", a);
        yaz(b.e.toFixed(1), x + w / 2, 412 - h * g, `12px ${M}`, SOLUK, "center", a * g);
        x += w;
      });
      yaz("section entropy", 64, 474, `italic 14px ${S}`, SOLUK, "left", a);
    }
  } else if (t < 10.9) {
    // 3: bulgular
    const cik = 1 - k(10.5, 10.9);
    yaz("Then ask for anything deeper.", 480, 72, `34px ${S}`, INK, "center", k(7.2, 7.6) * cik);
    V.kartlar.forEach(([buyuk, ust, alt], i) => {
      const g = k(7.5 + i * 0.22, 8.1 + i * 0.22), x = 52 + (i % 3) * 292, y = 116 + Math.floor(i / 3) * 178 + (1 - g) * 26;
      c.globalAlpha = g * cik; kutu(x, y, 272, 156, KART, CIZGI); c.fillStyle = RUST; c.fillRect(x + 20, y, 44, 3); c.globalAlpha = 1;
      yaz(ust, x + 20, y + 34, `16px ${S}`, SOLUK, "left", g * cik);
      yaz(buyuk, x + 20, y + 98, `52px ${S}`, INK, "left", g * cik);
      yaz(alt, x + 20, y + 132, `13px ${M}`, SOLUK, "left", g * cik);
    });
    yaz(`risk ${V.risk.score}/100 · ${V.risk.level}  —  the file was never executed`, 480, 504, `16px ${S}`, RUST, "center", k(9.2, 9.6) * cik);
  } else if (t < 13.8) {
    // 4: 328 arac
    const cik = 1 - k(13.4, 13.8);
    const n = 328, sutun = 41;
    for (let i = 0; i < n; i++) {
      const x = 80 + (i % sutun) * 20, y = 190 + Math.floor(i / sutun) * 24;
      const d = Math.hypot(x - 480, y - 274) / 460;
      const ilk = [138, 139, 140, 141, 179, 180, 181, 182].includes(i);
      const acik = ilk ? 1 : k(11.8 + d * 0.9, 12.1 + d * 0.9);
      c.globalAlpha = k(10.9, 11.3) * cik; kutu(x - 6, y - 6, 12, 12, acik > 0.5 ? (ilk ? RUST : INK) : CIZGI, null, 3); c.globalAlpha = 1;
    }
    const sayi = Math.round(8 + 320 * k(11.8, 13.0));
    yaz(`${sayi} tools`, 480, 100, `64px ${S}`, INK, "center", k(10.9, 11.3) * cik);
    yaz(t < 11.8 ? "your agent starts with 8" : "the rest wake up when it needs them", 480, 140, `18px ${S}`, SOLUK, "center", cik);
    yaz("binaries · live debugging · mobile · firmware · network · forensics", 480, 448, `16px ${M}`, RUST, "center", k(12.6, 13.0) * cik);
  } else {
    // 5: imza
    const ad = "ReaPlus";
    [...ad].forEach((h, i) => {
      const g = k(13.8 + i * 0.09, 14.4 + i * 0.09), x = 264 + i * 72, renk = i >= 3 ? RUST : INK;
      yaz(h.charCodeAt(0).toString(16).toUpperCase(), x, 118 - (1 - g) * 60, `16px ${M}`, SOLUK, "center", g);
      c.globalAlpha = g; c.fillStyle = CIZGI; c.fillRect(x, 130, 1.5, 26 * g); c.globalAlpha = 1;
      yaz(h, x, 250 + (1 - g) * 30, `100px ${S}`, renk, "center", g);
    });
    yaz("Give your AI agent a reverse engineering lab.", 480, 312, `24px ${S}`, INK, "center", k(14.6, 15.0));
    const a = k(15.0, 15.4);
    c.globalAlpha = a; kutu(330, 352, 300, 56, INK, null); c.globalAlpha = 1;
    yaz("npx -y rea-plus", 480, 388, `22px ${M}`, PAPER, "center", a);
    yaz("★  Star it on GitHub if it earns it", 480, 462, `20px ${S}`, RUST, "center", k(15.5, 15.9));
  }
}

// --- kare kare cizim (CDP)
const sayfa = join(dir, "sahne.html");
writeFileSync(sayfa, `<!DOCTYPE html><meta charset="utf-8"><body style="margin:0"><canvas width="${W}" height="${H}"></canvas><script>window.ciz=(t)=>(${sahne})(${JSON.stringify(veri)},t)</script>`);
const profil = join(dir, "profil");
const tarayici = spawn(edge, ["--headless=new", "--disable-gpu", "--remote-debugging-port=0", `--user-data-dir=${profil}`, `--window-size=${W},${H}`, pathToFileURL(sayfa).href], { stdio: "ignore" });
try {
  let port;
  for (let i = 0; i < 100 && !port; i++) { await bekle(200); try { port = readFileSync(join(profil, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch { /* henuz yazilmadi */ } }
  let hedefSayfa;
  for (let i = 0; i < 50 && !hedefSayfa; i++) { await bekle(200); hedefSayfa = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((s) => s.type === "page" && s.url.endsWith("sahne.html")); }
  const ws = new WebSocket(hedefSayfa.webSocketDebuggerUrl);
  await new Promise((coz, red) => { ws.onopen = coz; ws.onerror = red; });
  const bekleyen = new Map();
  let no = 0;
  ws.onmessage = (e) => { const m = JSON.parse(e.data); bekleyen.get(m.id)?.(m); bekleyen.delete(m.id); };
  const gonder = (method, params) => new Promise((coz, red) => { bekleyen.set(++no, (m) => (m.error ? red(new Error(m.error.message)) : coz(m.result))); ws.send(JSON.stringify({ id: no, method, params })); });
  await gonder("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1, mobile: false });
  await bekle(500);
  for (let i = 0; i < FPS * SURE; i++) {
    const r = await gonder("Runtime.evaluate", { expression: `ciz(${i / FPS}); document.querySelector("canvas").toDataURL("image/png")`, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? "sahne hatasi");
    writeFileSync(join(dir, `k${String(i).padStart(4, "0")}.png`), Buffer.from(r.result.value.split(",")[1], "base64"));
  }
  ws.close();
} finally {
  tarayici.kill();
}

const giris = ["-v", "error", "-y", "-framerate", String(FPS), "-i", join(dir, "k%04d.png")];
const gif = resolve("docs/assets/reaplus-demo.gif");
execFileSync("ffmpeg", [...giris, "-vf", "split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", gif]);
execFileSync("ffmpeg", [...giris, "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20", "-movflags", "+faststart", resolve("docs/assets/reaplus-demo.mp4")]);
for (const t of [1.8, 4.2, 6.4, 9.8, 13.0, 16.5]) copyFileSync(join(dir, `k${String(Math.round(t * FPS)).padStart(4, "0")}.png`), join(tmpdir(), `rea-video-onizleme-${String(t).replace(".", "_")}.png`));
try { rmSync(dir, { recursive: true, force: true }); } catch { /* Edge profili henuz kilitli olabilir */ }
console.log(gif);
