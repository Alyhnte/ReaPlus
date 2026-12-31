// Sahne fonksiyonunu Edge'de kare kare cizer (CDP), ffmpeg ile GIF ve MP4 yapar.
// Ekran karti kullanilmaz: Edge --disable-gpu ile cizer, ffmpeg islemcide kodlar.
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as bekle } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const edge = process.env.EDGE_BIN ?? "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";

export async function cek({ ad, sahne, veri, W, H, SURE, FPS = 15, onizleme = [] }) {
const dir = mkdtempSync(join(tmpdir(), "rea-kare-"));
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
const gif = resolve(`docs/assets/${ad}.gif`);
execFileSync("ffmpeg", [...giris, "-vf", "split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", gif]);
execFileSync("ffmpeg", [...giris, "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20", "-movflags", "+faststart", resolve(`docs/assets/${ad}.mp4`)]);
for (const t of onizleme) copyFileSync(join(dir, `k${String(Math.round(t * FPS)).padStart(4, "0")}.png`), join(tmpdir(), `${ad}-${String(t).replace(".", "_")}.png`));
try { rmSync(dir, { recursive: true, force: true }); } catch { /* Edge profili henuz kilitli olabilir */ }
console.log(gif);
}
