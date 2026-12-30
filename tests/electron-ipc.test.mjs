// electron-ipc.test.mjs: WP-32-C — IPC kanalı statik envanteri (Electron açılmaz).
// Koş: node --test tests/electron-ipc.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_electron_ipc } from "../dist/rea-domains/electron/ElectronIpc.js";

const KAYNAK = [
  "ipcMain.handle('get-user', (e, id) => {});",
  'ipcMain.on("log:event", () => {});',
  "ipcRenderer.invoke(`ns:${'id'}`, 1);",
  "ipcRenderer.send('ns:ready');",
  "contextBridge.exposeInMainWorld('api', { ping: () => ipcRenderer.invoke('api:ping') });",
  "ipcRenderer.send(channelName);",
  "// ipcRenderer.send('yorum-kanali');",
].join("\n");

describe("reaplus_electron_ipc (statik, canlı değil)", () => {
  it("main/renderer/bridge kanallarını offset ile raporlar", () => {
    const r = reaplus_electron_ipc(KAYNAK, "main.js");
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_electron_ipc");
    const c = r.details.channels;
    assert.ok(c.some((x) => x.kind === "main" && x.channel === "get-user"));
    assert.ok(c.some((x) => x.kind === "main" && x.channel === "log:event"));
    assert.ok(c.some((x) => x.kind === "renderer" && x.channel === "ns:ready"));
    assert.ok(c.some((x) => x.kind === "renderer" && x.channel === "api:ping"));
    assert.ok(c.some((x) => x.kind === "bridge" && x.channel === "api"));
    const offset = c.find((x) => x.channel === "get-user").offset;
    assert.equal(offset, KAYNAK.indexOf("ipcMain.handle"));
    assert.equal(r.details.dosya, "main.js");
  });

  it("dinamik/değişken ifadeler unknown, kanal uydurulmaz", () => {
    const r = reaplus_electron_ipc(KAYNAK);
    const json = JSON.stringify(r);
    assert.doesNotMatch(json, /ns:id/);
    assert.doesNotMatch(json, /yorum-kanali/);
    assert.ok(r.details.unknown.some((u) => u.prefix === "ns:" && u.dynamic === true));
    assert.ok(r.details.unknown.some((u) => /channelName/.test(u.ifade ?? "")));
    assert.equal(r.details.counts.unknown >= 2, true);
  });

  it("boş girdi ve yorum-only kaynak kapıdan döner", () => {
    assert.equal(reaplus_electron_ipc("").ok, false);
    const yorum = reaplus_electron_ipc("// ipcMain.on('x');\n/* ipcRenderer.send('y') */");
    assert.equal(yorum.ok, true);
    assert.deepEqual(yorum.details.channels, []);
  });
});
