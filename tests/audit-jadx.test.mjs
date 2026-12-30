// Denetim regresyonları: jadx görünüm/arama araçları MCP üzerinden (outputSchema dahil).
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mcpBaglan } from "./helpers/mcp.mjs";
import { reaplus_android_jni } from "../dist/rea-domains/android/JadxBridge.js";

let dir;
let mcp;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-audit-jadx-"));
  const paket = join(dir, "sources", "com", "ornek");
  mkdirSync(paket, { recursive: true });
  writeFileSync(join(paket, "MainActivity.java"), `package com.ornek;

/* JADX INFO: loaded from: classes.dex { */
public class MainActivity extends Activity {
    public native String nativeHello();
    private static native int nativeAdd(int i, int i2);

    static {
        System.loadLibrary("demo");
    }

    void helper(String s) {
        String a = "}{ ; not code (";
        new Thread(new Runnable() {
            @Override
            public void run() {
                nativeAdd(1, 2);
            }
        }).start();
    }

    public int tek() { return 1; }

    public int tek(int x) {
        return x;
    }

    static class Ic {
        int sayi;
        void icMetot() {
        }
    }
}
`);
  writeFileSync(join(paket, "Activity.java"), "package com.ornek;\npublic class Activity {\n}\n");
  mcp = await mcpBaglan();
});
after(async () => { await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });

describe("jadx denetim regresyonları", () => {
  it("class_view gövdesiz native ve paket-private metotları kaybetmez", async () => {
    const r = await mcp.cagir("reaplus_jadx_class_view", { ciktiDir: dir, sinif: "com.ornek.MainActivity" });
    assert.equal(r.isError, false, r.metin);
    const adlar = r.govde.details.metodlar.map((m) => m.ad);
    for (const ad of ["nativeHello", "nativeAdd", "helper", "run", "tek", "icMetot"]) assert.ok(adlar.includes(ad), `eksik: ${ad} (${adlar})`);
    assert.ok(!adlar.includes("loadLibrary") && !adlar.includes("start"));
  });
  it("method_view gövdeli metodu şema hatasız döndürür", async () => {
    const r = await mcp.cagir("reaplus_jadx_method_view", { ciktiDir: dir, sinif: "MainActivity", yontem: "helper" });
    assert.equal(r.isError, false, r.metin);
    assert.ok(r.govde.details.body.some((s) => s.metin.includes("nativeAdd(1, 2)")));
    const tek = await mcp.cagir("reaplus_jadx_method_view", { ciktiDir: dir, sinif: "MainActivity", yontem: "tek(int" });
    assert.deepEqual(tek.govde.details.body.map((s) => s.metin), ["return x;"]);
  });
  it("methods paket-private metotları sayfalı verir", async () => {
    const r = await mcp.cagir("reaplus_jadx_methods", { dir, limit: 2 });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde.methodlar.length, 2);
    assert.equal(r.govde.truncated, true);
    assert.equal(r.govde.next_offset, 2);
    const hepsi = await mcp.cagir("reaplus_jadx_methods", { dir });
    assert.ok(hepsi.govde.methodlar.some((m) => m.method.startsWith("void helper(")));
  });
  it("read tam ad eşleştirir ve offset okur", async () => {
    const r = await mcp.cagir("reaplus_jadx_read", { dir, sinif: "Activity" });
    assert.equal(r.isError, false, r.metin);
    assert.ok(r.govde.dosya.endsWith("Activity.java") && !r.govde.dosya.endsWith("MainActivity.java"));
    const p = await mcp.cagir("reaplus_jadx_read", { dir, sinif: "com.ornek.MainActivity", offset: 4, limit: 1 });
    assert.match(p.govde.satirlar[0], /nativeHello/);
    assert.equal(p.govde.next_offset, 5);
  });
  it("xrefs toplam ve kesilme bildirir", async () => {
    const r = await mcp.cagir("reaplus_jadx_xrefs", { dir, terim: "native", limit: 1 });
    assert.equal(r.isError, false, r.metin);
    assert.ok(r.govde.toplam >= 3);
    assert.equal(r.govde.truncated, true);
  });
  it("android_jni C++ iki argümanlı RegisterNatives bağlar", () => {
    const r = reaplus_android_jni(`static const JNINativeMethod gMethods[] = { {"a", "()V", (void*)a} };
void f(JNIEnv* env, jclass c) { env->RegisterNatives(c, gMethods, 1); }`);
    assert.equal(r.ok, true);
    assert.equal(typeof r.details.natives[0].call_offset, "number");
  });
});
