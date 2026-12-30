// android-views.test.mjs: WP-32-D — mevcut decompile çıktısı üzerinde sınıf/metod görünümleri.
// Koş: node --test tests/android-views.test.mjs
// Gerçek jadx KOŞULMAZ; sahte .java çıktısı kullanılır.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_jadx_class_view, reaplus_jadx_method_view } from "../dist/rea-domains/android/JadxBridge.js";

const JAVA = [
  "package com.ornek;",
  "public class Ornek extends Base implements Runnable {",
  '    private static final String TAG = "Ornek";',
  "    public int count;",
  "    public String isim;",
  "    public void basla(int x) {",
  "        int y = x + 1;",
  "        System.out.println(y);",
  "    }",
  "    private boolean hazir() {",
  "        return true;",
  "    }",
  "}",
].join("\n");

let DIR;
before(() => {
  DIR = mkdtempSync(join(tmpdir(), "rea-android-views-"));
  mkdirSync(join(DIR, "sources", "com", "ornek"), { recursive: true });
  writeFileSync(join(DIR, "sources", "com", "ornek", "Ornek.java"), JAVA);
});
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

describe("reaplus_jadx_class_view (mevcut çıktı, jadx yok)", () => {
  it("alanlar ve metod imzaları toplam sayılarla gelir", () => {
    const r = reaplus_jadx_class_view(DIR, "Ornek");
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_jadx_class_view");
    assert.equal(r.details.sinif, "Ornek");
    assert.ok(r.details.fields.some((f) => f.metin.includes("count")));
    assert.equal(r.details.methods.length, 2);
    assert.ok(r.details.methods.some((m) => m.ad === "basla" && m.imza.includes("int x")));
    assert.equal(r.details.fields_page.total, r.details.fields.length);
    assert.equal(r.details.methods_page.total, 2);
  });

  it("sayfalama offset/limit ve next_offset taşır", () => {
    const r = reaplus_jadx_class_view(DIR, "Ornek", { offset: 0, limit: 1 });
    assert.equal(r.details.fields_page.items.length, 1);
    assert.equal(r.details.methods_page.items.length, 1);
    assert.equal(r.details.fields_page.next_offset, 1);
    assert.equal(r.details.methods_page.next_offset, 1);
  });

  it("çıktı dizini/sınıf yoksa capability_unsupported", () => {
    assert.equal(reaplus_jadx_class_view(join(tmpdir(), "rea-yok-views-12345"), "Ornek").ok, false);
    assert.equal(reaplus_jadx_class_view(DIR, "YokSinif").ok, false);
  });
});

describe("reaplus_jadx_method_view (gövde penceresi)", () => {
  it("metod gövdesini satır numaralarıyla döner", () => {
    const r = reaplus_jadx_method_view(DIR, "Ornek", "basla");
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_jadx_method_view");
    assert.match(r.details.imza, /basla\(int x\)/);
    assert.deepEqual(r.details.body.map((l) => l.metin), ["int y = x + 1;", "System.out.println(y);"]);
    assert.deepEqual(r.details.body.map((l) => l.no), [7, 8]);
  });

  it("limit ile pencere sınırlanır, bulunamayan metod kapıdır", () => {
    const r = reaplus_jadx_method_view(DIR, "Ornek", "basla", { offset: 0, limit: 1 });
    assert.equal(r.details.page.items.length, 1);
    assert.equal(r.details.page.total, 2);
    assert.equal(r.details.page.next_offset, 1);
    assert.equal(reaplus_jadx_method_view(DIR, "Ornek", "yokMetod").ok, false);
  });
});
