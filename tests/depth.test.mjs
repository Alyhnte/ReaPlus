// depth.test.mjs: fs günlüğü + browser derinliği + js derinliği (gerçek fs/chromium, sahte dosyalar).
// Koş: npm run build sonrası `node --test tests/depth.test.mjs` (tsc emit şart).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_fs_diff, reaplus_fs_snapshot } from "../dist/rea-domains/process/FsJournal.js";
import { reaplus_console_yakala, reaplus_storage_dump } from "../dist/rea-domains/browser/BrowserDepth.js";
import { chromium } from "playwright";

// Chromium indirilmiş mi? Yoksa browser testleri kapı beklentisine düşer
// (CI'da playwright browser'ları ayrıca indirilmez).
// Ürün headless shell ile açar; kapı da aynı yoldan yoklar (executablePath tam build'e bakar, yanıltır).
const tarayiciVar = await (async () => { try { const b = await chromium.launch({ headless: true }); await b.close(); return true; } catch { return false; } })();
import { reaplus_js_export_shape, reaplus_js_require } from "../dist/rea-domains/javascript/JsDepth.js";

// Taze tmp dizini üretir (repo kirlenmez).
function tazeKlasör(one) {
  return mkdtempSync(join(tmpdir(), `rea-depth-${one}-`));
}

// data: URL üretir (ağ yok, offline chromium).
function dataUrl(html) {
  return "data:text/html," + encodeURIComponent(html);
}

// FS sahnesi: kök dosya + alt dizin dosyası.
function fsSahnesi() {
  const dir = tazeKlasör("fs");
  writeFileSync(join(dir, "a.txt"), "abc");
  mkdirSync(join(dir, "alt"));
  writeFileSync(join(dir, "alt", "b.js"), "console.log(1);");
  return dir;
}

// JS sahnesi: require+import kullanan giriş, bağımsız lib, boş modül.
function jsSahnesi() {
  const dir = tazeKlasör("js");
  writeFileSync(join(dir, "index.js"), "const lib = require('./lib');\nimport fs from 'node:fs';\nconsole.log(lib, fs);\n");
  writeFileSync(join(dir, "lib.js"), "module.exports = 1;\n");
  writeFileSync(join(dir, "bos.js"), "// yalniz yorum\nconst x = 1;\n");
  return dir;
}

// Export sahnesi: fonksiyon + ok-fonksiyon + sınıf + default.
function exportSahnesi() {
  const dir = tazeKlasör("exp");
  writeFileSync(join(dir, "ornek.js"), "function topla(a, b) { return a + b; }\nconst ikiKat = (x) => x * 2;\nclass Kutu {}\nexport default topla;\n");
  return dir;
}

// Çözümleme sahnesi: tüm spek sınıfları + sahte node_modules/lodash (main'li).
function cozumSahnesi() {
  const dir = tazeKlasör("cozum");
  writeFileSync(
    join(dir, "main.js"),
    'const util = require("./lib/util");\n' +
      'const yok = require("./yok");\n' +
      'const yok2 = require("./yok2");\n' +
      'const path = require("node:path");\n' +
      'const lodash = require("lodash");\n' +
      'const scoped = require("@sc/k");\n' +
      'import "https://cdn.ornek/x.mjs";\n' +
      'import "data:text/javascript,1";\n' +
      "console.log(util, yok, yok2, path, lodash, scoped);\n",
  );
  mkdirSync(join(dir, "lib"));
  writeFileSync(join(dir, "lib", "util.js"), "module.exports = 1;\n");
  mkdirSync(join(dir, "node_modules", "lodash"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "lodash", "package.json"), '{"name":"lodash","main":"lodash.js"}');
  writeFileSync(join(dir, "node_modules", "lodash", "lodash.js"), "module.exports = {};\n");
  return dir;
}

// Çözümleme ek sahnesi: dizin index'i, main+.js fallback'i, çözülemeyen bare.
function cozumEkSahnesi() {
  const dir = tazeKlasör("cozum-ek");
  writeFileSync(
    join(dir, "giris.js"),
    'require("./dizin");\n' +
      'require("./veri.json");\n' +
      'require("fs");\n' +
      'require("yokpaket");\n' +
      'require("paket");\n',
  );
  mkdirSync(join(dir, "dizin"));
  writeFileSync(join(dir, "dizin", "index.mjs"), "export {};\n");
  writeFileSync(join(dir, "veri.json"), '{"a":1}\n');
  mkdirSync(join(dir, "node_modules", "paket"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "paket", "package.json"), '{"name":"paket","main":"ana"}');
  writeFileSync(join(dir, "node_modules", "paket", "ana.js"), "module.exports = 1;\n");
  return dir;
}

// CJS sahnesi: exports.NAME, module.exports.NAME, defineProperty(exports,...) + tekrar.
function cjsSahnesi() {
  const dir = tazeKlasör("cjs");
  writeFileSync(
    join(dir, "cjs.js"),
    'exports.foo = 1;\n' +
      'module.exports.bar = 2;\n' +
      'Object.defineProperty(exports, "baz", { get() { return 3; } });\n' +
      'exports.foo = 4;\n',
  );
  return dir;
}

describe("reaplus_fs_snapshot (gerçek fs)", () => {
  // Recursive yürüyüş kök + alt dizin dosyasını göreli yolla listeler.
  it("dosyaları recursive listeler", () => {
    const dir = fsSahnesi();
    try {
      const r = reaplus_fs_snapshot(dir);
      assert.equal(r.ok, true);
      assert.equal(r.tool, "reaplus_fs_snapshot");
      assert.ok(r.kayıt.dosyalar["a.txt"], "a.txt kayıtta olmalı");
      assert.ok(r.kayıt.dosyalar["alt/b.js"], "alt/b.js kayıtta olmalı");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Her kayıt bayt boyutu + mtime sayısı taşır (a.txt = 3 bayt).
  it("boyut+mtime sayıları yazar", () => {
    const dir = fsSahnesi();
    try {
      const r = reaplus_fs_snapshot(dir);
      assert.equal(r.ok, true);
      assert.equal(r.kayıt.dosyalar["a.txt"].boyut, 3);
      assert.equal(typeof r.kayıt.dosyalar["a.txt"].mtime, "number");
      assert.ok(r.summary.includes("2 dosya"), "özet dosya saymalı");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Yok dizin + boş girdi kapıdan döner.
  it("yok dizin ve boş girdi unsupported verir", () => {
    const yok = reaplus_fs_snapshot(join(tmpdir(), "rea-depth-olmayan-12345"));
    assert.equal(yok.ok, false);
    assert.equal(yok.code, "capability_unsupported");
    const bos = reaplus_fs_snapshot("");
    assert.equal(bos.ok, false);
    assert.equal(bos.code, "capability_unsupported");
  });
});

describe("reaplus_fs_diff (snapshot farkı)", () => {
  // Yeni dosya eklenince eklenen listesinde belirir.
  it("eklenen dosyayı bulur", () => {
    const dir = fsSahnesi();
    try {
      const once = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      writeFileSync(join(dir, "yeni.txt"), "yeni");
      const sonra = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      const d = reaplus_fs_diff(once, sonra);
      assert.equal(d.ok, true);
      assert.deepEqual(d.kayıt.eklenen, ["yeni.txt"]);
      assert.deepEqual(d.kayıt.silinen, []);
      assert.deepEqual(d.kayıt.değişen, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Dosya silinince silinen listesinde belirir.
  it("silinen dosyayı bulur", () => {
    const dir = fsSahnesi();
    try {
      const once = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      rmSync(join(dir, "a.txt"));
      const sonra = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      const d = reaplus_fs_diff(once, sonra);
      assert.equal(d.ok, true);
      assert.deepEqual(d.kayıt.silinen, ["a.txt"]);
      assert.deepEqual(d.kayıt.eklenen, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // İçerik (boyut) değişince değişen listesinde belirir.
  it("değişen dosyayı bulur", () => {
    const dir = fsSahnesi();
    try {
      const once = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      writeFileSync(join(dir, "a.txt"), "abc-degisti-uzun-icerik");
      const sonra = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      const d = reaplus_fs_diff(once, sonra);
      assert.equal(d.ok, true);
      assert.deepEqual(d.kayıt.değişen, ["a.txt"]);
      assert.deepEqual(d.kayıt.eklenen, []);
      assert.deepEqual(d.kayıt.silinen, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Değişiklik yoksa üç liste de boştur.
  it("aynı snapshot fark üretmez", () => {
    const dir = fsSahnesi();
    try {
      const once = JSON.stringify(reaplus_fs_snapshot(dir).kayıt);
      const d = reaplus_fs_diff(once, once);
      assert.equal(d.ok, true);
      assert.deepEqual(d.kayıt.eklenen, []);
      assert.deepEqual(d.kayıt.silinen, []);
      assert.deepEqual(d.kayıt.değişen, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Bozuk JSON kapıdan döner.
  it("bozuk JSON unsupported verir", () => {
    const d1 = reaplus_fs_diff("bozuk-degil-json", "{}");
    assert.equal(d1.ok, false);
    assert.equal(d1.code, "capability_unsupported");
    const d2 = reaplus_fs_diff("", "");
    assert.equal(d2.ok, false);
    assert.equal(d2.code, "capability_unsupported");
  });
});

describe("reaplus_storage_dump (gerçek chromium)", () => {
  // Data URL deposu okunur: çerez dizisi + localStorage nesnesi döner.
  it("data URL deposunu okur (çerez+localStorage şekli)", async () => {
    const url = dataUrl("<html><head><title>Depo</title></head><body><p>selam</p></body></html>");
    const r = await reaplus_storage_dump(url);
    if (!tarayiciVar) { assert.equal(r.ok, false); assert.equal(r.code, "capability_unsupported"); return; }
    assert.equal(r.ok, true);
    assert.equal(r.tool, "reaplus_storage_dump");
    assert.ok(Array.isArray(r.details.cookies), "cookies dizi olmalı");
    assert.equal(typeof r.details.localStorage, "object");
    assert.ok(r.summary.length > 0, "özet dolu olmalı");
  });

  // Geçersiz şemalar chromium açılmadan kapıdan döner.
  it("geçersiz url unsupported verir", async () => {
    for (const u of ["", "not-a-url", "ftp://ornek/x"]) {
      const r = await reaplus_storage_dump(u);
      assert.equal(r.ok, false);
      assert.equal(r.code, "capability_unsupported");
    }
  });
});

describe("reaplus_console_yakala (gerçek chromium)", () => {
  // Inline betikteki log+warn iletileri tip+metin ile yakalanır.
  it("console.log iletisini yakalar", async () => {
    const url = dataUrl("<html><body><script>console.log('merhaba-konsol');console.warn('dikkat-konsol');</script></body></html>");
    const r = await reaplus_console_yakala(url, 800);
    if (!tarayiciVar) { assert.equal(r.ok, false); assert.equal(r.code, "capability_unsupported"); return; }
    assert.equal(r.ok, true);
    assert.equal(r.tool, "reaplus_console_yakala");
    const metinler = r.details.mesajlar.map((m) => m.metin);
    assert.ok(metinler.includes("merhaba-konsol"), "log yakalanmalı");
    assert.ok(metinler.includes("dikkat-konsol"), "warn yakalanmalı");
    assert.ok(r.details.mesajlar.every((m) => typeof m.tip === "string"), "her iletide tip olmalı");
  });

  // Geçersiz url + aralık-dışı süre kapıdan döner.
  it("geçersiz url ve aralık-dışı süre kapıdan döner", async () => {
    const kotu = await reaplus_console_yakala("not-a-url", 500);
    assert.equal(kotu.ok, false);
    assert.equal(kotu.code, "capability_unsupported");
    const sure = await reaplus_console_yakala(dataUrl("<html></html>"), -1);
    assert.equal(sure.ok, false);
    assert.equal(sure.code, "capability_unsupported");
  });
});

describe("reaplus_js_require (sahte dosyalar)", () => {
  // require('./lib') + import-from aynı dosyadan çıkarılır; bağımsız dosya boş liste.
  it("require+import bağımlılıklarını çıkarır", () => {
    const dir = jsSahnesi();
    try {
      const r = reaplus_js_require(dir);
      assert.equal(r.ok, true);
      assert.equal(r.tool, "reaplus_js_require");
      assert.deepEqual(r.details.graf["index.js"].sort(), ["./lib", "node:fs"]);
      assert.deepEqual(r.details.graf["lib.js"], []);
      assert.deepEqual(r.details.graf["bos.js"], []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Yok dizin kapıdan döner.
  it("yok dizin unsupported verir", () => {
    const r = reaplus_js_require(join(tmpdir(), "rea-depth-olmayan-12345"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

describe("reaplus_js_require çözümleme (sahte dosyalar)", () => {
  // Graf dokunulmaz; cozumleme her spek için tur, çözülenlerde göreli yol verir.
  it("spec'leri sınıflar ve göreli/bare çözümü yapar", () => {
    const dir = cozumSahnesi();
    try {
      const r = reaplus_js_require(dir);
      assert.equal(r.ok, true);
      assert.equal(r.summary, "3 dosya, 8 kenar");
      assert.deepEqual(r.details.graf["main.js"], [
        "./lib/util", "./yok", "./yok2", "node:path", "lodash", "@sc/k",
        "https://cdn.ornek/x.mjs", "data:text/javascript,1",
      ]);
      const c = r.details.cozumleme["main.js"];
      assert.deepEqual(c["./lib/util"], { tur: "relative", cozum: "lib/util.js" });
      assert.deepEqual(c["./yok"], { tur: "relative" });
      assert.deepEqual(c["./yok2"], { tur: "relative" });
      assert.deepEqual(c["node:path"], { tur: "builtin" });
      assert.deepEqual(c["lodash"], { tur: "bare", cozum: "node_modules/lodash/lodash.js" });
      assert.deepEqual(c["@sc/k"], { tur: "scoped" });
      assert.deepEqual(c["https://cdn.ornek/x.mjs"], { tur: "url" });
      assert.deepEqual(c["data:text/javascript,1"], { tur: "url" });
      assert.deepEqual(r.details.eksik, ["main.js -> ./yok", "main.js -> ./yok2"]);
      assert.deepEqual(r.details.cozumleme["lib/util.js"], {});
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Dizin index'i, main+.js fallback'i ve çözülemeyen bare: eksik'e yalnız göreli girer.
  it("index/main fallback'i ve bare ayrımını işler", () => {
    const dir = cozumEkSahnesi();
    try {
      const r = reaplus_js_require(dir);
      assert.equal(r.ok, true);
      assert.equal(r.summary, "3 dosya, 5 kenar");
      const c = r.details.cozumleme["giris.js"];
      assert.deepEqual(c["./dizin"], { tur: "relative", cozum: "dizin/index.mjs" });
      assert.deepEqual(c["./veri.json"], { tur: "relative", cozum: "veri.json" });
      assert.deepEqual(c["fs"], { tur: "builtin" });
      assert.deepEqual(c["yokpaket"], { tur: "bare" });
      assert.deepEqual(c["paket"], { tur: "bare", cozum: "node_modules/paket/ana.js" });
      assert.deepEqual(r.details.eksik, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("reaplus_js_export_shape (sahte dosya)", () => {
  // function + ok-fonksiyon + class + default hepsi özetlenir.
  it("fonksiyon/sınıf/default özetini çıkarır", () => {
    const dir = exportSahnesi();
    try {
      const r = reaplus_js_export_shape(join(dir, "ornek.js"));
      assert.equal(r.ok, true);
      assert.equal(r.tool, "reaplus_js_export_shape");
      assert.ok(r.details.fonksiyonlar.includes("topla"), "topla bulunmalı");
      assert.ok(r.details.fonksiyonlar.includes("ikiKat"), "ikiKat bulunmalı");
      assert.ok(r.details.siniflar.includes("Kutu"), "Kutu bulunmalı");
      assert.equal(r.details.defaultVarMi, true);
      assert.deepEqual(r.details.cjsExportlar, []);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // Yok dosya kapıdan döner.
  it("yok dosya unsupported verir", () => {
    const r = reaplus_js_export_shape(join(tmpdir(), "rea-depth-olmayan-12345.js"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

// .mts/.cts yürüyüşü: grafta kaynak olarak dururlar, yalnız .js sayılmazlar.
function mtsSahnesi() {
  const dir = tazeKlasör("mts");
  writeFileSync(join(dir, "giris.mts"), 'import "./yan.cts";\nexport const a = 1;\n');
  writeFileSync(join(dir, "yan.cts"), "export const b = 2;\n");
  return dir;
}

// Yalnız exports girişi: main ve index.js yok; "." koşulları istek tipine bağlıdır.
function exportsSahnesi() {
  const dir = tazeKlasör("exports");
  writeFileSync(join(dir, "app.js"), 'require("yalniz");\nrequire("kosullu");\nrequire("sadece");\n');
  const yalniz = join(dir, "node_modules", "yalniz");
  mkdirSync(yalniz, { recursive: true });
  writeFileSync(
    join(yalniz, "package.json"),
    JSON.stringify({ name: "yalniz", exports: "./giris.mjs", main: "yanlis.js" }),
  );
  writeFileSync(join(yalniz, "giris.mjs"), "export const x = 1;\n");
  writeFileSync(join(yalniz, "yanlis.js"), "module.exports = 0;\n");
  const kosullu = join(dir, "node_modules", "kosullu");
  mkdirSync(kosullu, { recursive: true });
  writeFileSync(
    join(kosullu, "package.json"),
    JSON.stringify({ name: "kosullu", exports: { ".": { import: "./esm.mjs", default: "./def.cjs" } } }),
  );
  writeFileSync(join(kosullu, "esm.mjs"), "export const e = 1;\n");
  writeFileSync(join(kosullu, "def.cjs"), "module.exports = 1;\n");
  const sadece = join(dir, "node_modules", "sadece");
  mkdirSync(sadece, { recursive: true });
  writeFileSync(
    join(sadece, "package.json"),
    JSON.stringify({ name: "sadece", exports: { ".": { default: "./tek.js" } } }),
  );
  writeFileSync(join(sadece, "tek.js"), "module.exports = 1;\n");
  return dir;
}

describe("reaplus_js_require .mts/.cts ve exports", () => {
  it(".mts ve .cts dosyaları graftadır", () => {
    const dir = mtsSahnesi();
    try {
      const r = reaplus_js_require(dir);
      assert.equal(r.ok, true);
      assert.ok(r.details.graf["giris.mts"], ".mts grafta olmalı");
      assert.ok(r.details.graf["yan.cts"], ".cts grafta olmalı");
      assert.deepEqual(r.details.graf["giris.mts"], ["./yan.cts"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("package.json exports alanını main'den önce çözer", () => {
    const dir = exportsSahnesi();
    try {
      const r = reaplus_js_require(dir);
      assert.equal(r.ok, true);
      const c = r.details.cozumleme["app.js"];
      assert.deepEqual(c.yalniz, { tur: "bare", cozum: "node_modules/yalniz/giris.mjs" });
      // JS-R1: app.js require() kullanır; import koşulu (esm.mjs) bu isteğe
      // verilmez, nötr default (def.cjs) seçilir. ESM isteği ayrı testte esm.mjs.
      assert.deepEqual(c.kosullu, { tur: "bare", cozum: "node_modules/kosullu/def.cjs" });
      assert.deepEqual(c.sadece, { tur: "bare", cozum: "node_modules/sadece/tek.js" });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("reaplus_js_export_shape CJS (sahte dosya)", () => {
  // exports/module.exports/defineProperty adları sıralı+tekilleşik ayrı alanda toplanır.
  it("CJS dışa aktarım adlarını toplar", () => {
    const dir = cjsSahnesi();
    try {
      const r = reaplus_js_export_shape(join(dir, "cjs.js"));
      assert.equal(r.ok, true);
      assert.deepEqual(r.details.cjsExportlar, ["bar", "baz", "foo"]);
      assert.equal(r.details.defaultVarMi, false);
      assert.ok(!r.details.fonksiyonlar.includes("foo"), "CJS adı fonksiyonlar alanına karışmamalı");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
