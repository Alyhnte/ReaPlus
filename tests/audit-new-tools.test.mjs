// Yeni mobil/paket araçları: gerçek MCP çağrılarıyla doğrulama.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { mcpBaglan } from "./helpers/mcp.mjs";

const fx = (p) => fileURLToPath(new URL(`./fixtures/mobile/${p}`, import.meta.url));
const APK = fx("app.apk"), APK2 = fx("app2.apk");

// Küçük stored ZIP üretici.
function zipYap(girdiler) {
  const crcT = Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
  const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcT[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const yerel = [], merkez = [];
  let off = 0;
  for (const [ad, veri] of girdiler) {
    const n = Buffer.from(ad);
    const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt32LE(crc(veri), 14); h.writeUInt32LE(veri.length, 18); h.writeUInt32LE(veri.length, 22); h.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt32LE(crc(veri), 16); c.writeUInt32LE(veri.length, 20); c.writeUInt32LE(veri.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(off, 42);
    yerel.push(h, n, veri);
    merkez.push(c, n);
    off += 30 + n.length + veri.length;
  }
  const cd = Buffer.concat(merkez);
  const son = Buffer.alloc(22);
  son.writeUInt32LE(0x06054b50, 0); son.writeUInt16LE(girdiler.length, 8); son.writeUInt16LE(girdiler.length, 10); son.writeUInt32LE(cd.length, 12); son.writeUInt32LE(off, 16);
  return Buffer.concat([...yerel, cd, son]);
}

function asarYap(dosyalar) {
  const agac = { files: {} };
  const veriler = [];
  let off = 0;
  for (const [ad, veri] of dosyalar) {
    const parca = ad.split("/");
    let n = agac;
    for (const p of parca.slice(0, -1)) n = n.files[p] ??= { files: {} };
    n.files[parca.at(-1)] = { size: veri.length, offset: String(off) };
    veriler.push(veri);
    off += veri.length;
  }
  const json = Buffer.from(JSON.stringify(agac));
  const dolgu = (4 - (json.length % 4)) % 4;
  const h = Buffer.alloc(16);
  h.writeUInt32LE(4, 0); h.writeUInt32LE(json.length + dolgu + 8, 4); h.writeUInt32LE(json.length + dolgu + 4, 8); h.writeUInt32LE(json.length, 12);
  return Buffer.concat([h, json, Buffer.alloc(dolgu), ...veriler]);
}

// Şifreli (cryptid=1) arm64 Mach-O + entitlements blob'u.
function machoYap() {
  const xml = Buffer.from('<?xml version="1.0"?><plist version="1.0"><dict><key>get-task-allow</key><true/><key>application-identifier</key><string>TEAM.com.rea.ios</string></dict></plist>');
  const h = Buffer.alloc(32 + 24 + 16);
  h.writeUInt32LE(0xfeedfacf, 0); h.writeUInt32LE(0x0100000c, 4); h.writeUInt32LE(2, 12); h.writeUInt32LE(2, 16); h.writeUInt32LE(40, 20); h.writeUInt32LE(0x200000, 24);
  h.writeUInt32LE(0x2c, 32); h.writeUInt32LE(24, 36); h.writeUInt32LE(1, 48);
  h.writeUInt32LE(0x1d, 56); h.writeUInt32LE(16, 60); h.writeUInt32LE(h.length, 64); h.writeUInt32LE(28 + xml.length, 68);
  const sb = Buffer.alloc(28);
  sb.writeUInt32BE(0xfade0cc0, 0); sb.writeUInt32BE(28 + xml.length, 4); sb.writeUInt32BE(1, 8); sb.writeUInt32BE(5, 12); sb.writeUInt32BE(20, 16);
  sb.writeUInt32BE(0xfade7171, 20); sb.writeUInt32BE(8 + xml.length, 24);
  return Buffer.concat([h, sb, xml]);
}

const INFO = Buffer.from('<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.rea.ios</string><key>CFBundleExecutable</key><string>Demo</string><key>CFBundleShortVersionString</key><string>2.1</string><key>NSCameraUsageDescription</key><string>kamera &amp; test</string><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>');

test("yeni araçlar", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "rea-new-"));
  const mcp = await mcpBaglan();
  const cagir = async (ad, args) => {
    const r = await mcp.cagir(ad, args);
    assert.equal(r.isError, false, `${ad}: ${r.metin}`);
    return r.govde;
  };
  try {
    await t.test("archive_extract: girdi çıkarır, üzerine yazmaz, zip-slip reddeder", async () => {
      const out = join(dir, "libfix.so");
      const r = await cagir("reaplus_archive_extract", { path: APK, entry: "lib/arm64-v8a/libfix.so", out });
      assert.equal(readFileSync(out).toString("latin1", 1, 4), "ELF");
      assert.equal(r.details.size, readFileSync(out).length);
      assert.equal((await mcp.cagir("reaplus_archive_extract", { path: APK, entry: "lib/arm64-v8a/libfix.so", out })).isError, true);
      const kotu = join(dir, "kotu.zip");
      writeFileSync(kotu, zipYap([["../kacak.txt", Buffer.from("x")]]));
      const k = await mcp.cagir("reaplus_archive_extract", { path: kotu, entry: "../kacak.txt", out: join(dir, "d", "o.txt") });
      assert.equal(k.isError, true);
      assert.equal(existsSync(join(dir, "d", "o.txt")), false);
    });

    await t.test("asar_extract: ağaç ve tek dosya", async () => {
      const asar = join(dir, "app.asar");
      writeFileSync(asar, asarYap([["main.js", Buffer.from("console.log(1)")], ["a/b.txt", Buffer.from("merhaba")]]));
      const out = join(dir, "asar-out");
      const r = await cagir("reaplus_asar_extract", { path: asar, out });
      assert.equal(r.details.files_written, 2);
      assert.equal(readFileSync(join(out, "a", "b.txt"), "utf8"), "merhaba");
      await cagir("reaplus_asar_extract", { path: asar, out: join(dir, "tek.js"), entry: "main.js" });
      assert.equal(readFileSync(join(dir, "tek.js"), "utf8"), "console.log(1)");
      assert.equal((await mcp.cagir("reaplus_asar_extract", { path: asar, out })).isError, true);
    });

    await t.test("dex_search: sınıf, metot, dizgi ve xref", async () => {
      const ara = (query, kind) => cagir("reaplus_dex_search", { path: APK, query, kind });
      assert.ok((await ara("MainActivity", "class")).details.results.some((x) => x.class === "com.rea.fix.MainActivity"));
      assert.ok((await ara("nativeAdd", "method")).details.results.some((x) => x.defined === true));
      const s = (await ara("v1/token", "string")).details.results[0];
      assert.match(s.string, /api\.example\.invalid/);
      const x = (await ara("Helper", "xref")).details.results;
      assert.ok(x.some((r) => r.kind === "invoke" && r.caller.startsWith("com.rea.fix.MainActivity.")), JSON.stringify(x));
    });

    await t.test("manifest_audit: dışa açık bileşenler ve NSC", async () => {
      const r = await cagir("reaplus_android_manifest_audit", { path: APK });
      const idler = new Set(r.details.findings.map((f) => f.id));
      for (const id of ["debuggable", "allow_backup", "cleartext", "nsc_cleartext", "nsc_user_ca", "exported_unprotected", "grant_uri", "deeplink_custom_scheme"]) assert.ok(idler.has(id), `${id} yok: ${[...idler]}`);
      const boot = r.details.exported_components.find((c) => c.name.endsWith(".Boot"));
      assert.equal(boot.exported_source, "implicit");
      assert.ok(!r.details.findings.some((f) => f.component?.endsWith("MainActivity") && f.id === "exported_unprotected"));
    });

    await t.test("apk_diff: izin, bileşen, sınıf ve imzacı farkı", async () => {
      const d = (await cagir("reaplus_apk_diff", { a: APK, b: APK2 })).details;
      assert.deepEqual(d.permissions.added, ["android.permission.CAMERA"]);
      assert.ok(d.components.added.includes("service:com.rea.fix.Upload"));
      assert.ok(d.components.removed.includes("service:com.rea.fix.Sync"));
      assert.ok(d.classes.added.includes("com.rea.fix.Extra"));
      assert.equal(d.signer.changed, true);
      assert.equal(d.signer.a[0], "0eb17e3213aeb87cec19dd97fb3163e96be96dd522f9b1846caa414757c8e117");
    });

    await t.test("ipa_inspect: plist, entitlements, şifreleme, framework", async () => {
      const ipa = join(dir, "demo.ipa");
      writeFileSync(ipa, zipYap([["Payload/Demo.app/Info.plist", INFO], ["Payload/Demo.app/Demo", machoYap()], ["Payload/Demo.app/Frameworks/Foo.framework/Foo", Buffer.from("x")]]));
      const d = (await cagir("reaplus_ipa_inspect", { path: ipa })).details;
      assert.equal(d.bundle_id, "com.rea.ios");
      assert.equal(d.encrypted, true);
      assert.equal(d.entitlements["get-task-allow"], true);
      assert.deepEqual(d.frameworks, ["Foo.framework"]);
      assert.equal(d.allows_arbitrary_loads, true);
      assert.equal(d.usage_descriptions.NSCameraUsageDescription, "kamera & test");
      assert.equal((await mcp.cagir("reaplus_ipa_inspect", { path: APK })).isError, true);
    });

    await t.test("har_endpoint_map: değerler sızmaz", async () => {
      const har = join(dir, "a.har");
      const istek = (url, headers = [], text) => ({ request: { method: text ? "POST" : "GET", url, headers, ...(text ? { postData: { text } } : {}) }, response: { status: 200, content: { mimeType: "application/json" } } });
      writeFileSync(har, JSON.stringify({ log: { entries: [
        istek("http://127.0.0.1:9/users/41?token=GIZLI1", [{ name: "Authorization", value: "Bearer GIZLI2" }]),
        istek("http://127.0.0.1:9/users/42?token=GIZLI3"),
        istek("http://127.0.0.1:9/login", [{ name: "Cookie", value: "sid=GIZLI4" }], '{"user":"a","password":"GIZLI5"}'),
      ] } }));
      const r = await cagir("reaplus_har_endpoint_map", { path: har });
      assert.doesNotMatch(JSON.stringify(r), /GIZLI/);
      const u = r.details.endpoints.find((e) => e.path === "/users/{id}");
      assert.equal(u.count, 2);
      assert.deepEqual(u.query_params, ["token"]);
      assert.ok(u.auth.includes("authorization: Bearer"));
      const l = r.details.endpoints.find((e) => e.path === "/login");
      assert.deepEqual(l.body_params, ["user", "password"]);
      assert.ok(l.auth.includes("cookie: sid"));
    });

    await t.test("har_endpoint_map: pcap'ten HTTP", async () => {
      const paket = (src, dst, sp, dp, seq, yuk) => {
        const p = Buffer.alloc(14 + 20 + 20);
        p.writeUInt16BE(0x0800, 12);
        p[14] = 0x45; p.writeUInt16BE(40 + yuk.length, 16); p[23] = 6;
        src.forEach((v, i) => (p[26 + i] = v)); dst.forEach((v, i) => (p[30 + i] = v));
        p.writeUInt16BE(sp, 34); p.writeUInt16BE(dp, 36); p.writeUInt32BE(seq, 38); p[46] = 0x50; p[47] = 0x18;
        const b = Buffer.concat([p, yuk]);
        const h = Buffer.alloc(16);
        h.writeUInt32LE(b.length, 8); h.writeUInt32LE(b.length, 12);
        return Buffer.concat([h, b]);
      };
      const g = Buffer.alloc(24);
      g.writeUInt32LE(0xa1b2c3d4, 0); g.writeUInt16LE(2, 4); g.writeUInt16LE(4, 6); g.writeUInt32LE(65535, 16); g.writeUInt32LE(1, 20);
      const c = [127, 0, 0, 1], s = [127, 0, 0, 2];
      const pcap = join(dir, "a.pcap");
      writeFileSync(pcap, Buffer.concat([g,
        paket(c, s, 5000, 80, 1, Buffer.from("GET /v1/items/7?q=GIZLI HTTP/1.1\r\nHost: local.test\r\nX-API-Key: GIZLI\r\n\r\n")),
        paket(s, c, 80, 5000, 1, Buffer.from("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n"))]));
      const r = await cagir("reaplus_har_endpoint_map", { path: pcap });
      assert.doesNotMatch(JSON.stringify(r), /GIZLI/);
      assert.equal(r.details.source, "pcap");
      const [u] = r.details.endpoints;
      assert.equal(u.path, "/v1/items/{id}");
      assert.equal(u.host, "local.test");
      assert.deepEqual(u.statuses, [404]);
      assert.deepEqual(u.auth, ["header: x-api-key"]);
    });

    await t.test("adb_app_info: sahte adb ile salt okunur ayrıştırma", async () => {
      const sahte = join(dir, "adb.mjs");
      writeFileSync(sahte, `const a = process.argv.slice(2).join(" ");
if (a.includes("version")) console.log("Android Debug Bridge version 1.0.41");
else if (a === "devices" || a === "devices -l") console.log("List of devices attached\\nfake\\tdevice\\n");
else if (a.includes("pm path")) console.log("package:/data/app/x/base.apk\\npackage:/data/app/x/split_config.arm64_v8a.apk");
else if (a.includes("pidof")) console.log("1234");
else if (a.includes("dumpsys package")) console.log(["Packages:", "  Package [com.rea.fix] (abc):", "    versionCode=3 minSdk=24 targetSdk=34", "    versionName=1.2.0", "    flags=[ DEBUGGABLE HAS_CODE ]", "    installerPackageName=com.android.vending", "    requested permissions:", "      android.permission.INTERNET", "      android.permission.CAMERA", "    install permissions:", "      android.permission.INTERNET: granted=true", "    User 0: ceDataInode=1", "      runtime permissions:", "        android.permission.CAMERA: granted=false, flags=[ USER_SET]"].join("\\n"));
`);
      const eski = process.env.REA_ADB_BIN;
      process.env.REA_ADB_BIN = sahte;
      const m2 = await mcpBaglan();
      try {
        const r = await m2.cagir("reaplus_adb_app_info", { paket: "com.rea.fix" });
        assert.equal(r.isError, false, r.metin);
        const d = r.govde.details;
        assert.equal(d.version_name, "1.2.0");
        assert.equal(d.split, true);
        assert.deepEqual(d.pids, [1234]);
        assert.equal(d.debuggable, true);
        assert.deepEqual(d.permissions, [{ name: "android.permission.INTERNET", granted: true }, { name: "android.permission.CAMERA", granted: false }]);
        assert.equal((await m2.cagir("reaplus_adb_app_info", { paket: "x; rm -rf /" })).isError, true);
      } finally {
        await m2.kapat();
        if (eski === undefined) delete process.env.REA_ADB_BIN; else process.env.REA_ADB_BIN = eski;
      }
    });
  } finally {
    await mcp.kapat();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("firmware_mmio_scan: derivedFrom çevre birimi register'ları devralır", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rea-svd-"));
  const mcp = await mcpBaglan();
  try {
    const fw = join(dir, "fw.bin");
    const b = Buffer.alloc(16);
    b.writeUInt32LE(0x40005004, 4);
    writeFileSync(fw, b);
    const svd = "<device><peripherals><peripheral><name>UART0</name><baseAddress>0x40004000</baseAddress><registers><register><name>DR</name><addressOffset>0x4</addressOffset></register></registers></peripheral>" +
      '<peripheral derivedFrom="UART0"><name>UART1</name><baseAddress>0x40005000</baseAddress></peripheral></peripherals></device>';
    const r = await mcp.cagir("reaplus_firmware_mmio_scan", { path: fw, svd_xml: svd });
    assert.equal(r.isError, false, r.metin);
    assert.match(JSON.stringify(r.govde.details.svd_matches), /"peripheral":"UART1","register":"DR"/);
  } finally {
    await mcp.kapat();
    rmSync(dir, { recursive: true, force: true });
  }
});
