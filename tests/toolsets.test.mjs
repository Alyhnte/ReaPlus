// toolsets.test.mjs: REA_TOOLSETS profillerinin gercek protokol kaniti.
// Kos: npm run build sonrasi `node --test tests/toolsets.test.mjs`.
// Yalniz listeleme yapilir (InMemoryTransport); hicbir arac cagrilmaz, canli is yoktur.
// Sozlesme: tanimsiz/bos/all = 171; profiller acik isim listeleridir ve tools/list
// ciktisi listeyle birebir ayni kumeyi vermelidir; bilinmeyen profil kurulumda patlar.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { createReaPlusMcpServer } from "../dist/server.js";
import { TOOLSETS, TOOLSET_NAMES, parseToolsets } from "../dist/server/toolsets.js";
import { REA_SERVER_INFO_URI, REA_CAPABILITIES_SAFETY_URI, REA_PROMPT_NAMES } from "../dist/server/registerResourcesPrompts.js";
import * as catalog from "../dist/server/catalogDiscovery.js";
import * as families from "../dist/server/toolsets.js";

// Deterministik profil sayilari: profil listesi degisirse bu tablo bilincli guncellenmelidir.
const BEKLENEN_SAYI = { minimal: 8, autopilot: 16, moe: 8, static: 98, android: 27, dotnet: 20, web: 26, debug: 50 };

const ORNEKLER = {
  minimal: { dahil: ["health", "reaplus_sniff", "reaplus_investigate"], haric: ["debug_open", "reaplus_jadx_manifest", "reaplus_browser_nav", "disassemble"] },
  autopilot: { dahil: ["reaplus_autopilot", "reaplus_route_intent", "reaplus_file_strings", "reaplus_android_axml_inspect"], haric: ["debug_open", "reaplus_adb_install", "reaplus_browser_nav", "disassemble"] },
  moe: { dahil: ["reaplus_autopilot", "reaplus_expert_gate", "reaplus_expert_run", "reaplus_artifact_query"], haric: ["debug_open", "reaplus_jadx_manifest", "reaplus_pe_deep", "disassemble"] },
  static: { dahil: ["disassemble", "reaplus_ghidra_decompile", "reaplus_pe_sections", "reaplus_evm_disasm"], haric: ["debug_open", "events_pull", "reaplus_adb_install", "reaplus_browser_nav", "reaplus_frida_api"] },
  android: { dahil: ["reaplus_jadx_decompile", "reaplus_apktool_build", "reaplus_adb_devices"], haric: ["reaplus_dotnet_cil", "debug_open", "reaplus_ghidra_funcs"] },
  dotnet: { dahil: ["reaplus_dotnet_metadata", "reaplus_ilspy_decompile", "reaplus_managed_compare"], haric: ["reaplus_jadx_manifest", "reaplus_browser_nav", "reaplus_frida_api"] },
  web: { dahil: ["reaplus_browser_nav", "reaplus_js_sourcemap", "reaplus_storage_dump", "reaplus_wasm_exports"], haric: ["reaplus_evm_disasm", "debug_open", "reaplus_adb_install"] },
  debug: { dahil: ["debug_open", "events_pull", "reaplus_frida_api", "reaplus_r2_debug"], haric: ["reaplus_ghidra_decompile", "reaplus_jadx_manifest", "reaplus_ilspy_decompile", "reaplus_browser_nav"] },
};

function envIle(deger, is) {
  const onceki = process.env.REA_TOOLSETS;
  if (deger === undefined) delete process.env.REA_TOOLSETS;
  else process.env.REA_TOOLSETS = deger;
  const geriYukle = () => {
    if (onceki === undefined) delete process.env.REA_TOOLSETS;
    else process.env.REA_TOOLSETS = onceki;
  };
  try {
    const sonuc = is();
    if (sonuc && typeof sonuc.finally === "function") return sonuc.finally(geriYukle);
    geriYukle();
    return sonuc;
  } catch (e) {
    geriYukle();
    throw e;
  }
}

// Gercek MCP protokoluyle (initialize sonrasi) tool/resource/prompt listelerini alir.
async function listeleriAl(deger) {
  return envIle(deger, async () => {
    const server = createReaPlusMcpServer();
    const [clientT, serverT] = InMemoryTransport.createLinkedPair();
    const yanitlar = new Map();
    let idSayac = 0;
    clientT.onmessage = (m) => { if (m.id !== undefined) yanitlar.set(m.id, m); };
    const gonder = async (method, params) => {
      const id = ++idSayac;
      await clientT.send({ jsonrpc: "2.0", id, method, params });
      for (let i = 0; i < 250 && !yanitlar.has(id); i++) await new Promise((r) => setTimeout(r, 20));
      const y = yanitlar.get(id);
      assert.ok(y, `${method} yaniti gelmedi`);
      assert.ok(!y.error, `${method} hata dondu: ${JSON.stringify(y.error)}`);
      return y.result;
    };
    try {
      await server.connect(serverT);
      await clientT.start();
      await gonder("initialize", {
        protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "toolsets-test", version: "0" },
      });
      await clientT.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
      const araclar = [];
      let cursor;
      do {
        const sayfa = await gonder("tools/list", cursor ? { cursor } : {});
        araclar.push(...sayfa.tools.map((t) => t.name));
        cursor = sayfa.nextCursor;
      } while (cursor);
      const resources = (await gonder("resources/list", {})).resources.map((r) => r.uri);
      const prompts = (await gonder("prompts/list", {})).prompts.map((p) => p.name);
      return { araclar, resources, prompts };
    } finally {
      try { await server.close(); } catch { /* zaten kapali */ }
      try { await clientT.close(); } catch { /* zaten kapali */ }
    }
  });
}

describe("parseToolsets (birim)", () => {
  it("tanimsiz/bos varsayilan olarak moe (8 arac), all ise filtre yok (allowedTools null) demektir", () => {
    for (const v of [undefined, "", "   "]) {
      const s = parseToolsets(v);
      assert.deepEqual(s.names, ["moe"], `deger: ${JSON.stringify(v)}`);
      assert.equal(s.allowedTools?.size, 8);
    }
    for (const v of ["all", "ALL", " all , android "]) {
      assert.equal(parseToolsets(v).allowedTools, null, `deger: ${JSON.stringify(v)}`);
    }
    assert.deepEqual(parseToolsets("all").names, ["all"]);
  });

  it("virgullu birlesim tekrarsizdir; bosluk/buyuk-kucuk harf normalize edilir", () => {
    const s = parseToolsets(" Android ,dotnet, ANDROID ");
    assert.deepEqual(s.names, ["android", "dotnet"]);
    const birlesim = new Set([...TOOLSETS.android, ...TOOLSETS.dotnet]);
    assert.deepEqual([...s.allowedTools].sort(), [...birlesim].sort());
    assert.equal(s.allowedTools.size, 39); // 27 + 20 - 8 ortak cekirdek
  });

  it("bilinmeyen profil sessizce all'a dusmez, acik hata verir", () => {
    assert.throws(() => parseToolsets("bilinmeyen"), /REA_TOOLSETS bilinmeyen profil: "bilinmeyen"/);
    assert.throws(() => parseToolsets("static,yok-boyle"), /bilinmeyen profil: "yok-boyle"/);
    assert.throws(() => parseToolsets("static,,web"), /bos profil parcasi/);
    assert.throws(() => parseToolsets(","), /bos profil parcasi/);
  });

  it("profil listeleri tekrarsizdir ve sayilari sabittir", () => {
    assert.deepEqual([...TOOLSET_NAMES], ["all", "minimal", "autopilot", "moe", "static", "android", "dotnet", "web", "debug"]);
    for (const [ad, liste] of Object.entries(TOOLSETS)) {
      assert.equal(new Set(liste).size, liste.length, `${ad} listesinde tekrar var`);
      assert.equal(liste.length, BEKLENEN_SAYI[ad], `${ad} sayisi degisti`);
    }
  });
});

describe("toolsetler (gercek protokol, InMemoryTransport)", () => {
  it("varsayilan (tanimsiz/bos) moe 8 araci, all ise mevcut 304 araci aynen korur", async () => {
    const varsayilan = await listeleriAl(undefined);
    assert.equal(varsayilan.araclar.length, 8);
    assert.deepEqual([...varsayilan.araclar].sort(), [...TOOLSETS.moe].sort());
    const bos = await listeleriAl("");
    assert.deepEqual(bos.araclar, varsayilan.araclar);
    const tam = await listeleriAl("all");
    assert.equal(tam.araclar.length, 304);
    assert.equal(new Set(tam.araclar).size, 304, "arac adlari benzersiz olmali");
  });

  it("profil listelerindeki her isim gercek bir aractir; yeni arac yalniz all'dadir (fail-closed)", async () => {
    const tam = new Set((await listeleriAl("all")).araclar);
    const birlesim = new Set();
    for (const [ad, liste] of Object.entries(TOOLSETS)) {
      for (const arac of liste) {
        assert.ok(tam.has(arac), `${ad} profilindeki "${arac}" gercek tools/list'te yok`);
        birlesim.add(arac);
      }
    }
    assert.ok(birlesim.size <= 190, "adlandirilmis profiller dar altkume olmali (yeni arac yalniz all'da)");
    assert.ok(tam.has("reaplus_pdb_indir"), "reaplus_pdb_indir tools/list'te olmali");
    assert.ok(!birlesim.has("reaplus_pdb_indir"), "reaplus_pdb_indir ozel profilde olmamali (fail-closed)");
  });

  for (const ad of Object.keys(TOOLSETS)) {
    it(`${ad}: tools/list profil listesiyle birebir ayni kumeyi verir (${BEKLENEN_SAYI[ad]})`, async () => {
      const { araclar } = await listeleriAl(ad);
      assert.equal(araclar.length, BEKLENEN_SAYI[ad]);
      assert.deepEqual([...araclar].sort(), [...TOOLSETS[ad]].sort());
      const kume = new Set(araclar);
      for (const ornek of ORNEKLER[ad].dahil) assert.ok(kume.has(ornek), `${ad} icermeli: ${ornek}`);
      for (const ornek of ORNEKLER[ad].haric) assert.ok(!kume.has(ornek), `${ad} icermemeli: ${ornek}`);
    });
  }

  it("virgullu birlesim protokolde de birlesimdir (android,dotnet = 39; static,debug = 136)", async () => {
    const ad39 = await listeleriAl("android,dotnet");
    assert.equal(ad39.araclar.length, 39);
    assert.deepEqual(
      [...ad39.araclar].sort(),
      [...new Set([...TOOLSETS.android, ...TOOLSETS.dotnet])].sort(),
    );
    const sd = await listeleriAl("static,debug");
    assert.equal(sd.araclar.length, 136); // 98 + 50 - 12 ortak (cekirdek 8 + session 3 + explain)
    assert.ok(sd.araclar.includes("reaplus_ghidra_decompile") && sd.araclar.includes("debug_open"));
    assert.ok(!sd.araclar.includes("reaplus_jadx_manifest") && !sd.araclar.includes("reaplus_browser_nav"));
    const hepsi = await listeleriAl("minimal,static,android,dotnet,web,debug");
    assert.equal(hepsi.araclar.length, 171); // pdb yalniz all'da, birlesim 171 kalir
  });

  it("resources/prompts listesi toolset'ten etkilenmez", async () => {
    for (const v of [undefined, "minimal", "debug"]) {
      const { resources, prompts } = await listeleriAl(v);
      assert.deepEqual(resources, [REA_SERVER_INFO_URI, REA_CAPABILITIES_SAFETY_URI], `deger: ${JSON.stringify(v)}`);
      assert.deepEqual(prompts, [...REA_PROMPT_NAMES], `deger: ${JSON.stringify(v)}`);
    }
  });

  it("bilinmeyen profil sunucu kurulumunda hata verir; sonrasi temiz kurulum calisir", async () => {
    envIle("boyle-profil-yok", () => {
      assert.throws(() => createReaPlusMcpServer(), /REA_TOOLSETS bilinmeyen profil: "boyle-profil-yok"/);
    });
    // Sarmalayici prototipi kirletmemeli: filtreli ve filtresiz kurulumlar birbirini etkilemez.
    assert.equal((await listeleriAl("minimal")).araclar.length, 8);
    assert.equal((await listeleriAl(undefined)).araclar.length, 8);
    assert.equal((await listeleriAl("all")).araclar.length, 304);
    assert.equal((await listeleriAl("web")).araclar.length, 26);
  });
});

describe("WP-29-B discover_tools, hot-cold catalog and tool families", () => {
  it("family ids and env parsing are a closed set and fail closed", () => {
    assert.equal(families.TOOL_FAMILY_IDS.length, 19);
    assert.equal(families.parseToolFamilies(undefined), null);
    assert.deepEqual([...families.parseToolFamilies("adb, browser,adb")], ["adb", "browser"]);
    assert.throws(() => families.parseToolFamilies("nope"), /REA_MCP_TOOL_FAMILIES/);
    assert.equal(families.parseCatalogProfile(undefined), "full");
    assert.equal(families.parseCatalogProfile({ REA_MCP_TOOL_CATALOG_PROFILE: "hot-cold" }), "hot-cold");
    assert.throws(() => families.parseCatalogProfile({ REA_MCP_TOOL_CATALOG_PROFILE: "x" }), /REA_MCP_TOOL_CATALOG_PROFILE/);
  });

  it("inventory covers all 304 tools and each tool has a published family", () => {
    const inventory = catalog.defaultToolInventory();
    assert.equal(inventory.length, 304);
    assert.equal(new Set(inventory.map((t) => t.name)).size, 304);
    assert.ok(inventory.every((t) => families.TOOL_FAMILY_IDS.includes(t.family)));
    assert.equal(families.toolFamilyOf("reaplus_adb_devices"), "adb");
    assert.equal(families.toolFamilyOf("reaplus_js_bundle"), "javascript-runtime");
    assert.equal(families.toolFamilyOf("debug_open"), "session");
  });

  it("query pages ranked matches with a bounded load", () => {
    const inventory = catalog.defaultToolInventory();
    const first = catalog.discoverTools(inventory, { query: "adb", limit: 2 });
    assert.equal(first.profile, "full");
    assert.equal(first.inventory_count, 304);
    assert.ok(first.loaded_count <= 2);
    assert.ok(first.total_matches > 2);
    assert.equal(first.next_offset, 2);
    assert.ok(first.tools[0].name.includes("adb"));
    const second = catalog.discoverTools(inventory, { query: "adb", limit: 2, offset: 2 });
    assert.ok(second.tools.every((t) => !first.tools.some((f) => f.name === t.name)));
    assert.match(first.next_step, /discover_tools/);
  });

  it("exact names load full descriptions and reject malformed requests", () => {
    const inventory = catalog.defaultToolInventory();
    const r = catalog.discoverTools(inventory, { names: ["reaplus_adb_devices", "health"] });
    assert.deepEqual(r.tools.map((t) => t.name), ["reaplus_adb_devices", "health"]);
    assert.equal(r.total_matches, 2);
    assert.equal(r.next_offset, null);
    assert.throws(() => catalog.discoverTools(inventory, { names: ["yok-boyle"] }), /unknown tool/);
    assert.throws(() => catalog.discoverTools(inventory, { names: ["health"], query: "adb" }), /Use names alone/);
    assert.throws(() => catalog.discoverTools(inventory, { names: ["health"], offset: 1 }), /Use names alone/);
    assert.throws(() => catalog.discoverTools(inventory, { names: Array.from({ length: 21 }, (_, i) => `t${i}`) }), /at most 20/);
  });

  it("hot-cold profile and family scope restrict discovery without changing the inventory", () => {
    const inventory = catalog.defaultToolInventory();
    const r = catalog.discoverTools(inventory, { query: "adb" }, "hot-cold", new Set(["adb"]));
    assert.equal(r.profile, "hot-cold");
    assert.equal(r.inventory_count, 7);
    assert.ok(r.tools.every((t) => t.family === "adb"));
    assert.equal(catalog.HOT_TOOL_NAMES.size > 0, true);
  });
});
