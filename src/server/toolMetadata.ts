// rea araclari icin SDK yuzeyi metadata'si: outputSchema (dalga 1+2+3+4+D/2) +
// annotations (dalga E/1 ile 141/141: iki kapi araci da salt-okunur kumede).
// Kapsam bilincli olarak sinirli: yalniz gercek donus sekli
// handler govdesinde dogrulanmis araclar sema alir; surec-ici saf hesaplar ve
// (dalga 3) alt surec/ag/yazma etkisi olmayan salt dosya okuyan kopruler
// readOnly isaretlenir. Dosya okusa da alt surec yoklayan araclar
// (dotnet_metadata, browser_har_import) readOnly degil openWorld'dur. Yazan
// araclar destructive, ag/browser/cihaz/surec ve harici arac calistiranlar
// openWorld kumelerindedir. Her zaman kapidan donen sablon (process_compare)
// etkisiz kapidir: annotations alir ama ok:true uretmedigi icin outputSchema
// almaz. pwn_elf_layout ELF okur ve outputSchema tasir. String/dizi donenler
// (best_motor, fallback) nesne semasi alamaz.
// Listede olmayan arac metadata almaz (tahmini siniflandirma yok).
// NOT: annotations, httpPolicy.ts'nin tokensiz-HTTP allowlist'ini beslemez;
// o liste ayri ve aciktir (dosya okuyan araclar oraya sizmaz).
import type { StandardSchemaWithJSON, ToolAnnotations } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { STATIC_PLUS, staticPlusAdlari } from "../rea-domains/static-plus/registry.js";
import { MOBILE_DESTRUCTIVE, MOBILE_OPEN_WORLD, MOBILE_OUTPUT_SCHEMAS, MOBILE_READ_ONLY } from "./mobileTools.js";

export interface ReaToolMetadata {
  outputSchema?: StandardSchemaWithJSON;
  annotations?: ToolAnnotations;
}

// Output semalari: basari (ok:true tasiyanlarda o) sekilleri; SDK isError
// sonuclarini dogrulamaz. Sekiller ilgili handler govdelerindeki donuslerle
// birebirdir; girdi yankisi ya da degisken alanlarda cekirdek alanlar sabitlenir,
// sahte kesinlik (orn. her zaman dolu sandigimiz opsiyonel alan) yapilmaz.
// String/dizi donen araca (reaplus_best_motor, reaplus_fallback) nesne semasi verilmez.
// Hic ok:true uretmeyen kapi araci (reaplus_process_compare) basari sekli
// olmadigi icin sema almaz. reaplus_pwn_elf_layout ELF okudugu icin sema alir.
const OUTPUT_SCHEMAS: Readonly<Record<string, StandardSchemaWithJSON>> = {
  ...Object.fromEntries(STATIC_PLUS.map((t) => [t.ad, t.cikti as unknown as StandardSchemaWithJSON])),
  ...MOBILE_OUTPUT_SCHEMAS,
  // Dalga 1 (pilot)
  reaplus_evm_selector: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ sig: z.string(), kanonik: z.string(), selector: z.string() }) }),
  reaplus_wasm_exports: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ names: z.array(z.string()), modulVar: z.boolean().optional(), kaydedilen: z.boolean().optional() }) }),
  reaplus_evm_disasm: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({
      ops: z.array(
        z.object({
          pc: z.number(),
          opcode: z.string(),
          ad: z.string(),
          operand: z.string().nullable(),
          truncated: z.boolean().optional(),
        }),
      ),
      truncatedOps: z.number(),
    }),
  }),
  reaplus_coverage: z.object({
    ok: z.literal(true),
    arac: z.string(),
    oran: z.number(),
    kalan: z.number(),
  }),
  // Dalga 2: facade saf hesaplar
  // sniffBytes'in ok alani yoktur; tip/motor her kosulda dolu iki dizgidir;
  // makine; >=20 baytlik ELF'te taninan e_machine veya PE'de ARMNT/ARM64 COFF
  // machine icin dolar (opsiyonel; diger turlerde alan hic eklenmez).
  reaplus_sniff: z.object({ tip: z.string(), motor: z.string(), makine: z.string().optional() }),
  // alternatif yalniz bazi araclarda doludur; bosken JSON'da alan hic yoktur.
  reaplus_missing_reason: z.looseObject({
    eksik: z.string(),
    kur: z.string(),
    neden: z.string(),
    alternatif: z.string().optional(),
    kurulu: z.boolean(),
  }),
  // Kayit katmani suggestConfig ciktisini {snippet} olarak sarar.
  reaplus_config_suggest: z.looseObject({ snippet: z.string() }),
  reaplus_doctor_probe: z.object({
    ok: z.literal(true),
    tool: z.literal("reaplus_doctor_probe"),
    summary: z.string(),
    details: z.looseObject({ platform: z.string(), engines: z.array(z.looseObject({ id: z.string(), installed: z.boolean() })), installed: z.array(z.string()), missing: z.array(z.string()) }),
  }),
  reaplus_readiness: z.object({
    ok: z.literal(true),
    arac: z.string(),
    skor: z.number(),
    seviye: z.enum(["hazir", "kismi", "eksik"]),
    eksik: z.array(z.string()),
  }),
  // Dalga 2: wasm/evm/dos/go/aot saf parser ve metin taramalari
  reaplus_wasm_sections: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sihir: z.string(),
      versiyon: z.number(),
      sections: z.array(z.object({
        id: z.number(), ad: z.string(), boyut: z.number(), unknown: z.boolean().optional(),
      })),
      exports: z.array(z.object({ ad: z.string(), tur: z.string() })),
      bilinmeyenBolumler: z.array(z.number()),
    }),
  }),
  reaplus_wasm_imports: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      imports: z.array(z.object({ modul: z.string(), ad: z.string(), tur: z.string() })),
      bolumSayisi: z.number(),
      recorded: z.boolean(),
      bilinmeyenBolumler: z.array(z.number()),
    }),
  }),
  reaplus_evm_stats: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ opSayisi: z.number(), pushSayisi: z.number(), jumpSayisi: z.number(), tahminiFonksiyon: z.number(), truncatedOps: z.number() }) }),
  reaplus_evm_selectors: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ adaylar: z.array(z.string()), blokSayisi: z.number(), truncatedOps: z.number(), yontem: z.string() }) }),
  reaplus_dos_mz: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ eLfanew: z.number().nullable(), cs_ip: z.string(), ss_sp: z.string(), reloc_sayisi: z.number(), relocations: z.array(z.string()) }) }),
  reaplus_dos_int21: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ hits: z.number(), cagrilar: z.array(z.object({ offset: z.number(), ah: z.string().nullable() })), truncated: z.boolean() }) }),
  reaplus_mips_funcs: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ jal: z.number(), endian: z.enum(["be", "le"]), fonksiyonlar: z.array(z.string()) }) }),
  reaplus_dos_psp: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      int20: z.string(),
      memTop: z.number(),
      dagitici: z.string(),
      fcb1: z.string(),
      fcb2: z.string(),
      cmdLen: z.number(),
      cmdline: z.string(),
    }),
  }),
  // go directive satiri yoksa ver alani JSON'da dusurulur.
  reaplus_go_module: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ mod: z.string(), ver: z.string().optional(), require: z.array(z.object({ yol: z.string(), surum: z.string(), dolayli: z.boolean() })), replace: z.array(z.object({ eski: z.string(), yeni: z.string() })) }) }),
  reaplus_go_version: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ version: z.string() }),
  }),
  reaplus_pwn_gadgets: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ n: z.number(), gadgets: z.array(z.looseObject({ text: z.string() })) }) }),
  // ELF başlık + program başlığı. machine yalnız tanınan e_machine'de vardır.
  // nx GNU_STACK yoksa null; relro DYNAMIC okunamazsa unknown.
  reaplus_pwn_elf_layout: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      class: z.union([z.literal(32), z.literal(64)]),
      endian: z.enum(["little", "big"]),
      e_type: z.enum(["ET_REL", "ET_EXEC", "ET_DYN", "ET_CORE", "unknown"]),
      e_machine: z.number(),
      machine: z.string().optional(),
      pie: z.boolean(),
      nx: z.boolean().nullable(),
      relro: z.enum(["full", "partial", "none", "unknown"]),
      loads: z.number(),
      notes: z.array(z.object({ name: z.string(), type: z.number(), desc_size: z.number() })),
      needed: z.array(z.string()),
      unwind: z.object({
        present: z.boolean(), offset: z.number().nullable(), size: z.number().nullable(), fde_count: z.number().nullable(),
      }),
    }),
  }),
  reaplus_session_snapshot: z.object({
    ok: z.literal(true),
    arac: z.string(),
    session_id: z.string(),
    engine: z.string(),
    createdAt: z.string(),
    event: z.object({
      after: z.number(), limit: z.number(), tail: z.boolean(),
      retainedFrom: z.number().nullable(), latestSeq: z.number().nullable(),
      events: z.array(z.object({ seq: z.number(), at: z.string(), kind: z.string(), data: z.unknown() })),
      total_after: z.number(), next_after: z.number().nullable(),
      truncated: z.boolean(), gap: z.boolean(),
    }),
  }),
  reaplus_app_graph: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      nodes: z.array(z.object({ id: z.string(), kind: z.string().nullable() })),
      edges: z.array(z.object({ from: z.string(), to: z.string(), kind: z.string().nullable() })),
      node_count: z.number(),
      edge_count: z.number(),
      dangling_edges: z.number(),
      routes: z.array(z.string()),
      components: z.number(),
      top_hubs: z.array(z.object({ id: z.string(), degree: z.number() })),
    }),
  }),
  reaplus_obligation_summary: z.object({
    total: z.number(),
    durumlar: z.record(z.string(), z.number()),
    coverage_percent: z.number(),
    acik_bulgular: z.array(z.string()),
    kapatildi: z.boolean(),
  }),
  reaplus_ghidra_apply_signature: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    addr: z.string(),
    sonuc: z.record(z.string(), z.unknown()),
    kalici: z.boolean().optional(),
  }),
  reaplus_ghidra_define_type: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    sonuc: z.record(z.string(), z.unknown()),
  }),
  reaplus_ghidra_batch_decompile: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    sonuclar: z.array(z.object({
      addr: z.string(), ok: z.boolean(), kod: z.string().optional(), hata: z.string().optional(),
    })),
  }),
  reaplus_release_exposure: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      findings: z.array(z.object({
        kind: z.string(), name: z.string().nullable(), file: z.string().nullable(),
        line: z.number(), offset: z.number(), redacted: z.string(),
      })),
      counts: z.record(z.string(), z.number()),
      truncated_scan: z.boolean(),
      scanned_files: z.number(),
      no_exposure_observed_in_assessed_checks: z.boolean().nullable(),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
    }),
  }),
  reaplus_analysis_settings: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      settings: z.object({
        sessionTtlEnabled: z.boolean().nullable(), sessionTtlMs: z.number().nullable(),
        httpRateLimitPerMin: z.number().nullable(), httpMaxConcurrent: z.number().nullable(),
        outputSchemaProfile: z.string().nullable(),
        sessionQueueEnabled: z.boolean(), sessionQueueMaxDepth: z.number().nullable(), sessionQueueTimeoutMs: z.number().nullable(),
        toolsetProfiles: z.array(z.string()).nullable(), toolFamilies: z.array(z.string()).nullable(),
        catalogProfile: z.string().nullable(), asyncJobsEnabled: z.boolean(),
      }),
      errors: z.array(z.object({ section: z.string(), error: z.string() })),
    }),
  }),
  reaplus_analysis_settings_validate: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      valid: z.boolean(),
      results: z.array(z.object({ key: z.string(), valid: z.boolean(), error: z.string().nullable() })),
    }),
  }),
  reaplus_guided_workflows: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      workflows: z.array(z.object({
        id: z.string(), title: z.string(), summary: z.string(),
        steps: z.array(z.object({ tool: z.string(), purpose: z.string(), arguments_template: z.record(z.string(), z.unknown()).optional() })),
      })),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
    }),
  }),
  reaplus_kuna_selection: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kurulu: z.boolean(),
    yol: z.string().nullable(),
    hedef: z.string(),
    hedef_turu: z.enum(["pe", "elf", "unknown"]),
    secilen: z.enum(["kuna", "fallback", "undecided"]),
    fallback_engine: z.string().nullable(),
    neden: z.string(),
  }),
  reaplus_kuna_caps: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kurulu: z.boolean(),
    yol: z.string().nullable(),
    surum: z.string().nullable(),
    neden: z.string(),
  }),
  reaplus_ida_hexrays_caps: z.looseObject({ ok: z.literal(true), arac: z.string(), kurulu: z.boolean(), yol: z.string().nullable(), protocol: z.literal("hexrays"), decompiler: z.boolean().nullable(), neden: z.string() }),
  reaplus_pe_overlay: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    details: z.object({
      overlay_offset: z.number(),
      overlay_size: z.number(),
      certificate: z.object({
        present: z.boolean(), offset: z.number(), size: z.number(),
        revision: z.number().nullable(), type: z.number().nullable(),
      }),
      load_config: z.object({
        present: z.boolean(), rva: z.number(), size: z.number(), timedatestamp: z.number().nullable(),
      }),
    }),
  }),
  reaplus_macho_function_starts: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ count: z.number(), addresses: z.array(z.number()), truncated: z.boolean(), base: z.number() }) }),
  reaplus_aot_objc: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ sample: z.array(z.string()) }) }),
  reaplus_aot_swift: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ mangled: z.number(), sample: z.array(z.string()) }) }),
  // Dalga 2: javascript/diff/recon/crash saf metin isleyiciler
  // WP-27-B: sourcemap artik details tasir (indexli bolum yollari + mappingsDurum).
  reaplus_js_sourcemap: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      kind: z.enum(["basic", "indexed", "unknown"]),
      version: z.number().nullable(),
      sources: z.array(z.string()),
      mappingsDurum: z.enum(["present", "unknown"]),
      mappingsChars: z.number(),
      lookup: z.record(z.string(), z.unknown()).optional(),
      sections: z.array(z.object({
        kind: z.enum(["basic", "indexed", "unknown"]),
        version: z.number().nullable(),
        sources: z.array(z.string()),
        mappingsDurum: z.enum(["present", "unknown"]),
        mappingsChars: z.number(),
        offset: z.object({ line: z.number(), column: z.number() }).optional(),
        path: z.string().optional(),
        not: z.string().optional(),
        sections: z.array(z.any()).optional(),
      })).optional(),
      offset: z.object({ line: z.number(), column: z.number() }).optional(),
      path: z.string().optional(),
      not: z.string().optional(),
    }),
  }),
  reaplus_js_bundle: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()).optional() }),
  reaplus_diff_match: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      matched: z.array(z.object({ from: z.string(), to: z.string(), score: z.number() })),
    }),
  }),
  reaplus_diff_summary: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ added: z.number(), removed: z.number(), changed: z.number(), added_names: z.array(z.string()), removed_names: z.array(z.string()) }) }),
  reaplus_recon_funcs: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ subs: z.array(z.string()), fns: z.array(z.string()), imzalar: z.array(z.object({ ad: z.string(), donus: z.string(), parametreler: z.string(), tanim: z.boolean() })) }) }),
  reaplus_recon_harness: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ caseId: z.string(), harness: z.string(), cagrilan: z.array(z.string()), stublar: z.array(z.string()) }) }),
  reaplus_recon_tag: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ caseId: z.string(), note: z.string() }) }),
  reaplus_crash_timeline: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ lines: z.array(z.string()) }),
  }),
  reaplus_crash_hint: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.looseObject({ top: z.string(), topN: z.number(), ipuclari: z.array(z.string()) }),
  }),
  // Dalga 2: behavior/managed/typedef saf JSON isleyiciler
  // sirali, girdideki olay nesnelerinin kendisidir: cekirdek alanlar sabit,
  // cagiranin ek alanlari looseObject ile serbest birakilir.
  reaplus_behavior_timeline: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sıralı: z.array(
        z.looseObject({
          kaynak: z.string(),
          zaman: z.union([z.number(), z.string()]),
          detay: z.string(),
        }),
      ),
      sayılar: z.record(z.string(), z.number()),
      top_api: z.array(z.object({ ad: z.string(), n: z.number() })),
      ilk: z.string(),
      son: z.string(),
    }),
  }),
  reaplus_dosya_izi: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      yazilanDosyalar: z.array(z.string()),
      okunanDosyalar: z.array(z.string()),
    }),
  }),
  reaplus_registry_izi: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.looseObject({ yazilanAnahtarlar: z.array(z.string()), silinenAnahtarlar: z.array(z.string()) }),
  }),
  reaplus_managed_compare: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({
      eklenen: z.array(z.object({ ad: z.string(), imza: z.string() })),
      silinen: z.array(z.object({ ad: z.string(), imza: z.string() })),
      imzaDegisen: z.array(z.object({ ad: z.string(), imza: z.string() })),
    }),
  }),
  reaplus_managed_verify: z.looseObject({ ok: z.literal(true), arac: z.string(), ozet: z.string(), detay: z.looseObject({ eksik: z.array(z.string()), fazla: z.array(z.string()) }) }),
  reaplus_typedef_oner: z.object({
    ok: z.literal(true),
    arac: z.string(),
    sayi: z.number(),
    oneriler: z.array(
      z.object({
        api: z.string(),
        reg: z.string(),
        oneri: z.string(),
        kaynak: z.enum(["imza", "yayilim"]),
      }),
    ),
  }),
  // Kayitli crash notu metin parse'i (hedef calistirilmaz; sema sekli sabittir).
  reaplus_crash_kayit_parse: z.object({
    ok: z.literal(true),
    arac: z.string(),
    sinyal: z.string(),
    threadSayisi: z.number(),
    threadler: z.array(
      z.object({ baslik: z.string(), frameSayisi: z.number(), frameler: z.array(z.string()) }),
    ),
    registerlar: z.array(z.string()),
  }),
  reaplus_crash_ozet: z.object({
    ok: z.literal(true),
    arac: z.string(),
    sinyal: z.string(),
    threadSayisi: z.number(),
    ilkFrame: z.string(),
    registerSayisi: z.number(),
  }),
  // Dalga 3: surec-ici saf hesap/donusumler (dosya/alt surec yok)
  reaplus_crash_append: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.looseObject({ count: z.number(), olaylar: z.array(z.unknown()) }),
  }),
  // Alt sonuclarin kendi ok'leri degiskendir; cekirdek yalniz ok bayragidir.
  reaplus_mips_psp_profile: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      dos: z.looseObject({ ok: z.boolean() }),
      mips: z.looseObject({ ok: z.boolean() }),
      iskelet: z.literal(true),
      elf: z.object({ machine: z.number(), entry: z.number(), flags: z.number(), endian: z.string() }).optional(),
    }),
  }),
  reaplus_aot_detect: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ hit: z.array(z.string()) }) }),
  reaplus_aot_profile: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      aot: z.looseObject({ ok: z.boolean() }),
      objc: z.looseObject({ ok: z.boolean() }),
      swift: z.looseObject({ ok: z.boolean() }),
      iskelet: z.literal(true),
      clr: z.object({ major: z.number(), minor: z.number(), flags: z.number(), entryPoint: z.number() }).optional(),
    }),
  }),
  reaplus_firmware_handoff: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    handoff: z.string(),
    details: z.record(z.string(), z.unknown()).optional(),
  }),
  // Yoklama raporu her platformda basariyla doner.
  reaplus_firmware_caps: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.record(z.string(), z.unknown()).optional(),
  }),
  reaplus_process_caps: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    kayıt: z.object({
      komut: z.string(),
      args: z.array(z.string()),
      kanal: z.enum(["pty", "pipe"]),
      süre_ms: z.number(),
      çıkış_kodu: z.number().nullable(),
      stdout_sha256_kısa: z.string(),
    }),
    details: z.object({ platform: z.string(), pipe: z.boolean(), pty: z.boolean(), default_timeout_ms: z.number(), max_buffer_bytes: z.number(), max_reply_bytes_per_stream: z.number() }),
  }),
  // items/retained cagiran girdisinin yansisidir: eleman sekli sabitlenmez.
  reaplus_evidence_bundle: z.object({
    digest: z.string(),
    tools_sha256: z.string(),
    items: z.array(z.unknown()),
    retained: z.array(z.unknown()),
  }),
  reaplus_evidence_verify: z.object({ ok: z.literal(true) }),
  // Kurulumda tum halkalar "acik" ve bos kod/test ile dogar, defter aciktir.
  reaplus_obligation_ledger: z.object({
    ledger_id: z.string(),
    tools_sha256: z.string(),
    evidence_digest: z.string(),
    links: z.array(
      z.object({
        bulgu: z.string(),
        kod: z.string(),
        test: z.string(),
        durum: z.string(),
      }),
    ),
    kapatıldı: z.literal(false),
  }),
  // Gelen defter spread ile tasinir: kok ve halka elemanlari serbest, yalniz
  // links dizisinin varligi (advance/close'un isledigi alan) sabittir.
  reaplus_obligation_advance: z.looseObject({ links: z.array(z.unknown()) }),
  reaplus_obligation_verify: z.object({
    ok: z.literal(true),
    eksik: z.array(z.string()),
  }),
  reaplus_obligation_close: z.looseObject({
    links: z.array(z.unknown()),
    kapatıldı: z.literal(true),
  }),
  reaplus_managed_import: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({
      kayit: z.literal("reconstruction"),
      esleme: z.array(z.object({ bulgu: z.string(), uye: z.string() })),
    }),
  }),
  reaplus_fs_diff: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    kayıt: z.object({
      eklenen: z.array(z.string()),
      silinen: z.array(z.string()),
      değişen: z.array(z.string()),
    }),
  }),
  // cizelge, timeline'in sirali olaylaridir (behavior_timeline ile ayni desen).
  reaplus_behavior_full: z.object({
    ok: z.literal(true),
    tool: z.string(),
    cizelge: z.array(
      z.looseObject({
        kaynak: z.string(),
        zaman: z.union([z.number(), z.string()]),
        detay: z.string(),
      }),
    ),
    ozet: z.string(),
    bulgular: z.array(z.string()),
  }),
  // Dalga 3: salt dosya/dizin okuyan saf kopruler (alt surec yok; jadx uclusu
  // decompile ciktisini tarar, jadx kosmaz)
  reaplus_jadx_methods: z.object({
    ok: z.literal(true),
    arac: z.string(),
    methodlar: z.array(z.object({ sinif: z.string(), method: z.string(), satir: z.number() })),
    toplam: z.number(), offset: z.number(), limit: z.number(), next_offset: z.number().nullable(), truncated: z.boolean(),
  }),
  reaplus_jadx_xrefs: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kayitlar: z.array(
      z.object({ dosya: z.string(), satir: z.number(), metin: z.string() }),
    ),
    toplam: z.number(), offset: z.number(), limit: z.number(), next_offset: z.number().nullable(), truncated: z.boolean(),
  }),
  reaplus_jadx_class_view: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    sinif: z.string(),
    details: z.object({
      dosya: z.string(),
      sinif: z.string(),
      alanlar: z.array(z.record(z.string(), z.unknown())),
      metodlar: z.array(z.record(z.string(), z.unknown())),
      fields: z.array(z.record(z.string(), z.unknown())),
      methods: z.array(z.record(z.string(), z.unknown())),
      fields_page: z.record(z.string(), z.unknown()),
      methods_page: z.record(z.string(), z.unknown()),
    }),
  }),
  reaplus_jadx_method_view: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    sinif: z.string(),
    yontem: z.string(),
    details: z.object({
      dosya: z.string(),
      sinif: z.string(),
      ad: z.string(),
      imza: z.string(),
      satir: z.number(),
      govdeVarMi: z.boolean(),
      not: z.string().optional(),
      asiri_yuklemeler: z.array(z.string()).optional(),
      body: z.array(z.object({ no: z.number(), metin: z.string() })),
      page: z.record(z.string(), z.unknown()),
    }),
  }),
  reaplus_android_jni: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      natives: z.array(z.object({
        table: z.string(), name: z.string(), signature: z.string(), offset: z.number(), call_offset: z.number().optional(),
      })),
      exports: z.array(z.object({ symbol: z.string(), offset: z.number() })),
      libraries: z.array(z.object({ name: z.string(), offset: z.number() })),
      unknown: z.array(z.record(z.string(), z.unknown())),
      counts: z.object({ natives: z.number(), exports: z.number(), libraries: z.number(), unknown: z.number() }),
      truncated: z.object({ natives: z.boolean(), exports: z.boolean(), libraries: z.boolean(), unknown: z.boolean() }),
    }),
  }),
  reaplus_apktool_resources: z.object({
    ok: z.literal(true),
    arac: z.string(),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      proje: z.string(),
      seciliLocale: z.string().nullable(),
      locales: z.array(z.record(z.string(), z.unknown())),
      page: z.record(z.string(), z.unknown()),
      truncated: z.object({ locales: z.boolean() }),
    }),
  }),
  reaplus_jadx_read: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    toplam_satir: z.number(),
    satirlar: z.array(z.string()),
    offset: z.number(), next_offset: z.number().nullable(),
  }),
  reaplus_flutter_aot_header: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      magic: z.string(), magic_kind: z.string(), offset: z.number(),
      version: z.number().nullable(), simulator: z.boolean().nullable(),
      snapshot_kind: z.number().nullable(), snapshot_kind_name: z.string().nullable(),
      version_hash: z.string().nullable(), features: z.array(z.string()),
      unknown_fields: z.array(z.string()),
    }),
  }),
  reaplus_jeb_units: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      units: z.array(z.object({ name: z.string(), type: z.string() })),
      unknown: z.array(z.record(z.string(), z.unknown())),
      truncated: z.boolean(),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
    }),
  }),
  reaplus_flutter_scan: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    dartMi: z.literal(true),
    tur: z.string(),
    buildId: z.string().nullable(),
    motor: z.string().nullable(),
  }),
  reaplus_flutter_payload: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    izler: z.array(z.string()),
  }),
  reaplus_flutter_snapshot: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    dartMi: z.literal(true),
    tur: z.string(),
    magic: z.array(z.string()),
    izolasyon: z.object({ vm: z.boolean(), isolate: z.boolean(), talimat: z.boolean() }),
    dartSurumu: z.string().nullable(),
    details: z.object({
      build_identity: z.object({
        artifacts: z.array(z.string()),
        aot_header: z.object({ version: z.number().nullable(), simulator: z.boolean().nullable(), snapshot_kind: z.number().nullable(), snapshot_kind_name: z.string().nullable(), version_hash: z.string().nullable(), features: z.array(z.string()) }).nullable(),
        unknown_fields: z.array(z.string()),
      }),
    }),
  }),
  reaplus_flutter_blutter: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    izler: z.array(z.string()),
  }),
  reaplus_macho_info: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sihir: z.string().optional(),
      cputype: z.number().optional(),
      cpusubtype: z.number().optional(),
      arch: z.string().optional(),
      is64: z.boolean().optional(),
      filetype: z.number().optional(),
      filetype_ad: z.string().optional(),
      ncmds: z.number().optional(),
      sizeofcmds: z.number().optional(),
      fat: z.boolean(),
      nfat: z.number().optional(),
      mimariler: z.array(z.unknown()).optional(),
      sinirli: z.boolean(),
      otool: z.unknown().optional(),
    }),
  }),
  reaplus_macho_loads: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sihir: z.string(),
      fat: z.boolean(),
      arch: z.string().optional(),
      mimariler: z.array(z.unknown()).optional(),
      sayi: z.number(),
      komutlar: z.array(z.unknown()),
      sinirli: z.boolean(),
    }),
  }),
  reaplus_macho_otool: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ cikti: z.string(), satir: z.number() }),
  }),
  reaplus_macho_objc: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ sihir: z.string().optional(), arch: z.string().optional(), objc: z.string(), siniflar: z.array(z.string()), sinifSayisi: z.number(), kategoriler: z.array(z.string()), kategoriSayisi: z.number(), metotlar: z.array(z.object({ sinif: z.string(), ornek: z.array(z.string()), sinifMetotlari: z.array(z.string()) })).optional(), sinirli: z.boolean(), not: z.string() }) }),
  reaplus_macho_classdump: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ cikti: z.string(), satir: z.number() }),
  }),
  reaplus_il2cpp_methods: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), surum: z.number(), metodSayisi: z.number(), imzalar: z.array(z.unknown()), imzaSayisi: z.number(), sinirli: z.boolean(), not: z.string() }),
  reaplus_go_buildinfo: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ buildid: z.string().nullable(), goSurumu: z.string().nullable(), modul: z.string().nullable(), anaModul: z.unknown().nullable(), moduller: z.array(z.unknown()), modulSayisi: z.number(), sinirli: z.boolean(), not: z.string() }) }),
  reaplus_il2cpp_metadata: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), surum: z.number(), sinifSayisi: z.number(), metodSayisi: z.number(), goruntuSayisi: z.number(), assemblySayisi: z.number(), ozet: z.string(), not: z.string() }),
  reaplus_il2cpp_dump: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    cikti: z.string(),
    dosyaSayisi: z.number(),
    ozet: z.string(),
    log: z.string(),
  }),
  reaplus_go_funclines: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ fonksiyonlar: z.array(z.string()), dosyaSatir: z.array(z.string()), esleme: z.array(z.looseObject({ fonksiyon: z.string().nullable(), dosya: z.string(), satir: z.number() })), eslemeNotu: z.string() }) }),
  reaplus_go_goresym: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ cikti: z.string() }) }),
  reaplus_bindiff_fonksiyonlar: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    bicim: z.enum(["pe", "elf"]),
    sembollu: z.boolean(),
    fonksiyonlar: z.array(z.unknown()),
    sayi: z.number(),
    istatistik: z.object({ okunanBayt: z.number(), azamiBellekBayt: z.number() }),
  }),
  reaplus_bindiff_karsilastir: z.object({
    ok: z.literal(true),
    arac: z.string(),
    eski: z.string(),
    yeni: z.string(),
    eklenen: z.array(z.unknown()),
    cikarilan: z.array(z.unknown()),
    degisen: z.array(z.unknown()),
    aynen: z.array(z.string()),
    ozet: z.object({ eklenen: z.number(), cikarilan: z.number(), degisen: z.number(), aynen: z.number() }),
    istatistik: z.object({ okunanBayt: z.number(), azamiBellekBayt: z.number() }),
  }),
  reaplus_apple_macho: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ sihir: z.string(), fatMi: z.boolean(), dyld: z.array(z.string()) }) }),
  // Iki anahtardan biri dolu olabilir; her biri tek basina null olabilir.
  // anahtarTipleri katki alan: degerler ham metin (integer/real kayipsiz), opsiyoneldir.
  reaplus_apple_plist: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ bundleId: z.string().nullable(), executable: z.string().nullable(), anahtarTipleri: z.record(z.string(), z.object({ tip: z.enum(["string", "integer", "real", "boolean"]), deger: z.string() })).optional(), bicim: z.enum(["binary", "xml"]).optional() }) }),
  reaplus_apple_bundle: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ macos: z.boolean(), frameworks: z.number(), plist: z.string().nullable(), kok: z.number(), bundleId: z.string().nullable(), anaIkili: z.object({ yol: z.string(), mimariler: z.array(z.string()), filetype: z.string().nullable() }).nullable() }) }),
  reaplus_hap_liste: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    dosyalar: z.array(z.string()),
    sayi: z.number(),
  }),
  reaplus_hap_manifest: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    kaynak: z.string(),
    bundleName: z.string(),
    version: z.string(),
  }),
  reaplus_pe_info: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    machine: z.number(),
    machine_hex: z.string(),
    bit: z.enum(["64", "32"]),
    section_sayisi: z.number(),
    entry: z.number(),
    entry_hex: z.string(),
  }),
  // not yalniz import dizini yokken gelen erken basari seklindedir.
  reaplus_pe_imports: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), dlls: z.array(z.string()), gecikmeli_dlls: z.array(z.string()), fonksiyonlar: z.array(z.string()), sayi: z.number(), toplam: z.number(), offset: z.number(), truncated: z.boolean(), not: z.string().optional() }),
  reaplus_pe_sections: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), sayi: z.number(), bolumler: z.array(z.looseObject({ ad: z.string(), vsize: z.number(), vaddr: z.number(), raw_ofset: z.number(), raw_boyut: z.number(), entropi: z.number() })) }),
  reaplus_dos_com: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ boyut: z.number(), com: z.literal(true) }) }),
  reaplus_hopper_tara: z.looseObject({ ok: z.literal(true), arac: z.string(), hedef: z.string(), desen: z.string(), regex: z.boolean(), sayi: z.number(), eslesmeler: z.array(z.object({ satir: z.number(), offset: z.number(), eslesen: z.string(), metin: z.string() })) }),
  reaplus_ida_flirt: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    eslesmeler: z.array(z.string()),
    surumler: z.array(z.string()),
    sayi: z.number(),
    method: z.literal("string-heuristic"),
    guven: z.number(),
    kutuphane: z.string(),
    idaMevcut: z.boolean(),
    not: z.string(),
  }),
  reaplus_fs_snapshot: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    kayıt: z.object({
      dizin: z.string(),
      dosyalar: z.record(
        z.string(),
        z.object({ boyut: z.number(), mtime: z.number(), sha256: z.string().optional() }),
      ),
    }),
  }),
  reaplus_js_require: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      graf: z.record(z.string(), z.array(z.string())),
      cozumleme: z.record(
        z.string(),
        z.record(
          z.string(),
          z.object({
            tur: z.enum(["relative", "builtin", "scoped", "bare", "url"]),
            cozum: z.string().optional(),
          }),
        ),
      ).optional(),
      eksik: z.array(z.string()).optional(),
    }),
  }),
  reaplus_js_export_shape: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      fonksiyonlar: z.array(z.string()),
      siniflar: z.array(z.string()),
      defaultVarMi: z.boolean(),
      cjsExportlar: z.array(z.string()).optional(),
      esmExportlar: z.array(z.string()).optional(),
      yenidenExportlar: z.array(z.object({ kaynak: z.string(), ad: z.string() })).optional(),
    }),
  }),
  reaplus_investigate: z.object({
    ok: z.literal(true),
    arac: z.string(),
    tip: z.string(),
    motor: z.string(),
    skor: z.number(),
    yedekler: z.array(z.string()),
    plan: z.array(
      z.object({ adim: z.number(), tool: z.string(), neden: z.string(), args: z.record(z.string(), z.unknown()).optional() }),
    ),
    motor_kurulu: z.boolean(),
    intelligence: z.record(z.string(), z.unknown()).optional(),
  }),
  reaplus_pdb_yolu: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    pdb: z.string(),
    guid: z.string(),
    yas: z.number(),
  }),
  reaplus_pdb_indir: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    pdb: z.string(),
    guid: z.string(),
    yas: z.number(),
    yol: z.string(),
    url: z.string(),
    cache: z.boolean(),
  }),
  reaplus_dwarf_ozet: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    unitSayisi: z.number(),
    subprogramSayisi: z.number(),
    fonksiyonAdlari: z.array(z.string()),
  }),
  reaplus_scan_repo: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      dosyalar: z.array(
        z.object({ yol: z.string(), tip: z.string(), motor: z.string() }),
      ),
      tipler: z.record(z.string(), z.number()),
      planlar: z.array(
        z.object({ dosya: z.string(), motor: z.string(), neden: z.string(), arac: z.string() }),
      ),
    }),
  }),
  reaplus_scan_repo_paralel: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    iptalEdildi: z.boolean(),
    details: z.object({
      dosyalar: z.array(
        z.object({ yol: z.string(), tip: z.string(), motor: z.string() }),
      ),
      tipler: z.record(z.string(), z.number()),
      planlar: z.array(
        z.object({ dosya: z.string(), motor: z.string(), neden: z.string(), arac: z.string() }),
      ),
      hatalar: z.array(
        z.object({ yol: z.string(), hata: z.string() }),
      ),
    }),
  }),
  reaplus_pcap_packets: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      header: z.object({
        magic: z.string(), endian: z.enum(["little", "big"]), nanoseconds: z.boolean(),
        version_major: z.number(), version_minor: z.number(), snaplen: z.number(), linktype: z.number(),
      }),
      packets: z.array(z.object({
        index: z.number(), ts_sec: z.number(), ts_frac: z.number(), caplen: z.number(), origlen: z.number(), offset: z.number(),
        family: z.string().nullable(), src_ip: z.string().nullable(), dst_ip: z.string().nullable(),
        protocol: z.number().nullable(), src_port: z.number().nullable(), dst_port: z.number().nullable(),
        seq: z.number().nullable(), bytes_limited: z.boolean(),
      })),
      total_packets: z.number(),
      total_bytes: z.number(),
      truncated: z.object({ packets: z.boolean(), bytes: z.boolean(), scan: z.boolean() }),
      limits: z.object({
        max_packets: z.number(), max_captured_bytes_per_packet: z.number(), total_scan_cap: z.number(),
      }),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
      signal_coverage: z.object({ supported: z.boolean(), reason: z.string().optional() }),
    }),
  }),
  reaplus_pcap_oku: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      akisSayisi: z.number(),
      paketSayisi: z.number(),
      akislar: z.array(z.unknown()),
      sinirli: z.boolean(),
      tshark: z.boolean(),
      offset: z.number(), next_offset: z.number().nullable(), kesik: z.boolean(),
    }),
  }),
  reaplus_android_dinamik_recete: z.object({
    ok: z.literal(true),
    arac: z.string(),
    recete: z.object({
      surum: z.number(),
      ad: z.string(),
      calistirma: z.string(),
      adimlar: z.array(z.unknown()),
    }),
    yoklama: z.object({ paket: z.string(), adb: z.boolean(), emulator: z.boolean(), avdler: z.array(z.string()), bagli_cihazlar: z.array(z.string()), frida: z.boolean(), objection: z.boolean() }).optional(),
  }),
  reaplus_android_recete_dogrula: z.object({
    ok: z.literal(true),
    arac: z.string(),
    adim_sayisi: z.number(),
  }),
  // Dalga 3: alt surec yoklayan ama basari sekli sabit kopruler (annotations'ta
  // openWorld; sema canli cagrida degil yalniz handler govdesinden dogrulandi)
  reaplus_dotnet_metadata: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), clr: z.literal(true), assembly: z.string().nullable().optional(), referanslar: z.array(z.object({ ad: z.string(), surum: z.string() })).optional(), methods: z.array(z.string()).optional(), not: z.string() }),
  reaplus_browser_har_import: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      entries: z.number(),
      requests: z.number(),
      responses: z.number(),
      file: z.string(),
      offline: z.boolean(),
      retained: z.object({
        total_entries: z.number(),
        counts_by_mime: z.record(z.string(), z.number()),
        counts_by_type: z.record(z.string(), z.number()),
        credential_header_names: z.array(z.string()),
        headers_scanned: z.number(),
      }),
      detail: z.enum(["summary", "complete"]),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
    }),
  }),
  reaplus_browser_targets: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      endpoint: z.string(),
      count: z.number(),
      targets: z.array(z.object({ id: z.string(), type: z.string(), title: z.string(), url: z.string() })),
      truncated: z.boolean(),
    }),
  }),
  // İki mod: HAR (added/removed/changed) ve PNG (piksel/bölge farkı).
  reaplus_browser_compare: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.union([
      z.object({
        added: z.array(z.string()),
        removed: z.array(z.string()),
        changed: z.array(z.record(z.string(), z.unknown())),
        truncated: z.object({ added: z.boolean(), removed: z.boolean(), changed: z.boolean() }),
        limits: z.object({ offset: z.number(), limit: z.number() }),
        files: z.object({ a: z.string(), b: z.string() }),
      }),
      z.looseObject({ dimensions_match: z.boolean(), changed_pixels: z.number(), total_pixels: z.number() }),
    ]),
  }),
  // Dalga 4: harici arac koprulerinin sabit basari sekilleri. Sekiller yalniz
  // handler govdelerindeki ok:true donuslerinden turetilir; kapida donen
  // ok:false sonuclari SDK tarafindan semayla dogrulanmaz. Degisken icerikli
  // listelerde cekirdek alanlar sabitlenir, icerik z.unknown() kalir.
  reaplus_ghidra_analyze: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), log: z.string() }),
  reaplus_ghidra_funcs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), fonksiyonlar: z.array(z.unknown()) }),
  reaplus_ghidra_decompile: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), kod: z.string() }),
  reaplus_ghidra_xrefs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), xrefs: z.array(z.unknown()) }),
  reaplus_ghidra_strings: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), strings: z.array(z.unknown()) }),
  reaplus_ghidra_disasm: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), sayi: z.number(),
    talimatlar: z.array(z.object({ addr: z.string(), mnemonic: z.string(), bytes: z.string(), length: z.number(), text: z.string() })),
    kod: z.string(),
  }),
  reaplus_ghidra_vt: z.object({
    ok: z.literal(true), arac: z.string(), eski: z.string(), yeni: z.string(),
    eklenen: z.array(z.object({ name: z.string(), entry: z.string(), size: z.number() })),
    silinen: z.array(z.object({ name: z.string(), entry: z.string(), size: z.number() })),
    degisen: z.array(z.object({ name: z.string(), eskiEntry: z.string(), yeniEntry: z.string(), eskiBoyut: z.number(), yeniBoyut: z.number() })),
    tasinan: z.array(z.object({ eskiAd: z.string(), yeniAd: z.string(), eskiEntry: z.string(), yeniEntry: z.string() })),
    ozet: z.object({ eklenen: z.number(), silinen: z.number(), degisen: z.number(), tasinan: z.number() }),
  }),
  reaplus_ghidra_trace: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    sonuc: z.object({ trace: z.string(), bolge: z.string(), yazilan: z.number(), adresSayisi: z.number(), dogrulama: z.record(z.string(), z.boolean()), tamam: z.boolean() }),
  }),
  reaplus_cutter_funcs: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    fonksiyonlar: z.array(z.object({ ad: z.string().optional(), offset: z.number().optional(), boyut: z.number().optional() })),
  }),
  reaplus_cutter_disasm: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), ops: z.array(z.unknown()) }),
  reaplus_cutter_xrefs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), xrefs: z.array(z.unknown()) }),
  reaplus_cutter_strings: z.looseObject({ ok: z.literal(true), arac: z.string(), hedef: z.string(), strings: z.array(z.unknown()), toplam: z.number(), offset: z.number(), truncated: z.boolean() }),
  reaplus_cutter_decompile: z.looseObject({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), kaynak: z.enum(["pdg", "pdc", "r2-pdc", "pdf"]), kod: z.string(), not: z.string().optional() }),
  reaplus_cutter_caps: z.looseObject({ ok: z.literal(true), arac: z.string(), surum: z.string(), pdc: z.boolean(), motorlar: z.object({ pdg: z.boolean(), pdc: z.boolean(), r2_pdc: z.boolean() }) }),
  reaplus_apktool_decode: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), ciktiDir: z.string() }),
  // surumGozlem additive ve opsiyoneldir: metinsel gözlem (kanıt değil);
  // satır parse edilemezse alan hiç üretilmez, eski şekil aynen geçerli kalır.
  reaplus_apktool_info: z.object({
    ok: z.literal(true), arac: z.string(), surum: z.string(), aapt2: z.string().nullable().optional(),
    surumGozlem: z.object({ ham: z.string(), sayisal: z.string().optional() }).optional(),
  }),
  reaplus_apktool_build: z.object({ ok: z.literal(true), arac: z.string(), proje: z.string(), ciktiApk: z.string() }),
  reaplus_apktool_framework: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), paket_kimligi: z.number().optional(), frame_dir: z.string().optional() }),
  reaplus_apktool_caps: z.object({
    ok: z.literal(true), arac: z.string(), apktool: z.string(), aapt2: z.string().nullable(), aapt2Tamam: z.boolean(),
    surumGozlem: z.object({ ham: z.string(), sayisal: z.string().optional() }).optional(),
  }),
  reaplus_adb_devices: z.object({ ok: z.literal(true), arac: z.string(), cihazlar: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number(), cihazTurleri: z.record(z.string(), z.string()).optional() }),
  reaplus_adb_packages: z.object({ ok: z.literal(true), arac: z.string(), paketler: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number(), scope: z.enum(["all", "third-party", "system"]) }),
  reaplus_adb_install: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), sonuc: z.string() }),
  reaplus_adb_logcat: z.object({ ok: z.literal(true), arac: z.string(), satirlar: z.array(z.string()), toplam_satir: z.number(), offset: z.number(), pid: z.number().optional() }),
  reaplus_adb_ls: z.object({ ok: z.literal(true), arac: z.string(), yol: z.string(), girdiler: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number() }),
  reaplus_adb_screencap: z.object({ ok: z.literal(true), arac: z.string(), yol: z.string(), bayt: z.number() }),
  reaplus_upx_info: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), sikisik: z.boolean(), cikti: z.string().optional(), not: z.string().optional() }),
  reaplus_upx_unpack: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), cikti: z.string(), log: z.string() }),
  reaplus_ilspy_decompile: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), ciktiDir: z.string(), cs_sayisi: z.number(), not: z.string(), uyari: z.string().optional() }),
  reaplus_jadx_manifest: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), paket: z.string(), izinler: z.array(z.string()), aktiviteler: z.array(z.string()), hatali_sinif: z.number().optional() }),
  reaplus_jadx_classes: z.object({ ok: z.literal(true), arac: z.string(), toplam_sinif: z.number(), siniflar: z.array(z.string()), offset: z.number(), limit: z.number(), next_offset: z.number().nullable(), truncated: z.boolean(), cache_hit: z.boolean().optional(), hatali_sinif: z.number().optional() }),
  reaplus_jadx_decompile: z.object({ ok: z.literal(true), arac: z.string(), sinif: z.string(), ciktiDir: z.string(), dosya: z.string(), bayt: z.number(), hatali_sinif: z.number().optional() }),
  reaplus_jadx_full: z.object({ ok: z.literal(true), arac: z.string(), ciktiDir: z.string(), java_dosya_sayisi: z.number(), hatali_sinif: z.number().optional() }),
  reaplus_dotnet_cil: z.looseObject({ ok: z.literal(true), arac: z.string(), dosya: z.string(), filtre: z.string().nullable(), assembly: z.string(), method_sayisi: z.number(), methods: z.array(z.string()), truncated: z.boolean(), govdeler: z.array(z.object({ tip: z.string(), ad: z.string(), il_boyu: z.number(), il: z.array(z.string()), truncated: z.boolean() })), not: z.string() }),
  reaplus_r2_callgraph: z.looseObject({ ok: z.literal(true), arac: z.string(), hedef: z.string(), fonksiyonlar: z.array(z.object({ ad: z.string(), addr: z.number().optional(), cagrilar: z.array(z.string()) })), kenar_sayisi: z.number() }),
  reaplus_r2_esil: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), adim: z.number(), regs: z.record(z.string(), z.number()) }),
  reaplus_r2_debug: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), bpAddr: z.string(), cikti: z.string(), not: z.string(), motor: z.enum(["cdb", "r2"]), reached: z.literal(true), runtime_address: z.string(), registers: z.record(z.string(), z.string()) }),
  reaplus_wasm_decode: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ bin: z.string(), text: z.string(), toplam_satir: z.number(), truncated: z.boolean() }) }),
  reaplus_wasm_validate: z.object({ ok: z.literal(true), arac: z.string(), ozet: z.string(), detay: z.object({ dosya: z.string(), gecerli: z.literal(true) }) }),
  reaplus_process_run: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    "kayıt": z.object({ komut: z.string(), args: z.array(z.string()), kanal: z.enum(["pty", "pipe"]), "süre_ms": z.number(), "çıkış_kodu": z.number().nullable(), stdout_sha256_kısa: z.string(), neden: z.enum(["timeout", "output_limit", "signal"]).optional(), stdout: z.string().optional(), stderr: z.string().optional(), stdout_truncated: z.boolean().optional(), stderr_truncated: z.boolean().optional() }),
  }),
  reaplus_process_compare: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({
      pipe: z.object({ exit_code: z.number().nullable(), output: z.string(), truncated: z.boolean(), timed_out: z.boolean() }),
      pty: z.object({ exit_code: z.number().nullable(), output: z.string(), truncated: z.boolean(), timed_out: z.boolean() }),
      same_exit_code: z.boolean(),
      same_text: z.boolean(),
    }),
  }),
  // Dalga D/2: onceki dalgalarda semasiz kalan kopru araclarinin sabit basari
  // sekilleri. Sekiller yalniz handler govdelerindeki ok:true donuslerindeki
  // nesne literallerinden turetilir; kapida donen ok:false sonuclari SDK
  // tarafindan semayla dogrulanmaz. Degisken icerikli listelerde cekirdek
  // alanlar sabitlenir, icerik z.unknown() kalir. Her zaman kapidan donen
  // sablonlar (process_compare, pwn_elf_layout) ile string/dizi donenler
  // (best_motor, fallback) sema almaz.
  // Browser koprusu (BrowserBridge.ts): details her basarida ayni anahtarlari
  // tasir; shot yalniz cikti yolu verildiyse dolar (diger halde null).
  reaplus_browser_caps: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ cdp: z.boolean(), playwright: z.string().nullable(), chromium: z.boolean() }),
  }),
  reaplus_browser_nav: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ title: z.string(), url: z.string(), shot: z.string().nullable(), icerik: z.string(), icerik_uzunlugu: z.number(), truncated: z.boolean() }),
  }),
  reaplus_browser_click: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ title: z.string(), url: z.string(), selector: z.string(), shot: z.string().nullable(), icerik: z.string(), icerik_uzunlugu: z.number(), truncated: z.boolean() }),
  }),
  reaplus_browser_shot: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ file: z.string(), url: z.string(), title: z.string() }),
  }),
  reaplus_browser_scenario: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({
      // Gerçek koşu: results + yazılan kayıt dosyası; dry-run: dryRun + adimSayisi.
      results: z.array(z.record(z.string(), z.unknown())),
      file: z.string().nullable().optional(), dir: z.string().optional(),
      dryRun: z.boolean().optional(), adimSayisi: z.number().optional(),
    }),
  }),
  // Browser derinligi (BrowserDepth.ts): depo betigi her zaman nesne doner,
  // konsol iletileri tip+metin ciftleridir.
  reaplus_storage_dump: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ cookies: z.array(z.unknown()), localStorage: z.record(z.string(), z.string().nullable()) }),
  }),
  reaplus_console_yakala: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ mesajlar: z.array(z.object({ tip: z.string(), metin: z.string() })), sure_ms: z.number() }),
  }),
  // Firmware cikarma (FirmwareBridge.ts): basarida tool alani secilen
  // araca gore degisir (reaplus_firmware_binwalk/unblob), handoff tasimaz.
  reaplus_firmware_extract: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string() }),
  // Frida araclari (FridaPlus.ts, ApiTracer.ts): arac/pid her basarida dolu,
  // durum dizgileri handler'da sabittir. step'in adres/sonraki/vurdu alanlari
  // ajan cevabina gore dusurulebilir (JSON'da alan hic yoktur).
  reaplus_frida_pause: z.object({ ok: z.literal(true), arac: z.string(), pid: z.number(), durum: z.literal("duraklatildi") }),
  reaplus_frida_resume: z.object({ ok: z.literal(true), arac: z.string(), pid: z.number(), durum: z.literal("sürdürüldü") }),
  reaplus_frida_step: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    adres: z.string().optional(), komut: z.string().optional(), sonraki: z.string().optional(), vurdu: z.boolean().optional(),
    sonraki_sembol: z.string().nullable().optional(), tid: z.number().optional(),
    once: z.record(z.string(), z.string()).optional(), sonra: z.record(z.string(), z.string()).optional(),
  }),
  reaplus_frida_cond: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    adres: z.string(), tuttu: z.boolean(), hitSayisi: z.number(),
    tid: z.number().nullable(), registers: z.record(z.string(), z.string()).nullable(),
  }),
  reaplus_frida_stalker: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    cagrilar: z.array(z.string()), sayi: z.number(),
    tid: z.number().nullable(), kirpildi: z.boolean(),
    ozet: z.array(z.object({ adres: z.string(), sembol: z.string().nullable(), sayi: z.number() })),
  }),
  reaplus_frida_api: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    cagrilar: z.array(z.object({ api: z.string(), modul: z.string().optional(), tid: z.number(), args: z.array(z.string()), retval: z.string() })),
    sayi: z.number(), eslesen_islev: z.number(), kancali_islev: z.number(), kirpildi: z.boolean(),
  }),
  reaplus_frida_hook: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(), target: z.string(), address: z.string(),
    calls: z.array(z.looseObject({ tid: z.number(), args: z.array(z.unknown()), retval: z.unknown(), caller: z.string() })),
    count: z.number(), truncated: z.boolean(),
  }),
  // Hopper istek dosyasi (HopperProvider.ts): kayit tek dalda uretilir,
  // adresler kayit katmaninda her zaman bos dizidir (handler varsayilani).
  reaplus_hopper_istek: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    adresler: z.array(z.string()), istekDosyasi: z.string(), hopper: z.string(),
  }),
  // IDA batch (IdaProvider.ts): basarida idb dosyasi gercekten uretilmistir.
  reaplus_ida_idb: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(), idb: z.string(), idat: z.string(),
  }),
  // JEB sorgusu (JebProvider.ts): basarida HTTP durum + govde (16k kirpik) doner.
  reaplus_jeb_sorgu: z.looseObject({ ok: z.literal(true), arac: z.string(), url: z.string(), yontem: z.string(), durum: z.number(), govde: z.string(), protokol: z.literal("mcp").optional() }),
  // Ag yakalama (NetCapture.ts): basarida HAR dosyasi gercekten yazilmistir.
  reaplus_net_capture: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    "kayıt": z.object({ url: z.string(), har: z.string(), bayt: z.number() }),
  }),
  // Unpack yonlendirme (Unpack.ts): ust zarfta ok alani yoktur; yontem dort
  // literaldan biridir, sonucun cekirdegi yalniz ok bayragidir (upx basarisi
  // dahil tum dallar ok tasir).
  reaplus_unpack_try: z.object({
    yontem: z.enum(["upx", "ilspy", "dump-hunt", "none"]),
    sonuc: z.looseObject({ ok: z.boolean() }),
  }),
  // Unpack avi (UnpackHunt.ts): karar uc literaldan biri, adimlar sirali
  // recetedir (sira/eylem/tool/neden her adimda dolu).
  reaplus_unpack_hunt: z.looseObject({ ok: z.literal(true), arac: z.string(), karar: z.enum(["upx", "dotnet", "dump", "pyinstaller", "bundler", "installer"]), paketleyiciler: z.array(z.string()).optional(), adimlar: z.array(z.object({ sira: z.number(), eylem: z.string(), tool: z.string(), neden: z.string() })) }),
  reaplus_electron_ipc: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      dosya: z.string().optional(),
      channels: z.array(z.object({ kind: z.string(), channel: z.string(), offset: z.number(), static: z.boolean() })),
      unknown: z.array(z.record(z.string(), z.unknown())),
      counts: z.object({ main: z.number(), renderer: z.number(), bridge: z.number(), unknown: z.number() }),
      truncated: z.boolean(),
    }),
  }),
  reaplus_js_runtime_observe: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      detail: z.enum(["summary", "complete"]),
      retained: z.object({
        tool_registrations: z.array(z.string()),
        endpoints: z.array(z.string()),
        counts_by_kind: z.record(z.string(), z.number()),
        truncated: z.boolean(),
      }),
      unknown: z.array(z.record(z.string(), z.unknown())),
      page: z.object({
        items: z.array(z.record(z.string(), z.unknown())),
        offset: z.number(), limit: z.number(), total: z.number(), next_offset: z.number().nullable(),
      }),
    }),
  }),
  reaplus_js_source_bundle: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      added: z.array(z.string()),
      removed: z.array(z.string()),
      shared: z.array(z.string()),
      counts: z.object({ sources: z.number(), modules: z.number() }),
      limits: z.object({ offset: z.number(), limit: z.number() }),
      truncated: z.object({ added: z.boolean(), removed: z.boolean(), shared: z.boolean() }),
    }),
  }),
  reaplus_electron_fuses: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    surum: z.union([z.literal(1), z.literal(2)]),
    declaredLength: z.number().optional(),
    fuses: z.array(z.object({
      ad: z.string(),
      durum: z.enum(["on", "off", "removed", "unknown"]),
      bayt: z.number().optional(),
    })),
    kapsama: z.enum(["full", "partial"]),
    eksikFuseler: z.array(z.string()).optional(),
    not: z.string().optional(),
  }),
  reaplus_electron_window: z.object({
    ok: z.literal(true),
    arac: z.string(),
    bilinen: z.array(z.string()),
    bilinmeyen: z.array(z.string()),
    uyarilar: z.array(z.object({ anahtar: z.string(), deger: z.boolean(), siddet: z.enum(["high", "medium"]), neden: z.string() })),
    calisiyor: z.literal(false),
  }),
  reaplus_apk_splits: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dizin: z.string(),
    apkler: z.array(z.object({
      dosya: z.string(),
      rol: z.enum(["base", "split", "diger"]),
      ad: z.string().nullable(),
      manifestSplit: z.string().nullable(),
      metaSplitler: z.array(z.string()),
      girisSayisi: z.number(),
    })),
  }),
  reaplus_adb_pull: z.object({
    ok: z.literal(true),
    arac: z.string(),
    uzak: z.string(),
    yerel: z.string(),
    bayt: z.number(),
    cikis: z.literal(0),
  }),
  reaplus_sqlite_snapshot: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    sayfaBoyutu: z.number(),
    tablolar: z.array(z.string()),
    details: z.record(z.string(), z.unknown()).optional(),
  }),
  reaplus_sqlite_query: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_binary_hardening: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_byte_entropy: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_file_strings: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_toolchain_identify: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_pe_deep: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_elf_deep: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_apk_signature: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_model_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_wheel_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_evtx_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_yara_scan: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_minidump_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_packer_identify: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_legacy_native_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_raw_bytes_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_android_axml_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_android_forensics_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_registry_hive_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_prefetch_lnk_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_sigma_scan: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_timeline_merge: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_dump_triage: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_case: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_ioc_export: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_evidence_markdown: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_firmware_fs_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_firmware_mmio_scan: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_web3_deep_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_game_archive_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_pro_bridges_caps: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_autopilot: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_route_intent: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_expert_gate: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_expert_run: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_artifact_query: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_deb_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.string(),
      members: z.array(z.object({
        name: z.string(), size: z.number(), offset: z.number(), data_offset: z.number(),
      })),
      debian_binary: z.string().nullable(),
      control: z.string().nullable(),
      data: z.string().nullable(),
      control_files: z.array(z.string()).nullable(),
      control_fields: z.record(z.string(), z.string()).nullable(),
      maintainer_scripts: z.array(z.string()),
      note: z.string().nullable(),
    }),
  }),
  reaplus_rom_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      format: z.enum(["ines", "genesis", "gba"]),
      prg_rom_16k: z.number().optional(), chr_rom_8k: z.number().optional(),
      flags6: z.number().optional(), flags7: z.number().optional(),
      console_name: z.string().optional(), title_domestic: z.string().optional(),
      title: z.string().optional(), game_code: z.string().optional(),
      maker_code: z.string().optional(), software_version: z.number().optional(),
    }),
  }),
  reaplus_auditlog_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      record_count: z.number(),
      types: z.array(z.string()),
      first_timestamp: z.number().nullable(),
      last_timestamp: z.number().nullable(),
      coverage: z.literal("auditd-text"),
      type_counts: z.record(z.string(), z.number()),
      event_count: z.number(),
      syscalls: z.record(z.string(), z.number()),
      uids: z.array(z.string()),
      executables: z.array(z.string()),
      failed_events: z.number(),
      events: z.array(z.record(z.string(), z.unknown())),
      truncated: z.boolean(),
    }),
  }),
  reaplus_devicetree_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.string(), total_size: z.number(), version: z.number(),
      nodes: z.array(z.string()),
      properties: z.array(z.object({ node: z.string(), path: z.string(), name: z.string(), value_hex: z.string(), value: z.union([z.string(), z.array(z.string()), z.array(z.number())]).optional() })),
      truncated: z.boolean(),
    }),
  }),
  reaplus_fwimage_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      format: z.enum(["ubi-ec", "ubi-vid", "dtbo", "image4"]),
      version: z.number().optional(),
      size: z.number().optional(),
      total_size: z.number().optional(),
      header_size: z.number().optional(),
      entry_size: z.number().optional(),
      total_count: z.number().optional(),
      entries_offset: z.number().optional(),
      coverage: z.string().optional(),
      magic_hex: z.string().optional(),
      entries: z.array(z.record(z.string(), z.unknown())).optional(),
      peb_size: z.number().optional(), peb_count: z.number().optional(),
      volumes: z.array(z.record(z.string(), z.unknown())).optional(),
    }),
  }),
  reaplus_gpu_header_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      format: z.enum(["dds", "ktx2", "glb"]),
      width: z.number().nullable(), height: z.number().nullable(),
      version: z.number().nullable(), declared_length: z.number().nullable(), header_size: z.number().nullable(),
    }),
  }),
  reaplus_beam_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      form_size: z.number(),
      chunks: z.array(z.object({ id: z.string(), size: z.number() })),
      truncated: z.boolean(),
      atom_count: z.number().optional(),
      local_functions: z.array(z.object({ name: z.string(), arity: z.number(), label: z.number() })).optional(),
    }),
  }),
  reaplus_pyc_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.number(), flags: z.number(),
      timestamp: z.number().nullable(), hash_hex: z.string().nullable(), version_hint: z.string().nullable(),
    }),
  }),
  reaplus_v8cache_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      size: z.number(), magic_hex: z.string(), recognized: z.boolean(), coverage: z.enum(["header", "unknown"]),
      version_hash: z.string().optional(), source_length: z.number().optional(), flag_hash: z.string().optional(),
      payload_length: z.number().nullable().optional(), same_v8_as_server: z.boolean().optional(), server_v8: z.string().optional(),
    }),
  }),
  reaplus_uefi_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      volumes: z.array(z.object({
        signature: z.string(), offset: z.number(), header_length: z.number(), fv_length: z.number(),
        filesystem_guid: z.string(), depth: z.number(), container: z.string(),
      })),
      files: z.array(z.object({
        name: z.string(), guid: z.string(), type: z.number(), type_name: z.string(), size: z.number(), offset: z.number(), data_offset: z.number(),
        ui_name: z.string().nullable(), sections: z.array(z.object({ type: z.number(), type_name: z.string(), size: z.number(), depth: z.number() })),
        depth: z.number(), container: z.string(),
      })),
      notes: z.array(z.string()),
    }),
  }),
  reaplus_uefi_extract: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      extracted_bytes: z.number(),
      out: z.string(),
      extracted_section: z.string(),
      file: z.object({
        name: z.string(), guid: z.string(), type: z.number(), type_name: z.string(), size: z.number(), offset: z.number(), data_offset: z.number(),
        ui_name: z.string().nullable(), sections: z.array(z.object({ type: z.number(), type_name: z.string(), size: z.number(), depth: z.number() })),
        depth: z.number(), container: z.string(),
      }),
    }),
  }),
  reaplus_uefi_nvram_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      signature: z.string(),
      store_type: z.enum(["standard", "authenticated"]),
      store_offset: z.number(),
      size: z.number(),
      format: z.number(),
      state: z.number(),
      variables: z.array(z.object({
        name: z.string(), vendor_guid: z.string(), data_size: z.number(), attributes: z.number(), state: z.string(), offset: z.number(),
      })),
      truncated: z.boolean(),
      unknown_records: z.number(),
    }),
  }),
  reaplus_vsix_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      identity: z.object({
        id: z.string().nullable(), version: z.string().nullable(), publisher: z.string().nullable(),
      }),
      installation_targets: z.array(z.string()),
      assets: z.array(z.object({ type: z.string().nullable(), path: z.string().nullable() })),
      entrypoints: z.array(z.string()),
      entries: z.array(z.string()),
      native_members: z.array(z.string()),
      package_json: z.record(z.string(), z.unknown()).nullable(),
    }),
  }),
  reaplus_oci_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      layout_version: z.string().nullable(),
      manifests: z.array(z.object({
        media_type: z.string().nullable(), digest: z.string(), size: z.number().nullable(), verified: z.boolean(),
      })),
      blobs: z.array(z.object({ role: z.enum(["manifest", "index", "config", "layer"]), media_type: z.string().nullable(), digest: z.string(), size: z.number().nullable(), verified: z.boolean() })),
      verified_all: z.boolean(),
    }),
  }),
  reaplus_pkg_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.string(),
      header_size: z.number(),
      version: z.number(),
      compressed_length: z.number(),
      uncompressed_length: z.number(),
      checksum_algorithm: z.number(),
      toc_offset: z.number(),
      toc_length: z.number(),
      members: z.array(z.object({
        name: z.string(), kind: z.string().nullable(), length: z.number().nullable(),
      })),
      toc_status: z.string(),
    }),
  }),
  // Dalga 19: surec-ici REAVM / REAFZ / REALDB / REATD. Basarisiz okuma bu sekli uretmez.
  reaplus_angr_explore: z.looseObject({
    ok: z.literal(true),
    arac: z.string(),
    paths: z.number(),
    constraints: z.number(),
    engine: z.string().optional(),
    arch: z.string().optional(),
    entry: z.string().optional(),
    stashes: z.record(z.string(), z.number()).optional(),
    found_stdin: z.string().optional(),
  }),
  reaplus_afl_fuzz: z.looseObject({
    ok: z.literal(true),
    arac: z.string(),
    execs_done: z.number(),
    crashes: z.number(),
    engine: z.string().optional(),
    hangs: z.number().optional(),
    paths_found: z.number().optional(),
  }),
  reaplus_lldb_script: z.looseObject({
    ok: z.literal(true),
    arac: z.string(),
    stop_reason: z.string().optional(),
    pc: z.number().optional(),
    engine: z.string().optional(),
    output: z.string().optional(),
  }),
  reaplus_ttd_info: z.looseObject({
    ok: z.literal(true),
    arac: z.string(),
    module_count: z.number(),
    modules: z.array(z.string()),
    engine: z.string().optional(),
  }),
  // RE Workbench (v0.23.0 — 11 tools)
  reaplus_crypto_constants: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_anti_analysis_scan: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_string_deobfuscate: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_protobuf_wire_decode: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_project_cache: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_kb_annotate: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_kb_export: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_dotnet_cil_inspect: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_js_deobfuscate: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_android_jni_map: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_pcap_streams_ja3: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  // Rust memory engine (reaplus-mem). looseObject: spillover and compact mode add keys.
  reaplus_mem_regions: z.looseObject({
    ok: z.literal(true),
    regions: z.array(z.object({ base: z.string(), size: z.number(), protect: z.string(), type: z.string(), guard: z.boolean().optional() })),
    truncated: z.boolean(),
  }),
  reaplus_mem_modules: z.looseObject({
    ok: z.literal(true),
    modules: z.array(z.object({ name: z.string(), base: z.string(), size: z.number(), path: z.string() })),
    truncated: z.boolean(),
  }),
  reaplus_mem_read: z.looseObject({ ok: z.literal(true), address: z.string(), hex: z.string().optional(), strings: z.array(z.looseObject({ address: z.string(), encoding: z.string(), text: z.string() })).optional(), length: z.number() }),
  reaplus_mem_scan: z.looseObject({
    ok: z.literal(true), matches: z.array(z.string()), truncated: z.boolean(), scanned_bytes: z.number(), skipped_bytes: z.number(),
  }),
  reaplus_mem_pointers: z.looseObject({
    ok: z.literal(true),
    chains: z.array(z.object({
      base: z.object({ module: z.string(), offset: z.number() }).nullable(),
      address: z.string(),
      offsets: z.array(z.number()),
    })),
    truncated: z.boolean(),
  }),
  reaplus_process_list: z.looseObject({
    ok: z.literal(true),
    processes: z.array(z.object({ pid: z.number(), parent_pid: z.number(), name: z.string(), threads: z.number(), path: z.string().nullable(), arch: z.enum(["x64", "x86"]).nullable() })),
    total: z.number(),
    truncated: z.boolean(),
  }),
  reaplus_mem_resolve: z.looseObject({ ok: z.literal(true), address: z.string(), module: z.object({ name: z.string(), base: z.string(), size: z.number() }).nullable(), steps: z.array(z.string()) }),
  reaplus_mem_scan_diff: z.looseObject({
    ok: z.literal(true), mode: z.string(), type: z.string(),
    entries: z.array(z.object({ address: z.string(), value: z.string(), previous: z.string().optional() })),
    unreadable: z.number(), truncated: z.boolean(),
  }),
  reaplus_mem_dump_create: z.looseObject({ ok: z.literal(true), path: z.string(), pid: z.number(), name: z.string(), bytes: z.number(), full: z.boolean() }),
  reaplus_mem_write: z.looseObject({ ok: z.literal(true), address: z.string(), old: z.string(), new: z.string() }),
  reaplus_mem_dump_info: z.looseObject({
    ok: z.literal(true),
    modules: z.array(z.object({ name: z.string(), base: z.string(), size: z.number() })),
    threads: z.number(),
    regions: z.number(),
    bytes: z.number(),
    arch: z.string(),
  }),
  reaplus_mem_dump_scan: z.looseObject({ ok: z.literal(true), matches: z.array(z.string()), truncated: z.boolean() }),
  // Apex RE Engine (v0.25.0 — 5 tools)
  reaplus_capability_matrix: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_patch_diff: z.object({ ok: z.literal(true), tool: z.string(), old_path: z.string(), new_path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_api_hash_emu: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_hook_yara_synth: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  reaplus_protocol_infer: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  // WP-29-D: hot-cold katalog profilinde kaydolur; katalog taramasi disinda
  // dunyaya cikmaz, arac calistirma yetkisi vermez.
  discover_tools: z.object({
    ok: z.literal(true),
    profile: z.enum(["full", "hot-cold"]),
    inventory_count: z.number(),
    loaded_count: z.number(),
    total_matches: z.number(),
    next_offset: z.number().nullable(),
    tools: z.array(z.object({
      name: z.string(),
      description: z.string(),
      family: z.string(),
      input_schema: z.record(z.string(), z.unknown()).optional(),
    })),
    next_step: z.string(),
  }),
};

// Salt-okunur kume: saf, surec-icinde hesap; dosya okumaz/yazmaz, surec
// calistirmaz, aga cikmaz. Hepsi ayni girdide ayni ciktiyi verir (idempotent)
// ve dis dunyaya acilmaz (closed world). Dosya yolu okuyan araclar dalga 3'te
// ayri FILE_READ_ONLY_TOOLS kumesindedir (asagida). Dalga E/1 notu: her zaman
// kapidan donen iki sablon (process_compare, pwn_elf_layout) da buradadir --
// ikisi de dosya/surec/ag'a dokunmaz, ciktiyi yalniz sabit nedenden ve
// platform/env'den turetir; readOnly saptamasi bu yuzden durusttur. Ikisinin
// de ok:true dali hicbir kosulda uretilemedigi (handler govdelerinde basari
// literali yoktur) ve string/dizi donenler (best_motor, fallback) nesne
// olmadigi icin bu dort arac outputSchema almaz; gerekce handler bazinda
// sabittir, tahmin degildir.
const READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  ...MOBILE_READ_ONLY,
  // WP-29-D: salt katalog okuması
  "reaplus_browser_compare",
  "reaplus_session_snapshot",
  "reaplus_analysis_settings",
  "reaplus_analysis_settings_validate",
  "reaplus_guided_workflows",
  "reaplus_route_intent",
  "reaplus_expert_gate",
  "reaplus_pcap_packets",
  "reaplus_electron_ipc",
  "reaplus_js_runtime_observe",
  "reaplus_js_source_bundle",
  "discover_tools",
  // Dalga 1
  "reaplus_evm_selector",
  "reaplus_wasm_exports",
  "reaplus_evm_disasm",
  "reaplus_coverage",
  "reaplus_sniff",
  "reaplus_best_motor",
  "reaplus_fallback",
  "reaplus_missing_reason",
  "reaplus_config_suggest",
  "reaplus_readiness",
  // Dalga 2: b64/metin/JSON girdili saf parser ve hesaplar
  "reaplus_wasm_sections",
  "reaplus_wasm_imports",
  "reaplus_evm_stats",
  "reaplus_evm_selectors",
  "reaplus_dos_mz",
  "reaplus_dos_int21",
  "reaplus_mips_funcs",
  "reaplus_dos_psp",
  "reaplus_go_module",
  "reaplus_go_version",
  "reaplus_pwn_gadgets",
  "reaplus_aot_objc",
  "reaplus_aot_swift",
  "reaplus_js_sourcemap",
  "reaplus_js_bundle",
  "reaplus_diff_match",
  "reaplus_diff_summary",
  "reaplus_recon_funcs",
  "reaplus_recon_harness",
  "reaplus_recon_tag",
  "reaplus_crash_timeline",
  "reaplus_crash_hint",
  "reaplus_behavior_timeline",
  "reaplus_dosya_izi",
  "reaplus_registry_izi",
  "reaplus_managed_compare",
  "reaplus_managed_verify",
  "reaplus_typedef_oner",
  "reaplus_electron_window",
  // Dalga 3: b64/metin/JSON girdili saf hesap ve deger donusumleri (kalici
  // durum yazmaz; obligation advance/close gelen defterin yeni halini doner)
  "reaplus_crash_append",
  "reaplus_mips_psp_profile",
  "reaplus_aot_detect",
  "reaplus_aot_profile",
  "reaplus_firmware_handoff", // yolu okumaz, yalniz devir notu uretir
  "reaplus_firmware_caps", // yalniz platform kontrolu
  "reaplus_process_caps", // surec kosmaz, yetenek sorgusu
  "reaplus_process_list",
  "reaplus_mem_resolve",
  "reaplus_mem_scan_diff",
  "reaplus_evidence_bundle",
  "reaplus_evidence_verify",
  "reaplus_evidence_markdown",
  "reaplus_obligation_advance",
  "reaplus_obligation_verify",
  "reaplus_obligation_close",
  "reaplus_managed_import", // path argumani JSON metnidir, dosya okunmaz
  "reaplus_behavior_full",
  // pwn_elf_layout artik dosya okur (FILE_READ_ONLY).
]);

// Salt dosya/dizin okuyan kume (dalga 3): handler yalniz readFile/readdir/
// stat kullanir; yazmaz, alt surec calistirmaz, aga cikmaz. Degerler
// READ_ONLY_ANNOTATIONS ile aynidir ama kume ayri tutulur: denetimde "dosya
// yolundan okur" bilgisi kaybolmasin ve bu araclar httpPolicy allowlist'ine
// (ayri, acik liste) kendiliginden girmesin diye. Istisna notlari:
// - reaplus_jadx_*: jadx kosmaz, onceki decompile ciktisini tarar.
// - reaplus_hopper_tara / reaplus_ida_flirt: saglayici ikilisini yoklamaz, salt tarama.
// - reaplus_crash_kayit_parse/ozet: girdi tek satirlik mevcut yolsa dosyayi acar,
//   degilse ham metin parse eder; iki dal da salt okumadir.
// - reaplus_scan_repo: surec-ici mtime onbellegi yazar (dis etki degil, memo).
// - reaplus_investigate: hedefin ilk 4096 baytini okuyup plan uretir.
const FILE_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  "reaplus_fs_diff", // snapshot JSON, dosya ya da artifact okur
  "reaplus_registry_hive_inspect",
  "reaplus_prefetch_lnk_inspect",
  "reaplus_sigma_scan",
  "reaplus_timeline_merge",
  "reaplus_ioc_export",
  "reaplus_dump_triage",
  "reaplus_doctor_probe",
  ...staticPlusAdlari("read"),
  "reaplus_jadx_methods",
  "reaplus_jadx_xrefs",
  "reaplus_jadx_read",
  "reaplus_jadx_class_view",
  "reaplus_jadx_method_view",
  "reaplus_android_jni",
  "reaplus_apktool_resources",
  "reaplus_flutter_scan",
  "reaplus_flutter_aot_header",
  "reaplus_jeb_units",
  "reaplus_flutter_payload",
  "reaplus_flutter_snapshot",
  "reaplus_flutter_blutter",
  "reaplus_apple_macho",
  "reaplus_apple_plist",
  "reaplus_apple_bundle",
  "reaplus_macho_info",
  "reaplus_macho_loads",
  "reaplus_macho_otool",
  "reaplus_macho_objc",
  "reaplus_macho_classdump",
  "reaplus_il2cpp_metadata",
  "reaplus_il2cpp_dump",
  "reaplus_il2cpp_methods",
  "reaplus_go_funclines",
  "reaplus_go_goresym",
  "reaplus_go_buildinfo",
  "reaplus_pwn_elf_layout",
  "reaplus_bindiff_fonksiyonlar",
  "reaplus_bindiff_karsilastir",
  "reaplus_hap_liste",
  "reaplus_hap_manifest",
  "reaplus_pe_info",
  "reaplus_pe_imports",
  "reaplus_pe_sections",
  "reaplus_pe_overlay",
  "reaplus_macho_function_starts",
  "reaplus_dos_com",
  "reaplus_hopper_tara",
  "reaplus_ida_flirt",
  "reaplus_crash_kayit_parse",
  "reaplus_crash_ozet",
  "reaplus_fs_snapshot",
  "reaplus_js_require",
  "reaplus_js_export_shape",
  "reaplus_investigate",
  "reaplus_pdb_yolu",
  "reaplus_dwarf_ozet",
  "reaplus_scan_repo",
  "reaplus_scan_repo_paralel",
  "reaplus_pcap_oku",
  "reaplus_android_recete_dogrula",
  "reaplus_electron_fuses",
  "reaplus_apk_splits",
  "reaplus_sqlite_snapshot",
  "reaplus_sqlite_query",
  "reaplus_binary_hardening",
  "reaplus_byte_entropy",
  "reaplus_file_strings",
  "reaplus_toolchain_identify",
  "reaplus_pe_deep",
  "reaplus_elf_deep",
  "reaplus_apk_signature",
  "reaplus_model_inspect",
  "reaplus_wheel_inspect",
  "reaplus_evtx_inspect",
  "reaplus_yara_scan",
  "reaplus_deb_inspect",
  "reaplus_pkg_inspect",
  "reaplus_uefi_inspect",
  "reaplus_vsix_inspect",
  "reaplus_oci_inspect",
  "reaplus_uefi_nvram_inspect",
  "reaplus_gpu_header_inspect",
  "reaplus_beam_inspect",
  "reaplus_pyc_inspect",
  "reaplus_v8cache_inspect",
  "reaplus_ghidra_batch_decompile",
  "reaplus_kuna_caps",
  "reaplus_release_exposure",
  "reaplus_kuna_selection",
  "reaplus_ida_hexrays_caps",
  "reaplus_app_graph",
  "reaplus_obligation_summary",
  "reaplus_rom_inspect",
  "reaplus_auditlog_inspect",
  "reaplus_devicetree_inspect",
  "reaplus_fwimage_inspect",
  // REAVM / REAFZ / REALDB / REATD dosyasini okur, yazmaz, alt surec acmaz.
  "reaplus_minidump_inspect",
  "reaplus_packer_identify",
  "reaplus_legacy_native_inspect",
  "reaplus_raw_bytes_inspect",
  "reaplus_android_axml_inspect",
  "reaplus_android_forensics_inspect",
  "reaplus_firmware_fs_inspect",
  "reaplus_firmware_mmio_scan",
  "reaplus_web3_deep_inspect",
  "reaplus_game_archive_inspect",
  "reaplus_autopilot",
  "reaplus_artifact_query",
  "reaplus_crypto_constants",
  "reaplus_anti_analysis_scan",
  "reaplus_string_deobfuscate",
  "reaplus_protobuf_wire_decode",
  "reaplus_kb_export",
  "reaplus_dotnet_cil_inspect",
  "reaplus_js_deobfuscate",
  "reaplus_android_jni_map",
  "reaplus_pcap_streams_ja3",
  "reaplus_capability_matrix",
  "reaplus_patch_diff",
  "reaplus_api_hash_emu",
  "reaplus_hook_yara_synth",
  "reaplus_protocol_infer",
  "reaplus_mem_dump_info",
  "reaplus_mem_dump_scan",
]);

// Yikici kume (salt-okunur degil): dosya/cikti yazan, cihaza kuran ya da hedef
// sureci degistiren araclar. Her biri handler govdesindeki acik yazma/
// kurulum/suspend/bp cagrisiyla dogrulanmistir; supheli araclar kumeye alinmaz.
const DESTRUCTIVE_TOOLS: ReadonlySet<string> = new Set([
  ...staticPlusAdlari("write", "external-write"),
  ...MOBILE_DESTRUCTIVE,
  "reaplus_afl_fuzz",
  "reaplus_lldb_script",
  "reaplus_expert_run",
  "reaplus_jadx_decompile",
  "reaplus_jadx_full",
  "reaplus_apktool_decode",
  "reaplus_apktool_build",
  "reaplus_apktool_framework",
  "reaplus_adb_install",
  "reaplus_adb_screencap",
  "reaplus_adb_pull",
  "reaplus_upx_unpack",
  "reaplus_ilspy_decompile",
  "reaplus_unpack_try", // upx sikisiksa <yol>.unpacked yazar
  "reaplus_browser_shot",
  "reaplus_browser_nav", // istenirse ekran görüntüsü dosyası yazar
  "reaplus_browser_click", // sayfa durumunu değiştirir, istenirse dosya yazar
  "reaplus_browser_scenario",
  "reaplus_firmware_extract",
  "reaplus_uefi_extract",
  "reaplus_ghidra_analyze",
  "reaplus_ghidra_trace",
  "reaplus_ghidra_apply_signature",
  "reaplus_ghidra_define_type",
  "reaplus_ida_idb",
  "reaplus_hopper_istek", // istek dosyasini writeFileSync ile yazar
  "reaplus_frida_pause",
  "reaplus_frida_resume",
  "reaplus_frida_step",
  "reaplus_frida_cond",
  "reaplus_frida_hook",
  "reaplus_process_run", // verilen komutu gercekten calistirir
  "reaplus_process_compare", // verilen komutu iki kez calistirir
  "reaplus_mem_dump_create", // dokum dosyasi yazar
  "reaplus_r2_debug", // hedefi r2 -d ile calistirir
  "reaplus_net_capture",
  "reaplus_pdb_indir", // önbelleğe PDB yazar
  "reaplus_project_cache", // önbellek temizleyebilir
  "reaplus_kb_annotate", // KB dosyasına yazar
  "reaplus_mem_write", // canli surec bellegine yazar
]);

// Dis dunya kume (salt-okunur degil): ag/browser/cihaz/hedef surec ile
// konusur veya harici arac (ghidra/rizin/jadx/apktool/upx/wabt...) calistirir.
// Dalga 3 ayrimi: yalniz dosya okuyan kopruler (jadx_methods, ida_flirt gibi)
// FILE_READ_ONLY_TOOLS'tadir; ama dosya okumadan once alt surecle yetenek
// yoklayanlar (dotnet_metadata: dotnet/monodis/ikdasm --version;
// browser_har_import: npx playwright --version kapisi) buradadir. Kapida
// kalan sablonlar (process_compare, pwn_elf_layout) hicbir kumede degil.
const OPEN_WORLD_TOOLS: ReadonlySet<string> = new Set([
  "reaplus_dump_triage", // cdb calistirir, istenirse sembol sunucusuna cikar
  ...staticPlusAdlari("external", "external-write"),
  ...MOBILE_OPEN_WORLD,
  "reaplus_angr_explore",
  "reaplus_afl_fuzz",
  "reaplus_lldb_script",
  "reaplus_ttd_info",
  // Ag + browser + uzak MCP ucu
  "reaplus_browser_nav",
  "reaplus_browser_targets",
  "reaplus_browser_click",
  "reaplus_browser_shot",
  "reaplus_browser_scenario",
  "reaplus_browser_caps",
  "reaplus_storage_dump",
  "reaplus_console_yakala",
  "reaplus_net_capture",
  "reaplus_jeb_sorgu",
  // Cihaz (adb)
  "reaplus_android_dinamik_recete", // adb devices / emulator -list-avds yoklar
  "reaplus_adb_devices",
  "reaplus_adb_packages",
  "reaplus_adb_install",
  "reaplus_adb_logcat",
  "reaplus_adb_ls",
  "reaplus_adb_screencap",
  "reaplus_adb_pull",
  // Hedef surec (frida) + serbest komut
  "reaplus_frida_pause",
  "reaplus_frida_resume",
  "reaplus_frida_step",
  "reaplus_frida_cond",
  "reaplus_frida_stalker",
  "reaplus_frida_api",
  "reaplus_frida_hook",
  "reaplus_process_run",
  // Harici arac calistiran kopruler
  "reaplus_ghidra_analyze",
  "reaplus_ghidra_funcs",
  "reaplus_ghidra_decompile",
  "reaplus_ghidra_xrefs",
  "reaplus_ghidra_strings",
  "reaplus_ghidra_disasm",
  "reaplus_ghidra_vt",
  "reaplus_ghidra_trace",
  "reaplus_ghidra_apply_signature",
  "reaplus_ghidra_define_type",
  "reaplus_cutter_funcs",
  "reaplus_cutter_disasm",
  "reaplus_cutter_xrefs",
  "reaplus_cutter_strings",
  "reaplus_cutter_decompile",
  "reaplus_cutter_caps",
  "reaplus_jadx_manifest",
  "reaplus_jadx_classes",
  "reaplus_jadx_decompile",
  "reaplus_jadx_full",
  "reaplus_apktool_decode",
  "reaplus_apktool_info",
  "reaplus_apktool_build",
  "reaplus_apktool_framework",
  "reaplus_apktool_caps",
  "reaplus_dotnet_cil",
  "reaplus_r2_callgraph",
  "reaplus_r2_esil",
  "reaplus_r2_debug",
  "reaplus_upx_info",
  "reaplus_upx_unpack",
  "reaplus_ilspy_decompile",
  "reaplus_unpack_try",
  "reaplus_unpack_hunt",
  "reaplus_wasm_decode",
  "reaplus_wasm_validate",
  "reaplus_firmware_extract",
  "reaplus_uefi_extract",
  "reaplus_ida_idb",
  // Dalga 3: alt surec yetenek yoklamasi yapan okuyucular
  "reaplus_dotnet_metadata",
  "reaplus_browser_har_import",
  // PDB indirici: ağa çıkar (sembol sunucusu)
  "reaplus_pdb_indir",
  // Dalga G: alt surec calistiran kopruler (otool/Il2CppDumper/GoReSym/blutter)
  "reaplus_macho_otool",
  "reaplus_il2cpp_dump",
  "reaplus_go_goresym",
  "reaplus_flutter_blutter",
  "reaplus_pro_bridges_caps",
  "reaplus_expert_run",
  // Canli surec bellegi (reaplus-mem)
  "reaplus_mem_regions",
  "reaplus_mem_modules",
  "reaplus_mem_read",
  "reaplus_mem_scan",
  "reaplus_mem_pointers",
  "reaplus_mem_write",
  "reaplus_mem_dump_create",
  "reaplus_process_compare",
  "reaplus_process_list",
  "reaplus_mem_resolve",
  "reaplus_mem_scan_diff",
]);

const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

// reaplus_obligation_ledger saftir ama varsayilan ledger_id Date.now()'dan
// turetildigi icin ayni girdi tekrarli cagrida yeni kimlik uretir.
const OBLIGATION_LEDGER_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

// Acik kumelerden annotations turetir; bilinmeyen arac icin tahmin yok.
// Yikici/dis-dunya araclarda idempotent ve (yikici degilse) destructive
// alanlari bilerek bos birakilir: yanlis guvence vermek yokluktan kotudur.
function annotationsFor(ad: string): ToolAnnotations | undefined {
  if (READ_ONLY_TOOLS.has(ad) || FILE_READ_ONLY_TOOLS.has(ad)) return READ_ONLY_ANNOTATIONS;
  if (ad === "reaplus_obligation_ledger") return OBLIGATION_LEDGER_ANNOTATIONS;
  // case dosyasına yazar ama var olan kaydı silmez.
  if (ad === "reaplus_case") return { readOnlyHint: false, destructiveHint: false, openWorldHint: false };
  const destructive = DESTRUCTIVE_TOOLS.has(ad);
  const openWorld = OPEN_WORLD_TOOLS.has(ad);
  if (!destructive && !openWorld) return undefined;
  return {
    readOnlyHint: false,
    ...(destructive ? { destructiveHint: true } : {}),
    ...(openWorld ? { openWorldHint: true } : {}),
  };
}

// Arac adina metadata; siniflandirilmamis arac icin undefined.
export function reaToolMetadata(ad: string): ReaToolMetadata | undefined {
  const outputSchema = OUTPUT_SCHEMAS[ad];
  const annotations = annotationsFor(ad);
  if (!outputSchema && !annotations) return undefined;
  return {
    ...(outputSchema ? { outputSchema } : {}),
    ...(annotations ? { annotations } : {}),
  };
}
