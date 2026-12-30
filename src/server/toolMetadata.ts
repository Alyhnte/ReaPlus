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

export interface ReaToolMetadata {
  outputSchema?: StandardSchemaWithJSON;
  annotations?: ToolAnnotations;
}

// Output semalari: basari (ok:true tasiyanlarda o) sekilleri; SDK isError
// sonuclarini dogrulamaz. Sekiller ilgili handler govdelerindeki donuslerle
// birebirdir; girdi yankisi ya da degisken alanlarda cekirdek alanlar sabitlenir,
// sahte kesinlik (orn. her zaman dolu sandigimiz opsiyonel alan) yapilmaz.
// String/dizi donen araca (rea_best_motor, rea_fallback) nesne semasi verilmez.
// Hic ok:true uretmeyen kapi araci (rea_process_compare) basari sekli
// olmadigi icin sema almaz. rea_pwn_elf_layout ELF okudugu icin sema alir.
const OUTPUT_SCHEMAS: Readonly<Record<string, StandardSchemaWithJSON>> = {
  // Dalga 1 (pilot)
  rea_evm_selector: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ sig: z.string(), selector: z.string() }),
  }),
  rea_wasm_exports: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      names: z.array(z.string()),
      modulVar: z.boolean().optional(),
      kaydedilen: z.boolean().optional(),
    }),
  }),
  rea_evm_disasm: z.object({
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
  rea_coverage: z.object({
    ok: z.literal(true),
    arac: z.string(),
    oran: z.number(),
    kalan: z.number(),
  }),
  // Dalga 2: facade saf hesaplar
  // sniffBytes'in ok alani yoktur; tip/motor her kosulda dolu iki dizgidir;
  // makine; >=20 baytlik ELF'te taninan e_machine veya PE'de ARMNT/ARM64 COFF
  // machine icin dolar (opsiyonel; diger turlerde alan hic eklenmez).
  rea_sniff: z.object({ tip: z.string(), motor: z.string(), makine: z.string().optional() }),
  // alternatif yalniz bazi araclarda doludur; bosken JSON'da alan hic yoktur.
  rea_missing_reason: z.object({
    eksik: z.string(),
    kur: z.string(),
    neden: z.string(),
    alternatif: z.string().optional(),
  }),
  // Kayit katmani suggestConfig ciktisini {snippet} olarak sarar.
  rea_config_suggest: z.object({ snippet: z.string() }),
  rea_readiness: z.object({
    ok: z.literal(true),
    arac: z.string(),
    skor: z.number(),
    seviye: z.enum(["hazir", "kismi", "eksik"]),
    eksik: z.array(z.string()),
  }),
  // Dalga 2: wasm/evm/dos/go/aot saf parser ve metin taramalari
  rea_wasm_sections: z.object({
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
  rea_wasm_imports: z.object({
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
  rea_evm_stats: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      opSayisi: z.number(),
      pushSayisi: z.number(),
      jumpSayisi: z.number(),
      tahminiFonksiyon: z.number(),
      truncatedOps: z.number(),
    }),
  }),
  rea_evm_selectors: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      adaylar: z.array(z.string()), blokSayisi: z.number(),
      truncatedOps: z.number(), not: z.string().optional(),
    }),
  }),
  rea_dos_mz: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ eLfanew: z.number() }),
  }),
  rea_dos_int21: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ hits: z.number() }),
  }),
  rea_mips_funcs: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ jal: z.number() }),
  }),
  rea_dos_psp: z.object({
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
  rea_go_module: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ mod: z.string(), ver: z.string().optional() }),
  }),
  rea_go_version: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ version: z.string() }),
  }),
  rea_pwn_gadgets: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      n: z.number(),
      gadgets: z.array(z.object({ text: z.string() })),
    }),
  }),
  // ELF başlık + program başlığı. machine yalnız tanınan e_machine'de vardır.
  // nx GNU_STACK yoksa null; relro DYNAMIC okunamazsa unknown.
  rea_pwn_elf_layout: z.object({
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
  rea_session_snapshot: z.object({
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
  rea_app_graph: z.object({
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
  rea_obligation_summary: z.object({
    total: z.number(),
    durumlar: z.record(z.string(), z.number()),
    coverage_percent: z.number(),
    acik_bulgular: z.array(z.string()),
    kapatildi: z.boolean(),
  }),
  rea_ghidra_apply_signature: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    addr: z.string(),
    sonuc: z.record(z.string(), z.unknown()),
  }),
  rea_ghidra_define_type: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    sonuc: z.record(z.string(), z.unknown()),
  }),
  rea_ghidra_batch_decompile: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    sonuclar: z.array(z.object({
      addr: z.string(), ok: z.boolean(), kod: z.string().optional(), hata: z.string().optional(),
    })),
  }),
  rea_release_exposure: z.object({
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
  rea_analysis_settings: z.object({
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
  rea_analysis_settings_validate: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      valid: z.boolean(),
      results: z.array(z.object({ key: z.string(), valid: z.boolean(), error: z.string().nullable() })),
    }),
  }),
  rea_guided_workflows: z.object({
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
  rea_kuna_selection: z.object({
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
  rea_kuna_caps: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kurulu: z.boolean(),
    yol: z.string().nullable(),
    surum: z.string().nullable(),
    neden: z.string(),
  }),
  rea_ida_hexrays_caps: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kurulu: z.boolean(),
    yol: z.string().nullable(),
    protocol: z.literal("hexrays"),
    neden: z.string(),
  }),
  rea_pe_overlay: z.object({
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
  rea_macho_function_starts: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      count: z.number(),
      addresses: z.array(z.number()),
      truncated: z.boolean(),
    }),
  }),
  rea_aot_objc: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ sample: z.array(z.string()) }),
  }),
  rea_aot_swift: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ mangled: z.number() }),
  }),
  // Dalga 2: javascript/diff/recon/crash saf metin isleyiciler
  // WP-27-B: sourcemap artik details tasir (indexli bolum yollari + mappingsDurum).
  rea_js_sourcemap: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      kind: z.enum(["basic", "indexed", "unknown"]),
      version: z.number().nullable(),
      sources: z.array(z.string()),
      mappingsDurum: z.enum(["present", "unknown"]),
      mappingsChars: z.number(),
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
  rea_js_bundle: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string() }),
  rea_diff_match: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      matched: z.array(z.object({ from: z.string(), to: z.string(), score: z.number() })),
    }),
  }),
  rea_diff_summary: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ added: z.number(), removed: z.number() }),
  }),
  rea_recon_funcs: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ subs: z.array(z.string()), fns: z.array(z.string()) }),
  }),
  rea_recon_harness: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ caseId: z.string(), harness: z.string() }),
  }),
  rea_recon_tag: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ caseId: z.string(), note: z.string() }),
  }),
  rea_crash_timeline: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ lines: z.array(z.string()) }),
  }),
  rea_crash_hint: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ top: z.string(), topN: z.number() }),
  }),
  // Dalga 2: behavior/managed/typedef saf JSON isleyiciler
  // sirali, girdideki olay nesnelerinin kendisidir: cekirdek alanlar sabit,
  // cagiranin ek alanlari looseObject ile serbest birakilir.
  rea_behavior_timeline: z.object({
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
  rea_dosya_izi: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      yazilanDosyalar: z.array(z.string()),
      okunanDosyalar: z.array(z.string()),
    }),
  }),
  rea_registry_izi: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ yazilanAnahtarlar: z.array(z.string()) }),
  }),
  rea_managed_compare: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({
      eklenen: z.array(z.object({ ad: z.string(), imza: z.string() })),
      silinen: z.array(z.object({ ad: z.string(), imza: z.string() })),
      imzaDegisen: z.array(z.object({ ad: z.string(), imza: z.string() })),
    }),
  }),
  rea_managed_verify: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({ eksik: z.array(z.string()), fazla: z.array(z.string()) }),
  }),
  rea_typedef_oner: z.object({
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
  rea_crash_kayit_parse: z.object({
    ok: z.literal(true),
    arac: z.string(),
    sinyal: z.string(),
    threadSayisi: z.number(),
    threadler: z.array(
      z.object({ baslik: z.string(), frameSayisi: z.number(), frameler: z.array(z.string()) }),
    ),
    registerlar: z.array(z.string()),
  }),
  rea_crash_ozet: z.object({
    ok: z.literal(true),
    arac: z.string(),
    sinyal: z.string(),
    threadSayisi: z.number(),
    ilkFrame: z.string(),
    registerSayisi: z.number(),
  }),
  // Dalga 3: surec-ici saf hesap/donusumler (dosya/alt surec yok)
  rea_crash_append: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ count: z.number() }),
  }),
  // Alt sonuclarin kendi ok'leri degiskendir; cekirdek yalniz ok bayragidir.
  rea_mips_psp_profile: z.object({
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
  rea_aot_detect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ hit: z.array(z.string()) }),
  }),
  rea_aot_profile: z.object({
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
  rea_firmware_handoff: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    handoff: z.string(),
  }),
  // Basari yalniz Linux'ta; handoff basari seklinde yoktur.
  rea_firmware_caps: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
  }),
  rea_process_caps: z.object({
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
  }),
  // items/retained cagiran girdisinin yansisidir: eleman sekli sabitlenmez.
  rea_evidence_bundle: z.object({
    digest: z.string(),
    tools_sha256: z.string(),
    items: z.array(z.unknown()),
    retained: z.array(z.unknown()),
  }),
  rea_evidence_verify: z.object({ ok: z.literal(true) }),
  // Kurulumda tum halkalar "acik" ve bos kod/test ile dogar, defter aciktir.
  rea_obligation_ledger: z.object({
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
  rea_obligation_advance: z.looseObject({ links: z.array(z.unknown()) }),
  rea_obligation_verify: z.object({
    ok: z.literal(true),
    eksik: z.array(z.string()),
  }),
  rea_obligation_close: z.looseObject({
    links: z.array(z.unknown()),
    kapatıldı: z.literal(true),
  }),
  rea_managed_import: z.object({
    ok: z.literal(true),
    arac: z.string(),
    ozet: z.string(),
    detay: z.object({
      kayit: z.literal("reconstruction"),
      esleme: z.array(z.object({ bulgu: z.string(), uye: z.string() })),
    }),
  }),
  rea_fs_diff: z.object({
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
  rea_behavior_full: z.object({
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
  rea_jadx_methods: z.object({
    ok: z.literal(true),
    arac: z.string(),
    methodlar: z.array(z.object({ sinif: z.string(), method: z.string() })),
  }),
  rea_jadx_xrefs: z.object({
    ok: z.literal(true),
    arac: z.string(),
    kayitlar: z.array(
      z.object({ dosya: z.string(), satir: z.number(), metin: z.string() }),
    ),
  }),
  rea_jadx_class_view: z.object({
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
  rea_jadx_method_view: z.object({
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
      body: z.array(z.string()),
      page: z.record(z.string(), z.unknown()),
    }),
  }),
  rea_android_jni: z.object({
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
  rea_apktool_resources: z.object({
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
  rea_jadx_read: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    toplam_satir: z.number(),
    satirlar: z.array(z.string()),
  }),
  rea_flutter_aot_header: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      magic: z.string(), magic_kind: z.string(),
      version: z.number().nullable(), simulator: z.boolean().nullable(),
      unknown_fields: z.array(z.string()),
    }),
  }),
  rea_jeb_units: z.object({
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
  rea_flutter_scan: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    dartMi: z.literal(true),
    tur: z.string(),
    buildId: z.string().nullable(),
    motor: z.string().nullable(),
  }),
  rea_flutter_payload: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    izler: z.array(z.string()),
  }),
  rea_flutter_snapshot: z.object({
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
        aot_header: z.object({ version: z.number().nullable(), simulator: z.boolean().nullable() }).nullable(),
        unknown_fields: z.array(z.string()),
      }),
    }),
  }),
  rea_flutter_blutter: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    izler: z.array(z.string()),
  }),
  rea_macho_info: z.object({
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
  rea_macho_loads: z.object({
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
  rea_macho_otool: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ cikti: z.string(), satir: z.number() }),
  }),
  rea_macho_objc: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sihir: z.string().optional(),
      arch: z.string().optional(),
      objc: z.string(),
      siniflar: z.array(z.string()),
      sinifSayisi: z.number(),
      kategoriler: z.array(z.string()),
      kategoriSayisi: z.number(),
      girisSayisi: z.number().optional(),
      kategoriGirisSayisi: z.number().optional(),
      cozulemeyen: z.number().optional(),
      sinirli: z.boolean(),
      classdump: z.unknown().optional(),
      not: z.string(),
    }),
  }),
  rea_macho_classdump: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ cikti: z.string(), satir: z.number() }),
  }),
  rea_il2cpp_methods: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    surum: z.number(),
    metodSayisi: z.number(),
    imzalar: z.array(z.unknown()),
    imzaSayisi: z.number(),
    sinirli: z.boolean(),
    not: z.string(),
  }),
  rea_go_buildinfo: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      buildid: z.string().nullable(),
      goSurumu: z.string().nullable(),
      modul: z.string().nullable(),
      anaModul: z.unknown().nullable(),
      moduller: z.array(z.unknown()),
      modulSayisi: z.number(),
      sinirli: z.boolean(),
      not: z.string(),
    }),
  }),
  rea_il2cpp_metadata: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    surum: z.number(),
    sinifSayisi: z.number(),
    metodSayisi: z.number(),
    goruntuSayisi: z.number(),
    assemblySayisi: z.number(),
    ozet: z.string(),
    not: z.string(),
  }),
  rea_il2cpp_dump: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    cikti: z.string(),
    dosyaSayisi: z.number(),
    ozet: z.string(),
    log: z.string(),
  }),
  rea_go_funclines: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      fonksiyonlar: z.array(z.string()),
      dosyaSatir: z.array(z.string()),
      esleme: z.array(z.object({ fonksiyon: z.string().nullable(), dosya: z.string(), satir: z.number() })),
      eslemeNotu: z.string(),
    }),
  }),
  rea_go_goresym: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ cikti: z.string() }),
  }),
  rea_bindiff_fonksiyonlar: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    bicim: z.enum(["pe", "elf"]),
    sembollu: z.boolean(),
    fonksiyonlar: z.array(z.unknown()),
    sayi: z.number(),
    istatistik: z.object({ okunanBayt: z.number(), azamiBellekBayt: z.number() }),
  }),
  rea_bindiff_karsilastir: z.object({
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
  rea_apple_macho: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      sihir: z.string(),
      fatMi: z.boolean(),
      dyld: z.array(z.string()),
    }),
  }),
  // Iki anahtardan biri dolu olabilir; her biri tek basina null olabilir.
  // anahtarTipleri katki alan: degerler ham metin (integer/real kayipsiz), opsiyoneldir.
  rea_apple_plist: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      bundleId: z.string().nullable(),
      executable: z.string().nullable(),
      anahtarTipleri: z
        .record(z.string(), z.object({ tip: z.enum(["string", "integer", "real", "boolean"]), deger: z.string() }))
        .optional(),
    }),
  }),
  rea_apple_bundle: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      macos: z.boolean(),
      frameworks: z.number(),
      plist: z.string().nullable(),
      kok: z.number(),
    }),
  }),
  rea_hap_liste: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    dosyalar: z.array(z.string()),
    sayi: z.number(),
  }),
  rea_hap_manifest: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    kaynak: z.string(),
    bundleName: z.string(),
    version: z.string(),
  }),
  rea_pe_info: z.object({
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
  rea_pe_imports: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    dlls: z.array(z.string()),
    fonksiyonlar: z.array(z.string()),
    sayi: z.number(),
    not: z.string().optional(),
  }),
  rea_pe_sections: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    sayi: z.number(),
    bolumler: z.array(
      z.object({ ad: z.string(), vsize: z.number(), vaddr: z.number() }),
    ),
  }),
  rea_dos_com: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({ boyut: z.number(), com: z.literal(true) }),
  }),
  rea_hopper_tara: z.object({
    ok: z.literal(true),
    arac: z.string(),
    hedef: z.string(),
    desen: z.string(),
    regex: z.boolean(),
    sayi: z.number(),
    eslesmeler: z.array(
      z.object({ satir: z.number(), offset: z.number(), metin: z.string() }),
    ),
  }),
  rea_ida_flirt: z.object({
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
  rea_fs_snapshot: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    kayıt: z.object({
      dizin: z.string(),
      dosyalar: z.record(
        z.string(),
        z.object({ boyut: z.number(), mtime: z.number() }),
      ),
    }),
  }),
  rea_js_require: z.object({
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
  rea_js_export_shape: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      fonksiyonlar: z.array(z.string()),
      siniflar: z.array(z.string()),
      defaultVarMi: z.boolean(),
      cjsExportlar: z.array(z.string()).optional(),
    }),
  }),
  rea_investigate: z.object({
    ok: z.literal(true),
    arac: z.string(),
    tip: z.string(),
    motor: z.string(),
    skor: z.number(),
    yedekler: z.array(z.string()),
    plan: z.array(
      z.object({ adim: z.number(), tool: z.string(), neden: z.string() }),
    ),
    intelligence: z.record(z.string(), z.unknown()).optional(),
  }),
  rea_pdb_yolu: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    pdb: z.string(),
    guid: z.string(),
    yas: z.number(),
  }),
  rea_pdb_indir: z.object({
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
  rea_dwarf_ozet: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    unitSayisi: z.number(),
    subprogramSayisi: z.number(),
    fonksiyonAdlari: z.array(z.string()),
  }),
  rea_scan_repo: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      dosyalar: z.array(
        z.object({ yol: z.string(), tip: z.string(), motor: z.string() }),
      ),
      tipler: z.record(z.string(), z.number()),
      planlar: z.array(
        z.object({ dosya: z.string(), motor: z.string(), neden: z.string() }),
      ),
    }),
  }),
  rea_scan_repo_paralel: z.object({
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
        z.object({ dosya: z.string(), motor: z.string(), neden: z.string() }),
      ),
      hatalar: z.array(
        z.object({ yol: z.string(), hata: z.string() }),
      ),
    }),
  }),
  rea_pcap_packets: z.object({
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
  rea_pcap_oku: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      akisSayisi: z.number(),
      paketSayisi: z.number(),
      akislar: z.array(z.unknown()),
      sinirli: z.boolean(),
      tshark: z.boolean(),
    }),
  }),
  rea_android_dinamik_recete: z.object({
    ok: z.literal(true),
    arac: z.string(),
    recete: z.object({
      surum: z.number(),
      ad: z.string(),
      calistirma: z.string(),
      adimlar: z.array(z.unknown()),
    }),
  }),
  rea_android_recete_dogrula: z.object({
    ok: z.literal(true),
    arac: z.string(),
    adim_sayisi: z.number(),
  }),
  // Dalga 3: alt surec yoklayan ama basari sekli sabit kopruler (annotations'ta
  // openWorld; sema canli cagrida degil yalniz handler govdesinden dogrulandi)
  rea_dotnet_metadata: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    clr: z.literal(true),
    okuyucu: z.string().nullable(),
    not: z.string(),
  }),
  rea_browser_har_import: z.object({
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
  rea_browser_targets: z.object({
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
  rea_browser_compare: z.object({
    ok: z.literal(true),
    tool: z.string(),
    summary: z.string(),
    details: z.object({
      added: z.array(z.string()),
      removed: z.array(z.string()),
      changed: z.array(z.record(z.string(), z.unknown())),
      truncated: z.object({ added: z.boolean(), removed: z.boolean(), changed: z.boolean() }),
      limits: z.object({ offset: z.number(), limit: z.number() }),
      files: z.object({ a: z.string(), b: z.string() }),
    }),
  }),
  // Dalga 4: harici arac koprulerinin sabit basari sekilleri. Sekiller yalniz
  // handler govdelerindeki ok:true donuslerinden turetilir; kapida donen
  // ok:false sonuclari SDK tarafindan semayla dogrulanmaz. Degisken icerikli
  // listelerde cekirdek alanlar sabitlenir, icerik z.unknown() kalir.
  rea_ghidra_analyze: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), log: z.string() }),
  rea_ghidra_funcs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), fonksiyonlar: z.array(z.unknown()) }),
  rea_ghidra_decompile: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), kod: z.string() }),
  rea_ghidra_xrefs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), xrefs: z.array(z.unknown()) }),
  rea_ghidra_strings: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), strings: z.array(z.unknown()) }),
  rea_ghidra_disasm: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), sayi: z.number(),
    talimatlar: z.array(z.object({ addr: z.string(), mnemonic: z.string(), bytes: z.string(), length: z.number(), text: z.string() })),
    kod: z.string(),
  }),
  rea_ghidra_vt: z.object({
    ok: z.literal(true), arac: z.string(), eski: z.string(), yeni: z.string(),
    eklenen: z.array(z.object({ name: z.string(), entry: z.string(), size: z.number() })),
    silinen: z.array(z.object({ name: z.string(), entry: z.string(), size: z.number() })),
    degisen: z.array(z.object({ name: z.string(), eskiEntry: z.string(), yeniEntry: z.string(), eskiBoyut: z.number(), yeniBoyut: z.number() })),
    ozet: z.object({ eklenen: z.number(), silinen: z.number(), degisen: z.number() }),
  }),
  rea_ghidra_trace: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    sonuc: z.object({ trace: z.string(), bolge: z.string(), yazilan: z.number(), adresSayisi: z.number(), dogrulama: z.record(z.string(), z.boolean()), tamam: z.boolean() }),
  }),
  rea_cutter_funcs: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    fonksiyonlar: z.array(z.object({ ad: z.string().optional(), offset: z.number().optional(), boyut: z.number().optional() })),
  }),
  rea_cutter_disasm: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), ops: z.array(z.unknown()) }),
  rea_cutter_xrefs: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), xrefs: z.array(z.unknown()) }),
  rea_cutter_strings: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), strings: z.array(z.unknown()) }),
  rea_cutter_decompile: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), kaynak: z.enum(["pdc", "pdf"]), kod: z.string(), not: z.string().optional() }),
  rea_cutter_caps: z.object({ ok: z.literal(true), arac: z.string(), surum: z.string(), pdc: z.boolean() }),
  rea_apktool_decode: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), ciktiDir: z.string() }),
  // surumGozlem additive ve opsiyoneldir: metinsel gözlem (kanıt değil);
  // satır parse edilemezse alan hiç üretilmez, eski şekil aynen geçerli kalır.
  rea_apktool_info: z.object({
    ok: z.literal(true), arac: z.string(), surum: z.string(),
    surumGozlem: z.object({ ham: z.string(), sayisal: z.string().optional() }).optional(),
  }),
  rea_apktool_build: z.object({ ok: z.literal(true), arac: z.string(), proje: z.string(), ciktiApk: z.string() }),
  rea_apktool_framework: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string() }),
  rea_apktool_caps: z.object({
    ok: z.literal(true), arac: z.string(), apktool: z.string(), aapt2: z.string().nullable(), aapt2Tamam: z.boolean(),
    surumGozlem: z.object({ ham: z.string(), sayisal: z.string().optional() }).optional(),
  }),
  rea_adb_devices: z.object({ ok: z.literal(true), arac: z.string(), cihazlar: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number(), cihazTurleri: z.record(z.string(), z.string()).optional() }),
  rea_adb_packages: z.object({ ok: z.literal(true), arac: z.string(), paketler: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number(), scope: z.enum(["all", "third-party", "system"]) }),
  rea_adb_install: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), sonuc: z.string() }),
  rea_adb_logcat: z.object({ ok: z.literal(true), arac: z.string(), satirlar: z.array(z.string()), toplam_satir: z.number(), offset: z.number() }),
  rea_adb_ls: z.object({ ok: z.literal(true), arac: z.string(), yol: z.string(), girdiler: z.array(z.string()), toplam: z.number(), limit: z.number(), offset: z.number() }),
  rea_adb_screencap: z.object({ ok: z.literal(true), arac: z.string(), yol: z.string(), bayt: z.number() }),
  rea_upx_info: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), sikisik: z.boolean(), cikti: z.string().optional(), not: z.string().optional() }),
  rea_upx_unpack: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), cikti: z.string(), log: z.string() }),
  rea_ilspy_decompile: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), ciktiDir: z.string(), cs_sayisi: z.number(), not: z.string() }),
  rea_jadx_manifest: z.object({ ok: z.literal(true), arac: z.string(), apk: z.string(), paket: z.string(), izinler: z.array(z.string()), aktiviteler: z.array(z.string()), hatali_sinif: z.number().optional() }),
  rea_jadx_classes: z.object({ ok: z.literal(true), arac: z.string(), toplam_sinif: z.number(), siniflar: z.array(z.string()), hatali_sinif: z.number().optional() }),
  rea_jadx_decompile: z.object({ ok: z.literal(true), arac: z.string(), sinif: z.string(), ciktiDir: z.string(), dosya: z.string(), bayt: z.number(), hatali_sinif: z.number().optional() }),
  rea_jadx_full: z.object({ ok: z.literal(true), arac: z.string(), ciktiDir: z.string(), java_dosya_sayisi: z.number(), hatali_sinif: z.number().optional() }),
  rea_dotnet_cil: z.object({ ok: z.literal(true), arac: z.string(), dosya: z.string(), filtre: z.string().nullable(), assembly: z.string(), method_sayisi: z.number(), methods: z.array(z.string()), not: z.string() }),
  rea_r2_callgraph: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    fonksiyonlar: z.array(z.object({ ad: z.string(), addr: z.number().optional(), cagrilar: z.array(z.string()) })),
  }),
  rea_r2_esil: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), adim: z.number(), regs: z.record(z.string(), z.number()) }),
  rea_r2_debug: z.object({ ok: z.literal(true), arac: z.string(), hedef: z.string(), bpAddr: z.string(), cikti: z.string(), not: z.string() }),
  rea_wasm_decode: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.object({ bin: z.string(), text: z.string() }) }),
  rea_wasm_validate: z.object({ ok: z.literal(true), arac: z.string(), ozet: z.string(), detay: z.object({ dosya: z.string(), gecerli: z.literal(true) }) }),
  rea_process_run: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    "kayıt": z.object({ komut: z.string(), args: z.array(z.string()), kanal: z.enum(["pty", "pipe"]), "süre_ms": z.number(), "çıkış_kodu": z.number().nullable(), stdout_sha256_kısa: z.string() }),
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
  rea_browser_caps: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ cdp: z.boolean(), playwright: z.string().nullable() }),
  }),
  rea_browser_nav: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ title: z.string(), url: z.string(), shot: z.string().nullable(), icerik: z.string() }),
  }),
  rea_browser_click: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ title: z.string(), url: z.string(), selector: z.string(), shot: z.string().nullable(), icerik: z.string() }),
  }),
  rea_browser_shot: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ file: z.string(), url: z.string(), title: z.string() }),
  }),
  rea_browser_scenario: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ file: z.string(), dir: z.string() }),
  }),
  // Browser derinligi (BrowserDepth.ts): depo betigi her zaman nesne doner,
  // konsol iletileri tip+metin ciftleridir.
  rea_storage_dump: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ cookies: z.array(z.unknown()), localStorage: z.record(z.string(), z.string().nullable()) }),
  }),
  rea_console_yakala: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    details: z.object({ mesajlar: z.array(z.object({ tip: z.string(), metin: z.string() })), sure_ms: z.number() }),
  }),
  // Firmware cikarma (FirmwareBridge.ts): basarida tool alani secilen
  // araca gore degisir (rea_firmware_binwalk/unblob), handoff tasimaz.
  rea_firmware_extract: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string() }),
  // Frida araclari (FridaPlus.ts, ApiTracer.ts): arac/pid her basarida dolu,
  // durum dizgileri handler'da sabittir. step'in adres/sonraki/vurdu alanlari
  // ajan cevabina gore dusurulebilir (JSON'da alan hic yoktur).
  rea_frida_pause: z.object({ ok: z.literal(true), arac: z.string(), pid: z.number(), durum: z.literal("duraklatildi") }),
  rea_frida_resume: z.object({ ok: z.literal(true), arac: z.string(), pid: z.number(), durum: z.literal("sürdürüldü") }),
  rea_frida_step: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    adres: z.string().optional(), sonraki: z.string().optional(), vurdu: z.boolean().optional(),
  }),
  rea_frida_cond: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    adres: z.string(), tuttu: z.boolean(), hitSayisi: z.number(),
  }),
  rea_frida_stalker: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    cagrilar: z.array(z.string()), sayi: z.number(),
  }),
  rea_frida_api: z.object({
    ok: z.literal(true), arac: z.string(), pid: z.number(),
    cagrilar: z.array(z.object({ api: z.string(), tid: z.number(), args: z.array(z.string()), retval: z.string() })),
    sayi: z.number(),
  }),
  // Hopper istek dosyasi (HopperProvider.ts): kayit tek dalda uretilir,
  // adresler kayit katmaninda her zaman bos dizidir (handler varsayilani).
  rea_hopper_istek: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(),
    adresler: z.array(z.string()), istekDosyasi: z.string(), hopper: z.string(),
  }),
  // IDA batch (IdaProvider.ts): basarida idb dosyasi gercekten uretilmistir.
  rea_ida_idb: z.object({
    ok: z.literal(true), arac: z.string(), hedef: z.string(), idb: z.string(), idat: z.string(),
  }),
  // JEB sorgusu (JebProvider.ts): basarida HTTP durum + govde (16k kirpik) doner.
  rea_jeb_sorgu: z.object({
    ok: z.literal(true), arac: z.string(), url: z.string(), yontem: z.string(), durum: z.number(), govde: z.string(),
  }),
  // Ag yakalama (NetCapture.ts): basarida HAR dosyasi gercekten yazilmistir.
  rea_net_capture: z.object({
    ok: z.literal(true), tool: z.string(), summary: z.string(),
    "kayıt": z.object({ url: z.string(), har: z.string(), bayt: z.number() }),
  }),
  // Unpack yonlendirme (Unpack.ts): ust zarfta ok alani yoktur; yontem dort
  // literaldan biridir, sonucun cekirdegi yalniz ok bayragidir (upx basarisi
  // dahil tum dallar ok tasir).
  rea_unpack_try: z.object({
    yontem: z.enum(["upx", "ilspy", "dump-hunt", "none"]),
    sonuc: z.looseObject({ ok: z.boolean() }),
  }),
  // Unpack avi (UnpackHunt.ts): karar uc literaldan biri, adimlar sirali
  // recetedir (sira/eylem/tool/neden her adimda dolu).
  rea_unpack_hunt: z.object({
    ok: z.literal(true), arac: z.string(), karar: z.enum(["upx", "dotnet", "dump"]),
    adimlar: z.array(z.object({ sira: z.number(), eylem: z.string(), tool: z.string(), neden: z.string() })),
  }),
  rea_electron_ipc: z.object({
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
  rea_js_runtime_observe: z.object({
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
  rea_js_source_bundle: z.object({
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
  rea_electron_fuses: z.object({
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
  rea_electron_window: z.object({
    ok: z.literal(true),
    arac: z.string(),
    bilinen: z.array(z.string()),
    bilinmeyen: z.array(z.string()),
    calisiyor: z.literal(false),
  }),
  rea_apk_splits: z.object({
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
  rea_adb_pull: z.object({
    ok: z.literal(true),
    arac: z.string(),
    uzak: z.string(),
    yerel: z.string(),
    bayt: z.number(),
    cikis: z.literal(0),
  }),
  rea_sqlite_snapshot: z.object({
    ok: z.literal(true),
    arac: z.string(),
    dosya: z.string(),
    sayfaBoyutu: z.number(),
    tablolar: z.array(z.string()),
    details: z.record(z.string(), z.unknown()).optional(),
  }),
  rea_sqlite_query: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_binary_hardening: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_byte_entropy: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_file_strings: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_toolchain_identify: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_pe_deep: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_elf_deep: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_apk_signature: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_model_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_wheel_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_evtx_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_yara_scan: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_minidump_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_packer_identify: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_legacy_native_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_raw_bytes_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_android_axml_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_android_forensics_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_evidence_markdown: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_firmware_fs_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_firmware_mmio_scan: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_web3_deep_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_game_archive_inspect: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_pro_bridges_caps: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_autopilot: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_route_intent: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_expert_gate: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_expert_run: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_artifact_query: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_deb_inspect: z.object({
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
      note: z.string().nullable(),
    }),
  }),
  rea_rom_inspect: z.object({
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
  rea_auditlog_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      record_count: z.number(),
      types: z.array(z.string()),
      first_timestamp: z.number().nullable(),
      last_timestamp: z.number().nullable(),
      coverage: z.literal("auditd-text"),
    }),
  }),
  rea_devicetree_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.string(), total_size: z.number(), version: z.number(),
      nodes: z.array(z.string()),
      properties: z.array(z.object({ node: z.string(), name: z.string(), value_hex: z.string() })),
      truncated: z.boolean(),
    }),
  }),
  rea_fwimage_inspect: z.object({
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
    }),
  }),
  rea_gpu_header_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      format: z.enum(["dds", "ktx2", "glb"]),
      width: z.number().nullable(), height: z.number().nullable(),
      version: z.number().nullable(), declared_length: z.number().nullable(), header_size: z.number().nullable(),
    }),
  }),
  rea_beam_inspect: z.object({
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
  rea_pyc_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      magic: z.number(), flags: z.number(),
      timestamp: z.number().nullable(), hash_hex: z.string().nullable(), version_hint: z.string().nullable(),
    }),
  }),
  rea_v8cache_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      size: z.number(), magic_hex: z.string(), recognized: z.literal(false), coverage: z.literal("unknown"),
    }),
  }),
  rea_uefi_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      volumes: z.array(z.object({
        signature: z.string(), offset: z.number(), header_length: z.number(), fv_length: z.number(),
      })),
      files: z.array(z.object({
        name: z.string(), guid: z.string(), type: z.number(), size: z.number(), offset: z.number(), data_offset: z.number(),
      })),
    }),
  }),
  rea_uefi_extract: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      extracted_bytes: z.number(),
      out: z.string(),
      file: z.object({
        name: z.string(), guid: z.string(), type: z.number(), size: z.number(), offset: z.number(), data_offset: z.number(),
      }),
    }),
  }),
  rea_uefi_nvram_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      signature: z.string(),
      size: z.number().nullable(),
      format: z.number().nullable(),
      state: z.number().nullable(),
      variables: z.array(z.object({
        name: z.string(), data_size: z.number(), attributes: z.number(), offset: z.number(),
      })),
      truncated: z.boolean(),
      unknown_records: z.number(),
    }),
  }),
  rea_vsix_inspect: z.object({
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
    }),
  }),
  rea_oci_inspect: z.object({
    ok: z.literal(true),
    tool: z.string(),
    dosya: z.string(),
    details: z.object({
      layout_version: z.string().nullable(),
      manifests: z.array(z.object({
        media_type: z.string().nullable(), digest: z.string(), size: z.number().nullable(), verified: z.boolean(),
      })),
    }),
  }),
  rea_pkg_inspect: z.object({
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
  rea_angr_explore: z.object({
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
  rea_afl_fuzz: z.object({
    ok: z.literal(true),
    arac: z.string(),
    execs_done: z.number(),
    crashes: z.number(),
    engine: z.string().optional(),
    hangs: z.number().optional(),
    paths_found: z.number().optional(),
  }),
  rea_lldb_script: z.object({
    ok: z.literal(true),
    arac: z.string(),
    stop_reason: z.string().optional(),
    pc: z.number().optional(),
    engine: z.string().optional(),
    output: z.string().optional(),
  }),
  rea_ttd_info: z.object({
    ok: z.literal(true),
    arac: z.string(),
    module_count: z.number(),
    modules: z.array(z.string()),
    engine: z.string().optional(),
  }),
  // RE Workbench (v0.23.0 — 11 tools)
  rea_crypto_constants: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_anti_analysis_scan: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_string_deobfuscate: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_protobuf_wire_decode: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_project_cache: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_kb_annotate: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_kb_export: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_dotnet_cil_inspect: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_js_deobfuscate: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_android_jni_map: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_pcap_streams_ja3: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  // Rust memory engine (reaplus-mem). looseObject: spillover and compact mode add keys.
  rea_mem_regions: z.looseObject({
    ok: z.literal(true),
    regions: z.array(z.object({ base: z.string(), size: z.number(), protect: z.string(), type: z.string(), guard: z.boolean().optional() })),
    truncated: z.boolean(),
  }),
  rea_mem_modules: z.looseObject({
    ok: z.literal(true),
    modules: z.array(z.object({ name: z.string(), base: z.string(), size: z.number(), path: z.string() })),
    truncated: z.boolean(),
  }),
  rea_mem_read: z.looseObject({ ok: z.literal(true), address: z.string(), hex: z.string().optional(), strings: z.array(z.looseObject({ address: z.string(), encoding: z.string(), text: z.string() })).optional(), length: z.number() }),
  rea_mem_scan: z.looseObject({
    ok: z.literal(true), matches: z.array(z.string()), truncated: z.boolean(), scanned_bytes: z.number(), skipped_bytes: z.number(),
  }),
  rea_mem_pointers: z.looseObject({
    ok: z.literal(true),
    chains: z.array(z.object({
      base: z.object({ module: z.string(), offset: z.number() }).nullable(),
      address: z.string(),
      offsets: z.array(z.number()),
    })),
    truncated: z.boolean(),
  }),
  rea_mem_write: z.looseObject({ ok: z.literal(true), address: z.string(), old: z.string(), new: z.string() }),
  rea_mem_dump_info: z.looseObject({
    ok: z.literal(true),
    modules: z.array(z.object({ name: z.string(), base: z.string(), size: z.number() })),
    threads: z.number(),
    regions: z.number(),
    bytes: z.number(),
    arch: z.string(),
  }),
  rea_mem_dump_scan: z.looseObject({ ok: z.literal(true), matches: z.array(z.string()), truncated: z.boolean() }),
  // Apex RE Engine (v0.25.0 — 5 tools)
  rea_capability_matrix: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_patch_diff: z.object({ ok: z.literal(true), tool: z.string(), old_path: z.string(), new_path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_api_hash_emu: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_hook_yara_synth: z.object({ ok: z.literal(true), tool: z.string(), path: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
  rea_protocol_infer: z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) }),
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
  // WP-29-D: salt katalog okuması
  "rea_browser_compare",
  "rea_session_snapshot",
  "rea_analysis_settings",
  "rea_analysis_settings_validate",
  "rea_guided_workflows",
  "rea_route_intent",
  "rea_expert_gate",
  "rea_pcap_packets",
  "rea_electron_ipc",
  "rea_js_runtime_observe",
  "rea_js_source_bundle",
  "discover_tools",
  // Dalga 1
  "rea_evm_selector",
  "rea_wasm_exports",
  "rea_evm_disasm",
  "rea_coverage",
  "rea_sniff",
  "rea_best_motor",
  "rea_fallback",
  "rea_missing_reason",
  "rea_config_suggest",
  "rea_readiness",
  // Dalga 2: b64/metin/JSON girdili saf parser ve hesaplar
  "rea_wasm_sections",
  "rea_wasm_imports",
  "rea_evm_stats",
  "rea_evm_selectors",
  "rea_dos_mz",
  "rea_dos_int21",
  "rea_mips_funcs",
  "rea_dos_psp",
  "rea_go_module",
  "rea_go_version",
  "rea_pwn_gadgets",
  "rea_aot_objc",
  "rea_aot_swift",
  "rea_js_sourcemap",
  "rea_js_bundle",
  "rea_diff_match",
  "rea_diff_summary",
  "rea_recon_funcs",
  "rea_recon_harness",
  "rea_recon_tag",
  "rea_crash_timeline",
  "rea_crash_hint",
  "rea_behavior_timeline",
  "rea_dosya_izi",
  "rea_registry_izi",
  "rea_managed_compare",
  "rea_managed_verify",
  "rea_typedef_oner",
  "rea_electron_window",
  // Dalga 3: b64/metin/JSON girdili saf hesap ve deger donusumleri (kalici
  // durum yazmaz; obligation advance/close gelen defterin yeni halini doner)
  "rea_crash_append",
  "rea_mips_psp_profile",
  "rea_aot_detect",
  "rea_aot_profile",
  "rea_firmware_handoff", // yolu okumaz, yalniz devir notu uretir
  "rea_firmware_caps", // yalniz platform kontrolu
  "rea_process_caps", // surec kosmaz, sabit yetenek kaydi doner
  "rea_evidence_bundle",
  "rea_evidence_verify",
  "rea_evidence_markdown",
  "rea_obligation_advance",
  "rea_obligation_verify",
  "rea_obligation_close",
  "rea_managed_import", // path argumani JSON metnidir, dosya okunmaz
  "rea_fs_diff", // iki snapshot JSON'unu karsilastirir, fs'e cikmaz
  "rea_behavior_full",
  // process_compare girdiyi yok sayar; dosya acmaz. ok:true uretmedigi icin
  // outputSchema almaz. pwn_elf_layout artik dosya okur (FILE_READ_ONLY).
  "rea_process_compare",
]);

// Salt dosya/dizin okuyan kume (dalga 3): handler yalniz readFile/readdir/
// stat kullanir; yazmaz, alt surec calistirmaz, aga cikmaz. Degerler
// READ_ONLY_ANNOTATIONS ile aynidir ama kume ayri tutulur: denetimde "dosya
// yolundan okur" bilgisi kaybolmasin ve bu araclar httpPolicy allowlist'ine
// (ayri, acik liste) kendiliginden girmesin diye. Istisna notlari:
// - rea_jadx_*: jadx kosmaz, onceki decompile ciktisini tarar.
// - rea_hopper_tara / rea_ida_flirt: saglayici ikilisini yoklamaz, salt tarama.
// - rea_crash_kayit_parse/ozet: girdi tek satirlik mevcut yolsa dosyayi acar,
//   degilse ham metin parse eder; iki dal da salt okumadir.
// - rea_scan_repo: surec-ici mtime onbellegi yazar (dis etki degil, memo).
// - rea_investigate: hedefin ilk 4096 baytini okuyup plan uretir.
const FILE_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  "rea_jadx_methods",
  "rea_jadx_xrefs",
  "rea_jadx_read",
  "rea_jadx_class_view",
  "rea_jadx_method_view",
  "rea_android_jni",
  "rea_apktool_resources",
  "rea_flutter_scan",
  "rea_flutter_aot_header",
  "rea_jeb_units",
  "rea_flutter_payload",
  "rea_flutter_snapshot",
  "rea_flutter_blutter",
  "rea_apple_macho",
  "rea_apple_plist",
  "rea_apple_bundle",
  "rea_macho_info",
  "rea_macho_loads",
  "rea_macho_otool",
  "rea_macho_objc",
  "rea_macho_classdump",
  "rea_il2cpp_metadata",
  "rea_il2cpp_dump",
  "rea_il2cpp_methods",
  "rea_go_funclines",
  "rea_go_goresym",
  "rea_go_buildinfo",
  "rea_pwn_elf_layout",
  "rea_bindiff_fonksiyonlar",
  "rea_bindiff_karsilastir",
  "rea_hap_liste",
  "rea_hap_manifest",
  "rea_pe_info",
  "rea_pe_imports",
  "rea_pe_sections",
  "rea_pe_overlay",
  "rea_macho_function_starts",
  "rea_dos_com",
  "rea_hopper_tara",
  "rea_ida_flirt",
  "rea_crash_kayit_parse",
  "rea_crash_ozet",
  "rea_fs_snapshot",
  "rea_js_require",
  "rea_js_export_shape",
  "rea_investigate",
  "rea_pdb_yolu",
  "rea_dwarf_ozet",
  "rea_scan_repo",
  "rea_scan_repo_paralel",
  "rea_pcap_oku",
  "rea_android_dinamik_recete",
  "rea_android_recete_dogrula",
  "rea_electron_fuses",
  "rea_apk_splits",
  "rea_sqlite_snapshot",
  "rea_sqlite_query",
  "rea_binary_hardening",
  "rea_byte_entropy",
  "rea_file_strings",
  "rea_toolchain_identify",
  "rea_pe_deep",
  "rea_elf_deep",
  "rea_apk_signature",
  "rea_model_inspect",
  "rea_wheel_inspect",
  "rea_evtx_inspect",
  "rea_yara_scan",
  "rea_deb_inspect",
  "rea_pkg_inspect",
  "rea_uefi_inspect",
  "rea_vsix_inspect",
  "rea_oci_inspect",
  "rea_uefi_nvram_inspect",
  "rea_gpu_header_inspect",
  "rea_beam_inspect",
  "rea_pyc_inspect",
  "rea_v8cache_inspect",
  "rea_ghidra_batch_decompile",
  "rea_kuna_caps",
  "rea_release_exposure",
  "rea_kuna_selection",
  "rea_ida_hexrays_caps",
  "rea_app_graph",
  "rea_obligation_summary",
  "rea_rom_inspect",
  "rea_auditlog_inspect",
  "rea_devicetree_inspect",
  "rea_fwimage_inspect",
  // REAVM / REAFZ / REALDB / REATD dosyasini okur, yazmaz, alt surec acmaz.
  "rea_minidump_inspect",
  "rea_packer_identify",
  "rea_legacy_native_inspect",
  "rea_raw_bytes_inspect",
  "rea_android_axml_inspect",
  "rea_android_forensics_inspect",
  "rea_firmware_fs_inspect",
  "rea_firmware_mmio_scan",
  "rea_web3_deep_inspect",
  "rea_game_archive_inspect",
  "rea_autopilot",
  "rea_artifact_query",
  "rea_crypto_constants",
  "rea_anti_analysis_scan",
  "rea_string_deobfuscate",
  "rea_protobuf_wire_decode",
  "rea_kb_export",
  "rea_dotnet_cil_inspect",
  "rea_js_deobfuscate",
  "rea_android_jni_map",
  "rea_pcap_streams_ja3",
  "rea_capability_matrix",
  "rea_patch_diff",
  "rea_api_hash_emu",
  "rea_hook_yara_synth",
  "rea_protocol_infer",
  "rea_mem_dump_info",
  "rea_mem_dump_scan",
]);

// Yikici kume (salt-okunur degil): dosya/cikti yazan, cihaza kuran ya da hedef
// sureci degistiren araclar. Her biri handler govdesindeki acik yazma/
// kurulum/suspend/bp cagrisiyla dogrulanmistir; supheli araclar kumeye alinmaz.
const DESTRUCTIVE_TOOLS: ReadonlySet<string> = new Set([
  "rea_afl_fuzz",
  "rea_lldb_script",
  "rea_expert_run",
  "rea_jadx_decompile",
  "rea_jadx_full",
  "rea_apktool_decode",
  "rea_apktool_build",
  "rea_apktool_framework",
  "rea_adb_install",
  "rea_adb_screencap",
  "rea_adb_pull",
  "rea_upx_unpack",
  "rea_ilspy_decompile",
  "rea_unpack_try", // upx sikisiksa <yol>.unpacked yazar
  "rea_browser_shot",
  "rea_browser_scenario",
  "rea_firmware_extract",
  "rea_uefi_extract",
  "rea_ghidra_analyze",
  "rea_ghidra_trace",
  "rea_ghidra_apply_signature",
  "rea_ghidra_define_type",
  "rea_ida_idb",
  "rea_hopper_istek", // istek dosyasini writeFileSync ile yazar
  "rea_frida_pause",
  "rea_frida_resume",
  "rea_frida_step",
  "rea_frida_cond",
  "rea_process_run", // verilen komutu gercekten calistirir
  "rea_r2_debug", // hedefi r2 -d ile calistirir
  "rea_net_capture",
  "rea_pdb_indir", // önbelleğe PDB yazar
  "rea_project_cache", // önbellek temizleyebilir
  "rea_kb_annotate", // KB dosyasına yazar
  "rea_mem_write", // canli surec bellegine yazar
]);

// Dis dunya kume (salt-okunur degil): ag/browser/cihaz/hedef surec ile
// konusur veya harici arac (ghidra/rizin/jadx/apktool/upx/wabt...) calistirir.
// Dalga 3 ayrimi: yalniz dosya okuyan kopruler (jadx_methods, ida_flirt gibi)
// FILE_READ_ONLY_TOOLS'tadir; ama dosya okumadan once alt surecle yetenek
// yoklayanlar (dotnet_metadata: dotnet/monodis/ikdasm --version;
// browser_har_import: npx playwright --version kapisi) buradadir. Kapida
// kalan sablonlar (process_compare, pwn_elf_layout) hicbir kumede degil.
const OPEN_WORLD_TOOLS: ReadonlySet<string> = new Set([
  "rea_angr_explore",
  "rea_afl_fuzz",
  "rea_lldb_script",
  "rea_ttd_info",
  // Ag + browser + uzak MCP ucu
  "rea_browser_nav",
  "rea_browser_targets",
  "rea_browser_click",
  "rea_browser_shot",
  "rea_browser_scenario",
  "rea_browser_caps",
  "rea_storage_dump",
  "rea_console_yakala",
  "rea_net_capture",
  "rea_jeb_sorgu",
  // Cihaz (adb)
  "rea_adb_devices",
  "rea_adb_packages",
  "rea_adb_install",
  "rea_adb_logcat",
  "rea_adb_ls",
  "rea_adb_screencap",
  "rea_adb_pull",
  // Hedef surec (frida) + serbest komut
  "rea_frida_pause",
  "rea_frida_resume",
  "rea_frida_step",
  "rea_frida_cond",
  "rea_frida_stalker",
  "rea_frida_api",
  "rea_process_run",
  // Harici arac calistiran kopruler
  "rea_ghidra_analyze",
  "rea_ghidra_funcs",
  "rea_ghidra_decompile",
  "rea_ghidra_xrefs",
  "rea_ghidra_strings",
  "rea_ghidra_disasm",
  "rea_ghidra_vt",
  "rea_ghidra_trace",
  "rea_ghidra_apply_signature",
  "rea_ghidra_define_type",
  "rea_cutter_funcs",
  "rea_cutter_disasm",
  "rea_cutter_xrefs",
  "rea_cutter_strings",
  "rea_cutter_decompile",
  "rea_cutter_caps",
  "rea_jadx_manifest",
  "rea_jadx_classes",
  "rea_jadx_decompile",
  "rea_jadx_full",
  "rea_apktool_decode",
  "rea_apktool_info",
  "rea_apktool_build",
  "rea_apktool_framework",
  "rea_apktool_caps",
  "rea_dotnet_cil",
  "rea_r2_callgraph",
  "rea_r2_esil",
  "rea_r2_debug",
  "rea_upx_info",
  "rea_upx_unpack",
  "rea_ilspy_decompile",
  "rea_unpack_try",
  "rea_unpack_hunt",
  "rea_wasm_decode",
  "rea_wasm_validate",
  "rea_firmware_extract",
  "rea_uefi_extract",
  "rea_ida_idb",
  // Dalga 3: alt surec yetenek yoklamasi yapan okuyucular
  "rea_dotnet_metadata",
  "rea_browser_har_import",
  // PDB indirici: ağa çıkar (sembol sunucusu)
  "rea_pdb_indir",
  // Dalga G: alt surec calistiran kopruler (otool/Il2CppDumper/GoReSym/blutter)
  "rea_macho_otool",
  "rea_il2cpp_dump",
  "rea_go_goresym",
  "rea_flutter_blutter",
  "rea_pro_bridges_caps",
  "rea_expert_run",
  // Canli surec bellegi (reaplus-mem)
  "rea_mem_regions",
  "rea_mem_modules",
  "rea_mem_read",
  "rea_mem_scan",
  "rea_mem_pointers",
  "rea_mem_write",
]);

const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

// rea_obligation_ledger saftir ama varsayilan ledger_id Date.now()'dan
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
  if (ad === "rea_obligation_ledger") return OBLIGATION_LEDGER_ANNOTATIONS;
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
