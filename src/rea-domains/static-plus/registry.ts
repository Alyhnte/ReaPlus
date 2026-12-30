// Statik analiz ek araçları: kayıt satırı ve metadata tek yerde; paylaşılan
// dosyalar (registerReaTools.ts, toolMetadata.ts) yalnız bu tabloyu yayar.
import * as z from "zod/v4";
import { reaplus_pyinstaller_extract } from "./PyInstaller.js";
import { reaplus_binary_gadgets } from "../wasm-evm/Gadget.js";
import { reaplus_ghidra_rename_comment } from "../ghidra/GhidraBridge.js";
import { reaplus_authenticode_verify, reaplus_pdb_symbols, reaplus_pe_exports, reaplus_pe_functions, reaplus_pe_resources_extract } from "./PeAraclari.js";

export type StaticPlusKind = "read" | "write" | "external" | "external-write";

export interface StaticPlusTool {
  ad: string;
  aciklama: string;
  sema: z.ZodObject<z.ZodRawShape>;
  calistir: (a: any) => unknown;
  cikti: z.ZodType;
  tur: StaticPlusKind;
}

const yol = z.string().min(1);
const offset = z.number().int().min(0).optional();
const limit = z.number().int().min(1).max(5000).optional();
const sayfali = { sayi: z.number(), toplam: z.number(), offset: z.number(), truncated: z.boolean() };
const govde = { ok: z.literal(true), arac: z.string(), dosya: z.string() };

export const STATIC_PLUS: readonly StaticPlusTool[] = [
  {
    ad: "reaplus_pe_exports",
    aciklama: "PE export table: names, ordinals, RVAs and forwarders (paged, name filter).",
    sema: z.object({ path: yol, filter: z.string().optional(), offset, limit }),
    calistir: (a) => reaplus_pe_exports(a.path, a),
    cikti: z.looseObject({ ...govde, ...sayfali, dll: z.string().nullable(), exports: z.array(z.looseObject({ ordinal: z.number(), ad: z.string().nullable(), rva: z.string(), forwarder: z.string().nullable() })) }),
    tur: "read",
  },
  {
    ad: "reaplus_pdb_symbols",
    aciklama: "Read symbols from a PDB (path = PDB or its PE): list/filter, or resolve an RVA to name+offset. Finds the PDB next to the PE or in the reaplus_pdb_indir cache.",
    sema: z.object({ path: yol, pdb_path: yol.optional(), address: z.string().min(1).optional(), filter: z.string().optional(), offset, limit }),
    calistir: (a) => reaplus_pdb_symbols(a.path, a),
    cikti: z.looseObject({ ...govde, pdb: z.string(), pe_eslesmesi_dogrulandi: z.boolean(), sembol_sayisi: z.number() }),
    tur: "read",
  },
  {
    ad: "reaplus_pe_functions",
    aciklama: "PE function boundaries from .pdata plus export/PDB/entry names (no external tool).",
    sema: z.object({ path: yol, pdb_path: yol.optional(), filter: z.string().optional(), offset, limit }),
    calistir: (a) => reaplus_pe_functions(a.path, a),
    cikti: z.looseObject({ ...govde, ...sayfali, pdb: z.string().nullable(), fonksiyonlar: z.array(z.looseObject({ rva: z.string(), boyut: z.number().nullable(), ad: z.string().nullable(), kaynak: z.string() })) }),
    tur: "read",
  },
  {
    ad: "reaplus_pe_resources_extract",
    aciklama: "List PE resources (type/name/lang/size/sha256) and, with out, extract them (icons as .ico).",
    sema: z.object({ path: yol, out: yol.optional(), type: z.string().optional(), offset, limit }),
    calistir: (a) => reaplus_pe_resources_extract(a.path, a),
    cikti: z.looseObject({ ...govde, ...sayfali, yazilan: z.number(), kaynaklar: z.array(z.looseObject({ tur: z.string(), ad: z.string(), boyut: z.number(), dosya: z.string().nullable() })) }),
    tur: "write",
  },
  {
    ad: "reaplus_authenticode_verify",
    aciklama: "Verify Authenticode validity incl. catalog signatures and certificate chain (Windows Get-AuthenticodeSignature).",
    sema: z.object({ path: yol }),
    calistir: (a) => reaplus_authenticode_verify(a.path),
    cikti: z.looseObject({ ...govde, gecerli: z.boolean(), status: z.string(), signature_type: z.string() }),
    tur: "external",
  },
  {
    ad: "reaplus_pyinstaller_extract",
    aciklama: "List a PyInstaller executable's CArchive/PYZ entries and, with out, extract them as files and .pyc (inspect with reaplus_pyc_inspect). Python is not run.",
    sema: z.object({ path: yol, out: yol.optional(), filter: z.string().optional(), offset, limit }),
    calistir: (a) => reaplus_pyinstaller_extract(a.path, a),
    cikti: z.looseObject({ ...govde, ...sayfali, python: z.string(), yazilan: z.number(), girdiler: z.array(z.looseObject({ ad: z.string(), tur: z.string(), boyut: z.number(), dosya: z.string().nullable() })), uyarilar: z.array(z.string()) }),
    tur: "write",
  },
  {
    ad: "reaplus_binary_gadgets",
    aciklama: "Scan the executable sections of an x86/x86-64 ELF or PE for ROP/JOP gadgets (filter, paging).",
    sema: z.object({ path: yol, filtre: z.string().optional(), max_insns: z.number().int().min(1).max(8).optional(), offset, limit: z.number().int().min(1).max(1000).optional() }),
    calistir: (a) => reaplus_binary_gadgets(a.path, a),
    cikti: z.looseObject({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.looseObject({ n: z.number(), arch: z.string(), gadgets: z.array(z.object({ address: z.string(), text: z.string() })), truncated: z.boolean() }) }),
    tur: "read",
  },
  {
    ad: "reaplus_ghidra_rename_comment",
    aciklama: "Rename the function/label at an address and/or attach a comment in the cached Ghidra project; later decompile calls show it (needs the project cache).",
    sema: z.object({ path: z.string().min(1), addr: z.string().min(1), name: z.string().min(1).optional(), comment: z.string().optional() }),
    calistir: (a) => reaplus_ghidra_rename_comment(a.path, a.addr, a.name, a.comment),
    cikti: z.looseObject({ ok: z.literal(true), arac: z.string(), hedef: z.string(), addr: z.string(), sonuc: z.record(z.string(), z.unknown()), kalici: z.boolean() }),
    tur: "external-write",
  },
];

export const staticPlusAdlari = (...turler: StaticPlusKind[]): string[] =>
  STATIC_PLUS.filter((t) => turler.includes(t.tur)).map((t) => t.ad);
