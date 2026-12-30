// Statik analiz ek araçları: kayıt satırı ve metadata tek yerde; paylaşılan
// dosyalar (registerReaTools.ts, toolMetadata.ts) yalnız bu tabloyu yayar.
import * as z from "zod/v4";
import { reaplus_ghidra_rename_comment } from "../ghidra/GhidraBridge.js";

export type StaticPlusKind = "read" | "write" | "external" | "external-write";

export interface StaticPlusTool {
  ad: string;
  aciklama: string;
  sema: z.ZodObject<z.ZodRawShape>;
  calistir: (a: any) => unknown;
  cikti: z.ZodType;
  tur: StaticPlusKind;
}

export const STATIC_PLUS: readonly StaticPlusTool[] = [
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
