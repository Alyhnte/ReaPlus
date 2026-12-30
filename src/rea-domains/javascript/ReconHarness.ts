// rea-domains/javascript: decompiler pseudocode'undan fonksiyon listesi, C harness
// taslağı ve vaka etiketi kaydı (offline).
import { createHash } from "node:crypto";
export type ReaReconResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

// Case hedefi: 3205 numaralı soruşturma vakası varsayılan bağlamdır.
export const RECON_CASE = "3205";

// Kapı: pseudocode metni boşsa harness üretilemez.
function needPseudo(pseudo: string): ReaReconResult | null {
  // En az bir fonksiyon gövdesi sinyali aranır.
  if (!pseudo || pseudo.trim().length < 16) {
    return { ok: false, code: "capability_unsupported", reason: "pseudocode yok/çok kısa" };
  }
  return null;
}

const C_ANAHTAR = new Set(["if", "for", "while", "switch", "return", "sizeof", "else", "do", "function", "case"]);
export interface CFonksiyon { ad: string; donus: string; parametreler: string; govde: string | null }

// C imzaları: "<dönüş tipi> ad(parametreler)" ardından gövde ya da ';'.
export function cImzalari(pseudo: string): CFonksiyon[] {
  const out = new Map<string, CFonksiyon>();
  const re = /^[ \t]*((?:[A-Za-z_]\w*[ \t*]+|[A-Za-z_]\w*[ \t]*\*+[ \t]*)+?)\**([A-Za-z_]\w*)[ \t\r\n]*\(([^;{}()]*)\)[ \t\r\n]*([{;])/gm;
  for (let m = re.exec(pseudo); m; m = re.exec(pseudo)) {
    const ad = m[2] as string;
    const donus = m[0].slice(0, m[0].indexOf(ad)).trim();
    if (C_ANAHTAR.has(ad) || C_ANAHTAR.has(donus.split(/\W+/)[0] ?? "")) continue;
    let govde: string | null = null;
    if (m[4] === "{") {
      let derinlik = 0;
      for (let i = m.index + m[0].length - 1; i < pseudo.length; i++) {
        if (pseudo[i] === "{") derinlik++;
        else if (pseudo[i] === "}" && --derinlik === 0) { govde = pseudo.slice(m.index, i + 1).trim(); break; }
      }
    }
    if (!out.has(ad) || govde) out.set(ad, { ad, donus, parametreler: (m[3] as string).trim(), govde });
  }
  return [...out.values()].slice(0, 200);
}

// Fonksiyon listesi: C imzaları, sub_XXXX ve "function ad" kalıpları.
export function reaplus_recon_funcs(pseudo: string): ReaReconResult {
  const gate = needPseudo(pseudo);
  if (gate) return gate;
  const subs = [...new Set(pseudo.match(/sub_[0-9A-Fa-f]+/g) ?? [])];
  const fns = pseudo.match(/function\s+([A-Za-z0-9_]+)/g) ?? [];
  const imzalar = cImzalari(pseudo).map((f) => ({ ad: f.ad, donus: f.donus, parametreler: f.parametreler, tanim: f.govde !== null }));
  const total = new Set([...subs, ...fns, ...imzalar.map((f) => f.ad)]).size;
  if (!total) return { ok: false, code: "capability_unsupported", reason: "fonksiyon sinyali yok" };
  return { ok: true, tool: "reaplus_recon_funcs", summary: `${total} fonksiyon adayı`, details: { subs: subs.slice(0, 50), fns: fns.slice(0, 50), imzalar } };
}

const TIPLER: Record<string, string> = {
  undefined: "unsigned char", undefined1: "unsigned char", undefined2: "unsigned short", undefined4: "unsigned int", undefined8: "unsigned long long",
  byte: "unsigned char", uchar: "unsigned char", ushort: "unsigned short", uint: "unsigned int", ulong: "unsigned long", ulonglong: "unsigned long long", longlong: "long long",
  __int8: "signed char", __int16: "short", __int32: "int", __int64: "long long", _BYTE: "unsigned char", _WORD: "unsigned short", _DWORD: "unsigned int", _QWORD: "unsigned long long",
  BYTE: "unsigned char", WORD: "unsigned short", DWORD: "unsigned int", BOOL: "int",
};

// C harness: decompiler tip takma adları, prototipler, tanımlar ve her fonksiyonu
// sıfır argümanla çağıran main. Gövde derlenmiyorsa elle düzeltilmesi gerekir.
export function reaplus_recon_harness(pseudo: string, caseId = RECON_CASE): ReaReconResult {
  const gate = needPseudo(pseudo);
  if (gate) return gate;
  if (!caseId) return { ok: false, code: "capability_unsupported", reason: "case kimliği yok" };
  const found = reaplus_recon_funcs(pseudo);
  if (!found.ok) return found;
  const imzalar = cImzalari(pseudo);
  const tanimli = new Set(imzalar.map((f) => f.ad));
  const disSemboller = [...new Set(pseudo.match(/sub_[0-9A-Fa-f]+/g) ?? [])].filter((n) => !tanimli.has(n)).slice(0, 100);
  const argSayisi = (p: string) => (!p || p === "void" ? 0 : p.split(",").length);
  const kullanilan = Object.keys(TIPLER).filter((t) => new RegExp(`\\b${t}\\b`).test(pseudo));
  const temiz = (s: string) => s.replace(/\b__(fastcall|stdcall|cdecl|thiscall|noreturn)\b\s*/g, "");
  const calistirilabilir = imzalar.filter((f) => f.govde && f.ad !== "main");
  const lines = [
    `/* case ${caseId} harness taslağı */`, "#include <stdio.h>", "#include <string.h>",
    ...kullanilan.map((t) => `typedef ${TIPLER[t]} ${t};`),
    ...disSemboller.map((n) => `void ${n}(void) { puts("stub ${n}"); }`),
    ...calistirilabilir.map((f) => `${temiz(f.donus)} ${f.ad}(${f.parametreler || "void"});`),
    ...calistirilabilir.map((f) => temiz(f.govde as string)),
    "int main(void) {",
    ...calistirilabilir.map((f) => `  puts("call ${f.ad}"); ${f.ad}(${Array(argSayisi(f.parametreler)).fill("0").join(", ")});`),
    "  return 0;", "}",
  ];
  return { ok: true, tool: "reaplus_recon_harness", summary: `${calistirilabilir.length} fonksiyon çağrılıyor, ${disSemboller.length} stub`, details: { caseId, harness: lines.join("\n"), cagrilan: calistirilabilir.map((f) => f.ad), stublar: disSemboller } };
}

// Vaka etiketi kaydı: verilen not ve pseudocode'un özeti/fonksiyonları. Diske yazmaz.
export function reaplus_recon_tag(caseId = RECON_CASE, note?: string, pseudo?: string): ReaReconResult {
  if (!caseId) return { ok: false, code: "capability_unsupported", reason: "case kimliği yok" };
  const ek = pseudo
    ? { sha256: createHash("sha256").update(pseudo).digest("hex"), fonksiyonlar: [...new Set([...cImzalari(pseudo).map((f) => f.ad), ...(pseudo.match(/sub_[0-9A-Fa-f]+/g) ?? [])])].slice(0, 100) }
    : {};
  return { ok: true, tool: "reaplus_recon_tag", summary: `case ${caseId} etiket kaydı (yazılmadı)`, details: { caseId, note: note ?? "", ...ek } };
}
