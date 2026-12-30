// rea-domains/wasm-evm: WASM + EVM (tamamen offline)
// wabt varsa execFileSync ile gerçek decode, yoksa capability_unsupported.
import { keccak256 } from "js-sha3";
import { execFileSync } from "child_process";
import { dosyaBaytlari } from "../static-plus/Girdi.js";
import { reaplus_wasm_sections } from "./WasmInfo.js";
export type ReaWeResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };
function candidates(): string[] {
  const e = process.env.REA_WABT_BIN;
  return e ? [e, "wasm2wat"] : ["wasm2wat"];
}
// WAT metni doğrudan okunur; ikili wasm wasm2wat ile çözülür. Hiçbir şey yazılmaz.
export function reaplus_wasm_decode(watOrWasmPath: string, offset = 0, limit = 200): ReaWeResult {
  if (!watOrWasmPath) return { ok: false, code: "capability_unsupported", reason: "wasm yolu boş" };
  let ham: Buffer;
  try { ham = dosyaBaytlari(watOrWasmPath); }
  catch (e) { return { ok: false, code: "capability_unsupported", reason: `dosya okunamadı: ${(e as Error).message}` }; }
  const sayfala = (bin: string, metin: string): ReaWeResult => {
    const hepsi = metin.replace(/\r/g, "").replace(/\n$/, "").split("\n");
    const bas = Math.max(0, offset);
    const lines = hepsi.slice(bas, bas + Math.min(5000, Math.max(1, limit)));
    return { ok: true, tool: "reaplus_wasm_decode", summary: `${bin}: ${lines.length}/${hepsi.length} satır`, details: { bin, text: lines.join("\n"), toplam_satir: hepsi.length, offset: bas, truncated: bas + lines.length < hepsi.length } };
  };
  if (ham.subarray(0, 4).toString("latin1") !== "\0asm") {
    const metin = ham.toString("utf8");
    return /^\s*(\(\s*module\b|;;|\(;)/.test(metin) && /\(\s*module\b/.test(metin)
      ? sayfala("wat", metin)
      : { ok: false, code: "capability_unsupported", reason: "WASM (\\0asm) ya da WAT modülü değil" };
  }
  for (const bin of candidates()) {
    try {
      return sayfala(bin, execFileSync(bin, [watOrWasmPath], { encoding: "utf8", timeout: 15000, maxBuffer: 8 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }));
    } catch { /* sonraki adayı dene */ }
  }
  return { ok: false, code: "capability_unsupported", reason: "wasm2wat yok ya da modül çözülemedi (REA_WABT_BIN)" };
}
// WAT yorumlarını (;; satır, iç içe (; blok ;)) atar; dize içlerine dokunmaz.
function yorumsuz(wat: string): string {
  let out = "", derinlik = 0;
  for (let i = 0; i < wat.length; i++) {
    const iki = wat.slice(i, i + 2);
    if (iki === "(;") { derinlik++; i++; }
    else if (derinlik) { if (iki === ";)") { derinlik--; i++; } }
    else if (iki === ";;") { const n = wat.indexOf("\n", i); i = n < 0 ? wat.length : n - 1; }
    else if (wat[i] === '"') {
      let j = i + 1;
      while (j < wat.length && wat[j] !== '"') j += wat[j] === "\\" ? 2 : 1;
      out += wat.slice(i, j + 1);
      i = j;
    } else out += wat[i];
  }
  return out;
}
// WASM export listesi: WAT metni ya da ikili .wasm (path).
export function reaplus_wasm_exports(watText: string, yol?: string): ReaWeResult {
  if (yol) {
    let ham: Buffer;
    try { ham = dosyaBaytlari(yol); }
    catch (e) { return { ok: false, code: "capability_unsupported", reason: `dosya okunamadı: ${(e as Error).message}` }; }
    if (ham.subarray(0, 4).toString("latin1") === "\0asm") {
      const s = reaplus_wasm_sections(ham.toString("base64"));
      if (!s.ok) return { ok: false, code: "capability_unsupported", reason: s.reason };
      const exports = (s.details as { exports: { ad: string; tur: string }[] }).exports;
      return { ok: true, tool: "reaplus_wasm_exports", summary: `${exports.length} export`, details: { names: exports.map((x) => x.ad), modulVar: true, kaydedilen: true, exports } };
    }
    watText = ham.toString("utf8");
  }
  const kod = yorumsuz(watText);
  const names = [...kod.matchAll(/\(\s*export\s+"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  const modulVar = /\(\s*module\b/.test(kod);
  // P-09: geçerli bir modülün export listesi boş olabilir -> ok:true, names:[].
  // Modül işareti de export da yoksa girdi WAT değildir -> capability_unsupported.
  if (!names.length && !modulVar) return { ok: false, code: "capability_unsupported", reason: "WAT modülü/export yok" };
  return {
    ok: true, tool: "reaplus_wasm_exports", summary: `${names.length} export`,
    details: { names, modulVar, kaydedilen: true },
  };
}
// Kanonik ABI tipi: uint→uint256, int→int256, byte→bytes1, tuple'lar özyinelemeli;
// parametre adları ve memory/calldata/indexed gibi niteleyiciler atılır.
function kanonikListe(govde: string): string | null {
  const parcalar: string[] = [];
  let derinlik = 0, bas = 0;
  for (let i = 0; i <= govde.length; i++) {
    const c = govde[i];
    if (c === "(") derinlik++;
    else if (c === ")") derinlik--;
    if (i === govde.length || (c === "," && derinlik === 0)) { parcalar.push(govde.slice(bas, i).trim()); bas = i + 1; }
  }
  if (derinlik !== 0) return null;
  if (parcalar.length === 1 && parcalar[0] === "") return "";
  const out = parcalar.map((p) => {
    const tuple = p.match(/^(?:tuple)?\s*\((.*)\)\s*((?:\[\d*\]\s*)*)/);
    if (tuple) {
      const ic = kanonikListe(tuple[1] as string);
      return ic === null ? null : `(${ic})${(tuple[2] ?? "").replace(/\s/g, "")}`;
    }
    const m = p.match(/^([A-Za-z][A-Za-z0-9]*)\s*((?:\[\s*\d*\s*\]\s*)*)/);
    if (!m) return null;
    const tip = ({ uint: "uint256", int: "int256", byte: "bytes1", fixed: "fixed128x18", ufixed: "ufixed128x18" } as Record<string, string>)[m[1] as string] ?? m[1];
    return `${tip}${(m[2] ?? "").replace(/\s/g, "")}`;
  });
  return out.some((x) => x === null) ? null : out.join(",");
}
export function kanonikImza(sig: string): string | null {
  const m = sig.trim().replace(/^function\s+/, "").match(/^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/);
  if (!m) return null;
  const s = sig.trim().replace(/^function\s+/, "");
  const ac = s.indexOf("(");
  let derinlik = 0;
  for (let i = ac; i < s.length; i++) {
    if (s[i] === "(") derinlik++;
    else if (s[i] === ")" && --derinlik === 0) {
      const ic = kanonikListe(s.slice(ac + 1, i));
      return ic === null ? null : `${m[1]}(${ic})`;
    }
  }
  return null;
}
// EVM selector: "transfer(address,uint256)" -> 0xa9059cbb (ilk 4 byte keccak).
export function reaplus_evm_selector(sig: string): ReaWeResult {
  const kanonik = kanonikImza(sig);
  if (kanonik === null) {
    return { ok: false, code: "capability_unsupported", reason: "geçersiz imza" };
  }
  const sel = keccak256(kanonik).slice(0, 8);
  return { ok: true, tool: "reaplus_evm_selector", summary: `0x${sel}`, details: { sig, kanonik, selector: `0x${sel}` } };
}
