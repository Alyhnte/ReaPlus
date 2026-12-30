// rea-plus unpack-hunt: bilinmeyen packer için rehberli akış.
// Karar ağacı: upx-info -> upx-dene -> dotnet? ilspy -> dump reçetesi (x64dbg OEP).
// SAF karar + gerçek alt çağrılar (upc/ilspy mevcut köprüler üstünden değil, bağımsız).
import { existsSync } from "node:fs";
import { reaplus_upx_info } from "./Unpack.js";
import { dotnetDllMi } from "./Unpack.js";
import { reaplus_packer_identify } from "../nextgen/WindowsNativeNext.js";

export const UNPACKHUNT_TOOLS = ["reaplus_unpack_hunt"] as const;

export interface HuntAdimi {
  sira: number;
  eylem: string;
  tool: string;
  neden: string;
}

interface Tespit { name: string; category: string; suggested_action: string }

export function reaplus_unpack_hunt(yol: string): { ok: true; arac: string; karar: string; paketleyiciler?: string[]; adimlar: HuntAdimi[] } | { ok: false; code: "capability_unsupported"; neden: string } {
  if (!yol || !existsSync(yol)) {
    return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${yol}` };
  }
  // 1) UPX dene (gerçek).
  const upx = reaplus_upx_info(yol);
  if (upx.ok && (upx as { sikisik?: boolean }).sikisik) {
    return {
      ok: true, arac: "reaplus_unpack_hunt", karar: "upx",
      adimlar: [{ sira: 1, eylem: "upx ile aç", tool: "reaplus_upx_unpack", neden: "sıkışık tespit edildi" }],
    };
  }
  // 2) İmza tabanlı tanıma: bilinen paketleyici/kurucu için özel reçete.
  const tanima = reaplus_packer_identify(yol);
  const tespitler = tanima.ok ? ((tanima.details as { detections?: Tespit[] }).detections ?? []) : [];
  const adlar = tespitler.map((x) => x.name);
  const tek = (karar: string, eylem: string, tool: string, neden: string) =>
    ({ ok: true as const, arac: "reaplus_unpack_hunt", karar, paketleyiciler: adlar, adimlar: [{ sira: 1, eylem, tool, neden }] });
  if (adlar.includes("PyInstaller")) return tek("pyinstaller", "CArchive/PYZ içeriğini çıkar", "reaplus_pyinstaller_extract", "PyInstaller cookie bulundu; çıkan .pyc dosyaları reaplus_pyc_inspect ile incelenir");
  const betikli = tespitler.find((x) => x.category === "bundler");
  if (betikli) return tek("bundler", betikli.suggested_action, "reaplus_legacy_native_inspect", `${betikli.name} paketi`);
  const kurucu = tespitler.find((x) => x.category === "installer");
  if (kurucu) return tek("installer", kurucu.suggested_action, "reaplus_pe_overlay", `${kurucu.name}: yük overlay'dedir`);
  // 3) .NET mi (CLR dizini)? ilspy yolu.
  if (dotnetDllMi(yol)) return tek("dotnet", "ilspycmd ile C# üret", "reaplus_ilspy_decompile", "managed assembly");
  // 3) Bilinmeyen packer: OEP dump reçetesi (x64dbg, Scylla).
  return {
    ok: true, arac: "reaplus_unpack_hunt", karar: "dump", paketleyiciler: adlar,
    adimlar: [
      { sira: 1, eylem: "x64dbg ile aç, entry'de dur", tool: "debug_open", neden: adlar.length ? `${adlar.join(", ")} tespit edildi; OEP avı başlar` : "OEP avı başlar" },
      { sira: 2, eylem: "memory breakpoint ile OEP'yi yakala (yazma->çalıştırma geçişi)", tool: "debug_breakpoint", neden: "unpack sonrası kod belirir" },
      { sira: 3, eylem: "Scylla ile dump + IAT rebuild", tool: "debug_plugin", neden: "çalışır imaj çıkar" },
      { sira: 4, eylem: "dump üstünde statik analiz", tool: "reaplus_investigate", neden: "açılmış binary" },
    ],
  };
}
