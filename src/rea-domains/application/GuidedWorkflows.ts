// WP-33-D: guided workflow descriptor listesi (calistirma YOK; yalniz
// kayitli rea araclarina adim adim yonlendirme). Adimlarin tool alanlari
// yalniz gercekten kayitli rea araclaridir; test REA_TOOL_NAMES ile dogrular.
export interface GuidedWorkflowStep {
  tool: string;
  purpose: string;
}

export interface GuidedWorkflow {
  id: string;
  title: string;
  summary: string;
  steps: GuidedWorkflowStep[];
}

export const GUIDED_WORKFLOW_TOOLS = ["rea_guided_workflows"] as const;

export const GUIDED_WORKFLOWS: readonly GuidedWorkflow[] = [
  {
    id: "unknown-packer",
    title: "Unknown packer triage",
    summary: "Bilinmeyen paketlenmis ikili icin UPX dene, yonlendirmeyi oku, gerekirse dump recetesine gec.",
    steps: [
      { tool: "rea_upx_info", purpose: "Hedefin UPX sikisik olup olmadigini kontrol et" },
      { tool: "rea_unpack_try", purpose: "UPX ise acmeyi, degilse diger yollari dene" },
      { tool: "rea_unpack_hunt", purpose: "UPX/dotnet degilse dump recetesini al (OEP avi)" },
      { tool: "rea_investigate", purpose: "Acilmis imaj ustunde statik analiz plani" },
    ],
  },
  {
    id: "version-diff",
    title: "Version diff",
    summary: "Iki surumu fonksiyon bazinda karsilastir ve degisiklik ozetini cikar.",
    steps: [
      { tool: "rea_diff_match", purpose: "Iki surumun fonksiyonlarini eslestir" },
      { tool: "rea_diff_summary", purpose: "Eklenen/kaldirilan ozetini uret" },
    ],
  },
  {
    id: "crash-triage",
    title: "Crash triage",
    summary: "Crash olaylarini zaman cizgisine koy, ipucu uret, bulgulari kanit defterine isle.",
    steps: [
      { tool: "rea_crash_append", purpose: "Crash olayini listeye ekle" },
      { tool: "rea_crash_timeline", purpose: "Olay zaman cizgisini cikar" },
      { tool: "rea_crash_hint", purpose: "Sonraki adim ipucunu uret" },
      { tool: "rea_evidence_bundle", purpose: "Bulgulari ve saklanmis kanitlari demetle" },
      { tool: "rea_obligation_ledger", purpose: "Demet kimligi ile yeniden kurulum defteri ac" },
    ],
  },
  {
    id: "release-check",
    title: "Release exposure check",
    summary: "Yayin oncesi dosya/dizin envanterinde gizli deger adi, mutlak yol ve imza alani sizar mi bak.",
    steps: [
      { tool: "rea_release_exposure", purpose: "Kimlik adi/home yolu/imza alani bulgularini tara (deger donmez)" },
      { tool: "rea_analysis_settings", purpose: "Etkin analiz ayarlarini inspect et" },
      { tool: "rea_kuna_selection", purpose: "Kuna motor seciminin PE hedefinde ne sececegini dogrula" },
    ],
  },
] as const;

type Sonuc =
  | {
      ok: true;
      tool: "rea_guided_workflows";
      summary: string;
      details: {
        workflows: GuidedWorkflow[];
        page: { items: GuidedWorkflow[]; offset: number; limit: number; total: number; next_offset: number | null };
      };
    }
  | { ok: false; code: "invalid_argument"; reason: string };

export function rea_guided_workflows(sec: { id?: string; offset?: number; limit?: number } = {}): Sonuc {
  const offset = sec.offset ?? 0;
  const limit = sec.limit ?? 50;
  if (!Number.isInteger(offset) || offset < 0) throw new Error("geçersiz offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error("geçersiz limit");

  let pool: readonly GuidedWorkflow[] = GUIDED_WORKFLOWS;
  if (sec.id !== undefined) {
    pool = GUIDED_WORKFLOWS.filter((w) => w.id === sec.id);
    if (pool.length === 0) {
      return { ok: false, code: "invalid_argument", reason: `bilinmeyen workflow id: ${sec.id} (gecerli: ${GUIDED_WORKFLOWS.map((w) => w.id).join(", ")})` };
    }
  }
  const total = pool.length;
  const dilim = pool.slice(offset, offset + limit);
  return {
    ok: true,
    tool: "rea_guided_workflows",
    summary: `${total} guided workflow`,
    details: {
      workflows: dilim as GuidedWorkflow[],
      page: { items: dilim as GuidedWorkflow[], offset, limit, total, next_offset: offset + limit < total ? offset + limit : null },
    },
  };
}
