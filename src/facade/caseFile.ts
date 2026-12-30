// A case file per analysed target: findings and their evidence accumulate across
// calls and sessions, and yield the bundle, obligation ledger and report.
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import { hashFileSha256 } from "../rea-domains/re-workbench/ProjectCache.js";
import { reaplus_evidence_markdown } from "../rea-domains/nextgen/AndroidMobileNext.js";
import { redactSecrets } from "../rea-domains/application/ReleaseExposure.js";
import { readArtifact } from "../server/artifactStore.js";
import { fail } from "../rea-domains/forensics/evidenceIo.js";
import { buildEvidenceBundle, type EvidenceItem, type RetainedEvidence } from "./evidenceBundle.js";
import { advanceObligation, build_reconstruction_obligation_ledger, summarizeObligationLedger } from "./obligationLedger.js";

interface Finding {
  title: string;
  severity: string;
  note: string | null;
  code: string | null;
  test: string | null;
  evidence: string[];
  updated_at: string;
}
interface CaseDocument {
  schema: "reaplus-case-v1";
  target_sha256: string;
  target_name: string;
  findings: Finding[];
  evidence: Array<{ id: string; tool: string; sha256: string; bytes: number }>;
}

export function caseRootDir(env: NodeJS.ProcessEnv = process.env): string {
  return env["REA_CASE_DIR"]?.trim()
    || (process.platform === "win32"
      ? join(env["LOCALAPPDATA"]?.trim() || join(homedir(), "AppData", "Local"), "rea-plus", "cases")
      : join(env["XDG_DATA_HOME"]?.trim() || join(homedir(), ".local", "share"), "rea-plus", "cases"));
}

export interface CaseInput {
  action: "add" | "show" | "bundle" | "ledger" | "report";
  target: string;
  finding?: string | undefined;
  severity?: string | undefined;
  note?: string | undefined;
  code?: string | undefined;
  test?: string | undefined;
  artifact_id?: string | undefined;
}

function bundleOf(doc: CaseDocument) {
  const byId = new Map(doc.evidence.map((e) => [e.id, e]));
  const retained: RetainedEvidence[] = doc.evidence.map((e) => ({ id: `ev_${e.id}`, sha256: e.sha256, bytes: e.bytes, mime: "application/json" }));
  const items: EvidenceItem[] = doc.findings.flatMap((f) => {
    const inline = `[${f.severity}] ${f.note ?? f.title}`.slice(0, 2000);
    const refs = f.evidence.filter((id) => byId.has(id));
    return refs.length ? refs.map((id) => ({ ad: f.title, inline, ref: `ev_${id}` as const })) : [{ ad: f.title, inline }];
  });
  return buildEvidenceBundle(items, retained);
}

function ledgerOf(doc: CaseDocument) {
  const toolsSha = bundleOf(doc).tools_sha256;
  let ledger = build_reconstruction_obligation_ledger(doc.findings.map((f) => f.title), { tools_sha256: toolsSha, evidence_digest: bundleOf(doc).digest });
  for (const f of doc.findings) if (f.code) ledger = advanceObligation(ledger, f.title, f.code, f.test ?? undefined);
  return ledger;
}

export function reaplus_case(input: CaseInput) {
  let sha: string;
  let name: string;
  try {
    if (existsSync(input.target) && statSync(input.target).isFile()) {
      sha = hashFileSha256(input.target).sha256;
      name = basename(input.target);
    } else if (/^[a-f0-9]{64}$/i.test(input.target)) {
      sha = input.target.toLowerCase();
      name = `sha256:${sha.slice(0, 12)}`;
    } else return fail("target must be an existing file or its full 64-character SHA-256");
  } catch (e) {
    return fail(`target could not be read: ${(e as Error).message}`);
  }
  const dir = join(caseRootDir(), sha.slice(0, 32));
  const file = join(dir, "case.json");
  let doc: CaseDocument = { schema: "reaplus-case-v1", target_sha256: sha, target_name: name, findings: [], evidence: [] };
  if (existsSync(file)) {
    try {
      doc = JSON.parse(readFileSync(file, "utf8")) as CaseDocument;
      if (doc.schema !== "reaplus-case-v1") throw new Error("unknown schema");
    } catch (e) {
      // Never overwrite a case that cannot be read.
      return fail(`case file is damaged: ${file}: ${(e as Error).message}`, "integrity_error");
    }
  }
  const ok = (summary: string, details: Record<string, unknown>) => ({ ok: true as const, tool: "reaplus_case" as const, summary, details: { case_file: file, target_sha256: sha, target_name: doc.target_name, ...details } });

  if (input.action === "add") {
    const title = input.finding?.trim();
    if (!title) return fail("add needs finding (a short title)");
    if (input.test && !input.code && !doc.findings.find((f) => f.title === title)?.code) return fail("a test needs a code reference first");
    let finding = doc.findings.find((f) => f.title === title);
    if (!finding) {
      finding = { title, severity: "info", note: null, code: null, test: null, evidence: [], updated_at: "" };
      doc.findings.push(finding);
    }
    if (input.artifact_id) {
      const artifact = readArtifact(input.artifact_id);
      if (!artifact) return fail(`artifact ${input.artifact_id} is missing, expired or altered; re-run the source tool`);
      // Artifacts expire after minutes, so the case keeps its own copy.
      mkdirSync(join(dir, "evidence"), { recursive: true });
      writeFileSync(join(dir, "evidence", `${input.artifact_id}.json`), artifact.serialized, { encoding: "utf8", mode: 0o600 });
      if (!doc.evidence.some((e) => e.id === input.artifact_id)) {
        doc.evidence.push({ id: input.artifact_id, tool: artifact.tool, sha256: artifact.sha256, bytes: Buffer.byteLength(artifact.serialized) });
      }
      if (!finding.evidence.includes(input.artifact_id)) finding.evidence.push(input.artifact_id);
    }
    if (input.severity) finding.severity = input.severity;
    if (input.note !== undefined) finding.note = redactSecrets(input.note);
    if (input.code) finding.code = input.code;
    if (input.test) finding.test = input.test;
    finding.updated_at = new Date().toISOString();
    mkdirSync(dir, { recursive: true });
    writeFileSync(`${file}.tmp`, `${JSON.stringify(doc, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(`${file}.tmp`, file);
    return ok(`finding saved; case holds ${doc.findings.length} finding(s), ${doc.evidence.length} evidence file(s)`, { finding });
  }

  if (!doc.findings.length) return fail("this target has no case yet; start with action add");
  if (input.action === "show") return ok(`${doc.findings.length} finding(s), ${doc.evidence.length} evidence file(s)`, { findings: doc.findings, evidence: doc.evidence });
  if (input.action === "bundle") {
    const bundle = bundleOf(doc);
    return ok(`evidence bundle ${bundle.digest.slice(0, 12)} with ${bundle.items.length} item(s)`, { bundle });
  }
  const ledger = ledgerOf(doc);
  const coverage = summarizeObligationLedger(ledger);
  if (input.action === "ledger") return ok(`ledger: ${coverage.coverage_percent}% tested`, { ledger, coverage });
  const report = reaplus_evidence_markdown(JSON.stringify(bundleOf(doc)), `Case report: ${doc.target_name}`);
  if (!report.ok) return fail("report could not be rendered");
  const tail = [
    "",
    "## Obligations",
    "",
    `Coded ${coverage.coded_percent}% · tested ${coverage.coverage_percent}%`,
    "",
    ...ledger.links.map((l) => `- ${redactSecrets(l.bulgu)}: ${l.durum}${l.kod ? ` (${l.kod}${l.test ? `, ${l.test}` : ""})` : ""}`),
    "",
    `Target SHA-256: \`${sha}\``,
    "",
  ].join("\n");
  const markdown = String(report.details.markdown) + tail;
  return ok(`report (${markdown.length} chars, ${doc.findings.length} finding(s))`, { markdown, coverage });
}
