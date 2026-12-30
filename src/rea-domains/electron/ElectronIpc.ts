// Electron IPC kanal envanteri: JS/TS kaynak METNİNDEN statik okuma.
// Electron başlatılmaz, IPC çağrısı yapılmaz, kod çalıştırılmaz.
export const ELECTRON_IPC_TOOLS = ["reaplus_electron_ipc"] as const;

export type IpcTur = "main" | "renderer" | "bridge";
export type IpcKanal = { kind: IpcTur; channel: string; offset: number; static: true };
export type IpcBilinmeyen = {
  kind: IpcTur; offset: number; reason: string;
  prefix?: string; ifade?: string; dynamic?: boolean;
};
type Engel = { ok: false; code: "capability_unsupported"; reason: string };

const MAX_KAYIT = 500;
const ARG = "((?:`[^`]*`)|(?:\"(?:[^\"\\\\]|\\\\.)*\")|(?:'(?:[^'\\\\]|\\\\.)*')|([A-Za-z_$][\\w$]*))";
const IPC_RE = new RegExp(`\\b(ipcMain|ipcRenderer|contextBridge)\\s*\\.\\s*(handle|handleOnce|on|once|invoke|send|sendSync|sendToHost|postMessage|exposeInMainWorld)\\s*\\(\\s*${ARG}`, "g");
// Ana süreçten renderer'a: webContents/sender.send, event.reply; kanal ikinci argümandaysa ilki atlanır.
const GONDER_RE = new RegExp(`\\b(webContents|sender|event)\\s*\\.\\s*(send|postMessage|reply)\\s*\\(\\s*${ARG}`, "g");
const HEDEFLI_RE = new RegExp(`\\b(ipcRenderer|webContents)\\s*\\.\\s*(sendTo|sendToFrame)\\s*\\(\\s*(?:\\[[^\\]]*\\]|[^,()]+)\\s*,\\s*${ARG}`, "g");

function engel(reason: string): Engel {
  return { ok: false, code: "capability_unsupported", reason };
}

// Yorumları aynı uzunlukta boşlukla maskeler; offset'ler bozulmaz.
function yorumMask(kod: string): string {
  let out = kod.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  out = out.replace(/(^|[^:"'`])\/\/.*$/gm, (m, once: string) => once + " ".repeat(m.length - once.length));
  return out;
}

function tur(receiver: string): IpcTur {
  return receiver === "ipcMain" ? "main" : receiver === "ipcRenderer" ? "renderer" : "bridge";
}

function sabitDize(ham: string): string {
  if (ham.startsWith('"') || ham.startsWith("'")) {
    const govde = ham.slice(1, -1);
    return govde.replace(/\\(['"\\])/g, "$1").replace(/\\n/g, "\n").replace(/\\t/g, "\t");
  }
  return ham.slice(1, -1); // backtick, ${} içermeyen
}

export function reaplus_electron_ipc(kaynak: string, dosya?: string) {
  if (typeof kaynak !== "string" || !kaynak.trim()) return engel("IPC kaynak metni boş");
  if (kaynak.length > 4 * 1024 * 1024) return engel("IPC kaynak metni 4 MiB sınırını aşıyor");
  const kod = yorumMask(kaynak);
  const channels: IpcKanal[] = [];
  const unknown: IpcBilinmeyen[] = [];
  const eslesmeler = [...kod.matchAll(IPC_RE), ...kod.matchAll(GONDER_RE), ...kod.matchAll(HEDEFLI_RE)].sort((a, b) => a.index! - b.index!);
  for (const m of eslesmeler) {
    const receiver = m[1] as string;
    const kind = receiver === "ipcRenderer" || receiver === "contextBridge" || receiver === "ipcMain" ? tur(receiver) : "main";
    const arg = m[3] as string;
    const offset = m.index ?? 0;
    if (arg.startsWith("`")) {
      const govde = arg.slice(1, -1);
      const ix = govde.indexOf("${");
      if (ix >= 0) {
        unknown.push({ kind, offset, prefix: govde.slice(0, ix), dynamic: true, reason: "şablonda dinamik ifade" });
      } else if (channels.length < MAX_KAYIT) {
        channels.push({ kind, channel: govde, offset, static: true });
      }
      continue;
    }
    if (arg.startsWith('"') || arg.startsWith("'")) {
      const channel = sabitDize(arg);
      if (channel && channels.length < MAX_KAYIT) channels.push({ kind, channel, offset, static: true });
      continue;
    }
    unknown.push({ kind, offset, ifade: arg.slice(0, 120), reason: "dinamik kanal ifadesi" });
  }
  const counts = {
    main: channels.filter((c) => c.kind === "main").length,
    renderer: channels.filter((c) => c.kind === "renderer").length,
    bridge: channels.filter((c) => c.kind === "bridge").length,
    unknown: unknown.length,
  };
  return {
    ok: true as const, tool: "reaplus_electron_ipc",
    summary: `${channels.length} kanal, ${unknown.length} bilinmeyen`,
    details: {
      ...(dosya ? { dosya } : {}), channels, unknown, counts,
      truncated: channels.length >= MAX_KAYIT || unknown.length >= MAX_KAYIT,
    },
  };
}
