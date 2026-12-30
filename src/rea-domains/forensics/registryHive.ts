// Offline Windows registry hive (regf) reader: keys, values and the usual
// persistence/execution artifacts (Run keys, services, UserAssist).
import { fail, filetimeIso, readEvidence } from "./evidenceIo.js";

interface Value { name: string; type: string; data: string | number | string[] }
interface Key { offset: number; name: string; modified: string | null; subkeys: number; values: number }

const TYPES = ["REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"];

class Hive {
  constructor(private readonly buf: Buffer) {
    if (buf.length < 4096 + 32 || buf.toString("latin1", 0, 4) !== "regf") throw new Error("not a registry hive (no regf header)");
  }

  get root(): Key {
    return this.key(this.buf.readUInt32LE(36));
  }

  private cell(offset: number): Buffer {
    const at = 4096 + offset;
    const size = Math.abs(this.buf.readInt32LE(at));
    if (size < 4 || at + size > this.buf.length) throw new Error(`bad cell at 0x${offset.toString(16)}`);
    return this.buf.subarray(at + 4, at + size);
  }

  private name(cell: Buffer, at: number, length: number, ascii: boolean): string {
    return cell.toString(ascii ? "latin1" : "utf16le", at, at + length);
  }

  private key(offset: number): Key {
    const c = this.cell(offset);
    if (c.toString("latin1", 0, 2) !== "nk") throw new Error(`no key node at 0x${offset.toString(16)}`);
    return {
      offset,
      name: this.name(c, 76, c.readUInt16LE(72), (c.readUInt16LE(2) & 0x20) !== 0),
      modified: filetimeIso(c.readBigUInt64LE(4)),
      subkeys: c.readUInt32LE(20),
      values: c.readUInt32LE(36),
    };
  }

  children(key: Key): Key[] {
    if (key.subkeys === 0) return [];
    const out: Key[] = [];
    const walk = (offset: number, depth: number) => {
      const list = this.cell(offset);
      const sig = list.toString("latin1", 0, 2);
      const count = list.readUInt16LE(2);
      const step = sig === "lf" || sig === "lh" ? 8 : 4;
      for (let i = 0; i < count && out.length < 100_000; i++) {
        const target = list.readUInt32LE(4 + i * step);
        if (sig === "ri") {
          if (depth < 4) walk(target, depth + 1);
        } else out.push(this.key(target));
      }
    };
    walk(this.cell(key.offset).readUInt32LE(28), 0);
    return out;
  }

  open(path: string, from: Key = this.root): Key | null {
    let current = from;
    for (const part of path.split("\\").filter(Boolean)) {
      const next = this.children(current).find((k) => k.name.toLowerCase() === part.toLowerCase());
      if (!next) return null;
      current = next;
    }
    return current;
  }

  private data(offset: number, size: number): Buffer {
    // Values above 16344 bytes are split into "db" segments.
    const c = this.cell(offset);
    if (size <= 16344 || c.toString("latin1", 0, 2) !== "db") return c.subarray(0, size);
    const list = this.cell(c.readUInt32LE(4));
    const parts: Buffer[] = [];
    let left = size;
    for (let i = 0; i < c.readUInt16LE(2) && left > 0; i++) {
      const part = this.cell(list.readUInt32LE(i * 4)).subarray(0, Math.min(16344, left));
      parts.push(part);
      left -= part.length;
    }
    return Buffer.concat(parts);
  }

  rawValues(key: Key): Array<{ name: string; type: number; data: Buffer }> {
    if (key.values === 0) return [];
    const list = this.cell(this.cell(key.offset).readUInt32LE(40));
    const out: Array<{ name: string; type: number; data: Buffer }> = [];
    for (let i = 0; i < key.values && i * 4 + 4 <= list.length; i++) {
      const vk = this.cell(list.readUInt32LE(i * 4));
      if (vk.toString("latin1", 0, 2) !== "vk") continue;
      const rawSize = vk.readUInt32LE(4);
      const size = rawSize & 0x7fffffff;
      if (size > 16 * 1024 * 1024) continue;
      const data = rawSize & 0x80000000 ? vk.subarray(8, 8 + Math.min(size, 4)) : size === 0 ? Buffer.alloc(0) : this.data(vk.readUInt32LE(8), size);
      out.push({ name: this.name(vk, 20, vk.readUInt16LE(2), (vk.readUInt16LE(16) & 1) !== 0), type: vk.readUInt32LE(12), data });
    }
    return out;
  }

  values(key: Key): Value[] {
    return this.rawValues(key).map(({ name, type, data }) => ({ name: name || "(Default)", type: TYPES[type] ?? `type ${type}`, data: decode(type, data) }));
  }
}

function decode(type: number, data: Buffer): string | number | string[] {
  if (type === 1 || type === 2 || type === 6) return data.toString("utf16le").replace(/\0+$/, "").slice(0, 2048);
  if (type === 7) return data.toString("utf16le").split("\0").filter(Boolean).slice(0, 100);
  if (type === 4 && data.length >= 4) return data.readUInt32LE(0);
  if (type === 5 && data.length >= 4) return data.readUInt32BE(0);
  if (type === 11 && data.length >= 8) return String(data.readBigUInt64LE(0));
  return data.toString("hex", 0, 256) + (data.length > 256 ? "…" : "");
}

const RUN_PATHS = [
  "Microsoft\\Windows\\CurrentVersion\\Run",
  "Microsoft\\Windows\\CurrentVersion\\RunOnce",
  "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
  "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
  "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
];
const USERASSIST = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";

const rot13 = (s: string) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) - (c <= "Z" ? 65 : 97) + 13) % 26) + (c <= "Z" ? 65 : 97)));

function runKeys(hive: Hive) {
  const out: Array<{ key: string; name: string; command: string; key_modified: string | null }> = [];
  for (const prefix of ["", "Software\\"]) {
    for (const path of RUN_PATHS) {
      const key = hive.open(prefix + path);
      if (!key) continue;
      for (const v of hive.values(key)) out.push({ key: prefix + path, name: v.name, command: String(v.data), key_modified: key.modified });
    }
  }
  return out;
}

function services(hive: Hive) {
  const select = hive.open("Select");
  const current = select ? Number(hive.values(select).find((v) => v.name === "Current")?.data ?? 1) : 1;
  const root = hive.open(`ControlSet${String(current).padStart(3, "0")}\\Services`);
  if (!root) return [];
  const START = ["boot", "system", "auto", "manual", "disabled"];
  return hive.children(root).flatMap((key) => {
    const v = new Map(hive.values(key).map((x) => [x.name.toLowerCase(), x.data]));
    const parameters = hive.open("Parameters", key);
    const dll = parameters ? hive.values(parameters).find((x) => x.name.toLowerCase() === "servicedll")?.data : undefined;
    const image = v.get("imagepath");
    if (image === undefined && dll === undefined) return [];
    const start = Number(v.get("start"));
    return [{
      name: key.name,
      image_path: image === undefined ? null : String(image),
      service_dll: dll === undefined ? null : String(dll),
      start: START[start] ?? null,
      type: v.has("type") ? Number(v.get("type")) : null,
      account: v.has("objectname") ? String(v.get("objectname")) : null,
      modified: key.modified,
    }];
  });
}

function userAssist(hive: Hive) {
  const root = hive.open(USERASSIST);
  if (!root) return [];
  return hive.children(root).flatMap((guid) => {
    const count = hive.open("Count", guid);
    if (!count) return [];
    return hive.rawValues(count).filter((v) => v.data.length >= 68).map((v) => ({
      program: rot13(v.name),
      run_count: v.data.readUInt32LE(4),
      focus_count: v.data.readUInt32LE(8),
      focus_ms: v.data.readUInt32LE(12),
      last_run: filetimeIso(v.data.readBigUInt64LE(60)),
    }));
  });
}

export function reaplus_registry_hive_inspect(input: { path: string; key?: string | undefined; limit?: number | undefined }) {
  const limit = Math.min(Math.max(1, Math.trunc(input.limit ?? 200)), 2000);
  try {
    const buf = readEvidence(input.path, 256 * 1024 * 1024);
    const hive = new Hive(buf);
    const header = {
      embedded_name: buf.toString("utf16le", 48, 112).split("\0")[0]!,
      last_written: filetimeIso(buf.readBigUInt64LE(12)),
      // Unequal sequence numbers: pending writes live in the .LOG files.
      dirty: buf.readUInt32LE(4) !== buf.readUInt32LE(8),
      root_subkeys: hive.children(hive.root).map((k) => k.name).slice(0, 100),
    };
    if (input.key !== undefined) {
      const key = hive.open(input.key);
      if (!key) return fail(`key not found: ${input.key} (root has: ${header.root_subkeys.join(", ")})`);
      const subkeys = hive.children(key);
      const values = hive.values(key);
      return {
        ok: true as const,
        tool: "reaplus_registry_hive_inspect" as const,
        summary: `${input.key}: ${subkeys.length} subkey(s), ${values.length} value(s)`,
        details: {
          ...header,
          key: input.key,
          modified: key.modified,
          subkeys: subkeys.slice(0, limit).map((k) => ({ name: k.name, modified: k.modified })),
          values: values.slice(0, limit),
          truncated: subkeys.length > limit || values.length > limit,
        },
      };
    }
    const run = runKeys(hive), svc = services(hive), ua = userAssist(hive);
    return {
      ok: true as const,
      tool: "reaplus_registry_hive_inspect" as const,
      summary: `hive ${header.embedded_name || "(unnamed)"}: ${run.length} autorun value(s), ${svc.length} service(s), ${ua.length} UserAssist entr(ies)`,
      details: {
        ...header,
        run_keys: run.slice(0, limit),
        services: svc.slice(0, limit),
        user_assist: ua.sort((a, b) => String(b.last_run).localeCompare(String(a.last_run))).slice(0, limit),
        truncated: run.length > limit || svc.length > limit || ua.length > limit,
      },
    };
  } catch (e) {
    return fail(`registry hive could not be read: ${(e as Error).message}`);
  }
}
