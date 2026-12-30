// Windows execution/access artifacts: Prefetch (.pf, incl. MAM Xpress-Huffman),
// shell links (.lnk) and Jump Lists (automatic/custom destinations).
import { fail, filetimeIso, readEvidence } from "./evidenceIo.js";

// --- LZXPRESS Huffman (MS-XCA) -------------------------------------------------
export function xpressHuffmanDecompress(src: Buffer, size: number): Buffer {
  const out = Buffer.alloc(size);
  const table = new Uint16Array(1 << 15);
  const lengths = new Uint8Array(512);
  let at = 0;
  let written = 0;
  const u16 = () => {
    const v = at + 2 <= src.length ? src.readUInt16LE(at) : 0;
    at += 2;
    return v;
  };
  while (written < size) {
    if (at + 256 > src.length) throw new Error("truncated Huffman table");
    for (let i = 0; i < 256; i++) {
      lengths[2 * i] = src[at + i]! & 15;
      lengths[2 * i + 1] = src[at + i]! >> 4;
    }
    at += 256;
    let filled = 0;
    for (let len = 1; len <= 15; len++) {
      for (let symbol = 0; symbol < 512; symbol++) {
        if (lengths[symbol] !== len) continue;
        const span = 1 << (15 - len);
        if (filled + span > table.length) throw new Error("invalid Huffman table");
        table.fill(symbol, filled, filled + span);
        filled += span;
      }
    }
    if (filled !== table.length) throw new Error("incomplete Huffman table");
    let bits = u16() * 65536;
    bits = (bits + u16()) >>> 0;
    let extra = 16;
    const consume = (n: number) => {
      bits = (bits << n) >>> 0;
      extra -= n;
      if (extra < 0) {
        bits = (bits | (u16() << -extra)) >>> 0;
        extra += 16;
      }
    };
    const blockEnd = Math.min(size, written + 65536);
    while (written < blockEnd) {
      let symbol = table[bits >>> 17]!;
      consume(lengths[symbol]!);
      if (symbol < 256) {
        out[written++] = symbol;
        continue;
      }
      symbol -= 256;
      const distanceBits = symbol >> 4;
      let length = symbol & 15;
      if (length === 15) {
        length = src[at++] ?? 0;
        if (length === 255) {
          length = u16();
          if (length === 0) length = (u16() + u16() * 65536) >>> 0;
          if (length < 15) throw new Error("bad match length");
          length -= 15;
        }
        length += 15;
      }
      length += 3;
      const distance = (distanceBits ? bits >>> (32 - distanceBits) : 0) + (1 << distanceBits);
      consume(distanceBits);
      if (distance > written) throw new Error("match before start of output");
      for (let i = 0; i < length && written < size; i++, written++) out[written] = out[written - distance]!;
    }
  }
  return out;
}

// --- Prefetch -------------------------------------------------------------------
export function parsePrefetch(file: Buffer) {
  let b = file;
  const compressed = b.length > 8 && b.toString("latin1", 0, 3) === "MAM";
  if (compressed) {
    const size = b.readUInt32LE(4);
    if (b[3] !== 4 || size > 32 * 1024 * 1024) throw new Error("unsupported MAM container");
    b = xpressHuffmanDecompress(b.subarray(8), size);
  }
  if (b.length < 224 || b.toString("latin1", 4, 8) !== "SCCA") throw new Error("not a Prefetch file (no SCCA signature)");
  const version = b.readUInt32LE(0);
  if (![17, 23, 26, 30, 31].includes(version)) throw new Error(`unsupported Prefetch version ${version}`);
  const runTimes = (at: number, n: number) => Array.from({ length: n }, (_, i) => filetimeIso(b.readBigUInt64LE(at + i * 8))).filter((t): t is string => t !== null);
  const lastRuns = version === 17 ? runTimes(120, 1) : version === 23 ? runTimes(128, 1) : runTimes(128, 8);
  const runCount = b.readUInt32LE(version === 17 ? 144 : version === 23 ? 152 : b.readUInt32LE(84) === 296 ? 200 : 208);
  const stringsAt = b.readUInt32LE(100);
  const files = b.toString("utf16le", stringsAt, Math.min(b.length, stringsAt + b.readUInt32LE(104))).split("\0").filter(Boolean);
  const volumesAt = b.readUInt32LE(108);
  const entry = version === 17 ? 40 : version >= 30 ? 96 : 104;
  const volumes = Array.from({ length: Math.min(b.readUInt32LE(112), 32) }, (_, i) => {
    const at = volumesAt + i * entry;
    const pathAt = volumesAt + b.readUInt32LE(at);
    return {
      device_path: b.toString("utf16le", pathAt, pathAt + b.readUInt32LE(at + 4) * 2),
      created: filetimeIso(b.readBigUInt64LE(at + 8)),
      serial: b.readUInt32LE(at + 16).toString(16).padStart(8, "0"),
    };
  });
  return {
    kind: "prefetch" as const,
    version,
    compressed,
    executable: b.toString("utf16le", 16, 76).split("\0")[0]!,
    hash: b.readUInt32LE(76).toString(16).toUpperCase().padStart(8, "0"),
    run_count: runCount,
    last_run_times: lastRuns,
    volumes,
    files,
  };
}

// --- Shell link ------------------------------------------------------------------
const LNK_HEADER = Buffer.from("4c0000000114020000000000c000000000000046", "hex");

export function parseLnk(b: Buffer) {
  if (b.length < 76 || !b.subarray(0, 20).equals(LNK_HEADER)) throw new Error("not a shell link (bad header)");
  const flags = b.readUInt32LE(20);
  const unicode = (flags & 0x80) !== 0;
  const cstr = (at: number) => b.toString("latin1", at, Math.max(at, b.indexOf(0, at)));
  const wstr = (at: number) => {
    let end = at;
    while (end + 1 < b.length && b.readUInt16LE(end) !== 0) end += 2;
    return b.toString("utf16le", at, end);
  };
  let at = 76;
  if (flags & 0x1) at += 2 + b.readUInt16LE(at);
  let localPath: string | null = null;
  let networkPath: string | null = null;
  let volume: { drive_type: number; serial: string; label: string } | null = null;
  if (flags & 0x2) {
    const size = b.readUInt32LE(at);
    const headerSize = b.readUInt32LE(at + 4);
    const infoFlags = b.readUInt32LE(at + 8);
    const suffix = cstr(at + b.readUInt32LE(at + 24));
    if (infoFlags & 1) {
      const vol = at + b.readUInt32LE(at + 12);
      volume = { drive_type: b.readUInt32LE(vol + 4), serial: b.readUInt32LE(vol + 8).toString(16).padStart(8, "0"), label: cstr(vol + b.readUInt32LE(vol + 12)) };
      localPath = (headerSize >= 0x24 ? wstr(at + b.readUInt32LE(at + 28)) : cstr(at + b.readUInt32LE(at + 16))) + suffix;
    }
    if (infoFlags & 2) {
      const net = at + b.readUInt32LE(at + 20);
      networkPath = [cstr(net + b.readUInt32LE(net + 8)), suffix].filter(Boolean).join("\\");
    }
    at += size;
  }
  const strings: Record<string, string> = {};
  for (const [bit, key] of [[0x4, "name"], [0x8, "relative_path"], [0x10, "working_dir"], [0x20, "arguments"], [0x40, "icon_location"]] as const) {
    if (!(flags & bit)) continue;
    const bytes = b.readUInt16LE(at) * (unicode ? 2 : 1);
    strings[key] = b.toString(unicode ? "utf16le" : "latin1", at + 2, at + 2 + bytes);
    at += 2 + bytes;
  }
  let machineId: string | null = null;
  let envTarget: string | null = null;
  while (at + 8 <= b.length) {
    const size = b.readUInt32LE(at);
    if (size < 4 || at + size > b.length) break;
    const signature = b.readUInt32LE(at + 4);
    if (signature === 0xa0000003 && size >= 0x60) machineId = cstr(at + 16);
    if (signature === 0xa0000001 && size >= 0x314) envTarget = wstr(at + 268);
    at += size;
  }
  return {
    kind: "lnk" as const,
    target: localPath ?? networkPath ?? envTarget ?? strings["relative_path"] ?? null,
    local_path: localPath,
    network_path: networkPath,
    env_target: envTarget,
    ...strings,
    created: filetimeIso(b.readBigUInt64LE(28)),
    accessed: filetimeIso(b.readBigUInt64LE(36)),
    written: filetimeIso(b.readBigUInt64LE(44)),
    target_size: b.readUInt32LE(52),
    volume,
    machine_id: machineId,
  };
}

// --- Jump lists -------------------------------------------------------------------
const CFB = Buffer.from("d0cf11e0a1b11ae1", "hex");

/** Streams of an OLE compound file (the automaticDestinations-ms container). */
export function cfbStreams(b: Buffer): Map<string, Buffer> {
  if (b.length < 512 || !b.subarray(0, 8).equals(CFB)) throw new Error("not a compound file");
  const sector = 1 << b.readUInt16LE(30);
  const at = (n: number) => b.subarray((n + 1) * sector, (n + 2) * sector);
  const fat: number[] = [];
  const addFat = (n: number) => {
    const s = at(n);
    for (let i = 0; i + 4 <= s.length; i += 4) fat.push(s.readUInt32LE(i));
  };
  const fatSectors = b.readUInt32LE(44);
  for (let i = 0; i < Math.min(fatSectors, 109); i++) addFat(b.readUInt32LE(76 + i * 4));
  let difat = b.readUInt32LE(68);
  for (let guard = 0; difat < 0xfffffffa && guard < 1024; guard++) {
    const s = at(difat);
    for (let i = 0; i + 8 <= s.length && fat.length < fatSectors * (sector / 4); i += 4) addFat(s.readUInt32LE(i));
    difat = s.readUInt32LE(s.length - 4);
  }
  const chain = (start: number, table: number[], read: (n: number) => Buffer) => {
    const parts: Buffer[] = [];
    const seen = new Set<number>();
    for (let n = start; n < 0xfffffffa && !seen.has(n); n = table[n] ?? 0xfffffffe) {
      seen.add(n);
      parts.push(read(n));
    }
    return Buffer.concat(parts);
  };
  const directory = chain(b.readUInt32LE(48), fat, at);
  const entries: Array<{ name: string; type: number; start: number; size: number }> = [];
  for (let i = 0; i + 128 <= directory.length; i += 128) {
    const e = directory.subarray(i, i + 128);
    entries.push({ name: e.toString("utf16le", 0, Math.max(0, e.readUInt16LE(64) - 2)), type: e[66]!, start: e.readUInt32LE(116), size: e.readUInt32LE(120) });
  }
  const miniFatRaw = chain(b.readUInt32LE(60), fat, at);
  const miniFat = Array.from({ length: miniFatRaw.length >> 2 }, (_, i) => miniFatRaw.readUInt32LE(i * 4));
  const root = entries.find((e) => e.type === 5);
  const mini = root ? chain(root.start, fat, at) : Buffer.alloc(0);
  const cutoff = b.readUInt32LE(56);
  const streams = new Map<string, Buffer>();
  for (const e of entries) {
    if (e.type !== 2) continue;
    const data = e.size < cutoff ? chain(e.start, miniFat, (n) => mini.subarray(n * 64, n * 64 + 64)) : chain(e.start, fat, at);
    streams.set(e.name, data.subarray(0, e.size));
  }
  return streams;
}

function destList(b: Buffer) {
  const out: Array<{ stream: string; path: string; last_access: string | null; hostname: string; pinned: boolean }> = [];
  if (b.length < 32) return out;
  const v1 = b.readUInt32LE(0) === 1;
  for (let at = 32; at + (v1 ? 114 : 130) <= b.length && out.length < 5000; ) {
    const chars = b.readUInt16LE(at + (v1 ? 112 : 128));
    const start = at + (v1 ? 114 : 130);
    out.push({
      stream: b.readUInt32LE(at + 88).toString(16),
      path: b.toString("utf16le", start, start + chars * 2),
      last_access: filetimeIso(b.readBigUInt64LE(at + 100)),
      hostname: b.toString("latin1", at + 72, at + 88).replace(/\0.*$/s, ""),
      pinned: b.readInt32LE(at + 108) >= 0,
    });
    at = start + chars * 2 + (v1 ? 0 : 4);
  }
  return out;
}

export function parseJumpList(b: Buffer) {
  const links: Array<ReturnType<typeof parseLnk> & { stream: string }> = [];
  const add = (data: Buffer, stream: string) => {
    try {
      if (links.length < 2000) links.push({ stream, ...parseLnk(data) });
    } catch {
      /* a damaged link does not hide the others */
    }
  };
  if (b.subarray(0, 8).equals(CFB)) {
    const streams = cfbStreams(b);
    for (const [name, data] of streams) if (name !== "DestList") add(data, name);
    return { kind: "jumplist" as const, format: "automatic" as const, entries: destList(streams.get("DestList") ?? Buffer.alloc(0)), links };
  }
  // customDestinations: links stored back to back between category headers.
  for (let at = b.indexOf(LNK_HEADER); at >= 0; at = b.indexOf(LNK_HEADER, at + 76)) {
    const next = b.indexOf(LNK_HEADER, at + 76);
    add(b.subarray(at, next < 0 ? b.length : next), String(links.length));
  }
  if (!links.length) throw new Error("no shell links found");
  return { kind: "jumplist" as const, format: "custom" as const, entries: [], links };
}

export function parseShellArtifact(b: Buffer) {
  const head = b.toString("latin1", 0, 8);
  if (head.startsWith("MAM") || head.slice(4, 8) === "SCCA") return parsePrefetch(b);
  if (b.subarray(0, 20).equals(LNK_HEADER)) return parseLnk(b);
  if (b.subarray(0, 8).equals(CFB) || b.indexOf(LNK_HEADER) >= 0) return parseJumpList(b);
  throw new Error("not a Prefetch, shell link or Jump List file");
}

export function reaplus_prefetch_lnk_inspect(input: { path: string; limit?: number | undefined }) {
  const limit = Math.min(Math.max(1, Math.trunc(input.limit ?? 200)), 5000);
  try {
    const r = parseShellArtifact(readEvidence(input.path));
    let summary: string;
    let details: Record<string, unknown>;
    if (r.kind === "prefetch") {
      summary = `${r.executable}: run ${r.run_count}x, last ${r.last_run_times[0] ?? "unknown"}, ${r.files.length} referenced file(s)`;
      details = { ...r, files: r.files.slice(0, limit), file_count: r.files.length, truncated: r.files.length > limit };
    } else if (r.kind === "lnk") {
      summary = `shell link -> ${r.target ?? "(shell item only)"}`;
      details = r;
    } else {
      summary = `${r.format} jump list: ${r.links.length} link(s), ${r.entries.length} DestList entr(ies)`;
      details = { ...r, links: r.links.slice(0, limit), entries: r.entries.slice(0, limit), truncated: r.links.length > limit || r.entries.length > limit };
    }
    return { ok: true as const, tool: "reaplus_prefetch_lnk_inspect" as const, summary, details };
  } catch (e) {
    return fail(`artifact could not be read: ${(e as Error).message}`);
  }
}
