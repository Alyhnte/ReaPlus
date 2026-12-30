import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { NextgenToolOutput, NextgenToolResult } from "./FirmwareHardwareNext.js";

export const WEB3_GAME_PROVIDERS_NEXT_TOOLS = [
  "reaplus_web3_deep_inspect",
  "reaplus_game_archive_inspect",
  "reaplus_pro_bridges_caps",
] as const;

const engel = (reason: string): NextgenToolResult => ({ ok: false, code: "capability_unsupported", reason });

const MAX_READ_BYTES = 16 * 1024 * 1024;
const MAX_LIMIT = 500;

function clampLimit(limit?: number, def = 100): number {
  if (typeof limit !== "number" || !Number.isFinite(limit)) return def;
  return Math.max(1, Math.min(MAX_LIMIT, Math.floor(limit)));
}

function readBounded(yol: string, maxBytes = MAX_READ_BYTES): { buf: Buffer; fileSize: number; truncated: boolean } {
  const st = fs.statSync(yol);
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${yol}`);
  }
  const toRead = Math.min(st.size, maxBytes);
  const fd = fs.openSync(yol, "r");
  try {
    const buf = Buffer.alloc(toRead);
    const n = fs.readSync(fd, buf, 0, toRead, 0);
    return {
      buf: n === toRead ? buf : buf.subarray(0, n),
      fileSize: st.size,
      truncated: st.size > maxBytes,
    };
  } finally {
    fs.closeSync(fd);
  }
}

// Minimal bounded CBOR decoder for Solidity metadata trailers (maps, strings, bytes, ints, bools)
function decodeCbor(buf: Buffer, state: { pos: number }, depth = 0): unknown {
  if (depth > 8 || state.pos >= buf.length) return undefined;
  const initial = buf[state.pos++];
  const major = initial >> 5;
  const addl = initial & 0x1f;

  const readLen = (): number => {
    if (addl < 24) return addl;
    if (addl === 24 && state.pos + 1 <= buf.length) return buf[state.pos++];
    if (addl === 25 && state.pos + 2 <= buf.length) {
      const v = buf.readUInt16BE(state.pos);
      state.pos += 2;
      return v;
    }
    if (addl === 26 && state.pos + 4 <= buf.length) {
      const v = buf.readUInt32BE(state.pos);
      state.pos += 4;
      return v;
    }
    return -1;
  };

  if (major === 0) return readLen();
  if (major === 1) return -1 - readLen();
  if (major === 2) {
    const len = readLen();
    if (len < 0 || state.pos + len > buf.length) return undefined;
    const out = buf.subarray(state.pos, state.pos + len);
    state.pos += len;
    return out;
  }
  if (major === 3) {
    const len = readLen();
    if (len < 0 || state.pos + len > buf.length) return undefined;
    const out = buf.subarray(state.pos, state.pos + len).toString("utf8");
    state.pos += len;
    return out;
  }
  if (major === 4) {
    const len = readLen();
    if (len < 0 || len > 64) return undefined;
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) arr.push(decodeCbor(buf, state, depth + 1));
    return arr;
  }
  if (major === 5) {
    const len = readLen();
    if (len < 0 || len > 64) return undefined;
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < len; i++) {
      const k = String(decodeCbor(buf, state, depth + 1));
      const v = decodeCbor(buf, state, depth + 1);
      obj[k] = v;
    }
    return obj;
  }
  if (major === 7) {
    if (addl === 20) return false;
    if (addl === 21) return true;
    if (addl === 22) return null;
  }
  return undefined;
}

const ERC1967_SLOTS: Array<{ name: string; hex: string }> = [
  { name: "implementation", hex: "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" },
  { name: "admin", hex: "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103" },
  { name: "beacon", hex: "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50" },
  { name: "rollback", hex: "4910fdfa16fed3260ed0e7147f7cc6da11a60208b5b9406d12a635614ffd9143" },
];

const SOLANA_SYSCALLS = [
  "sol_log_",
  "sol_log_64_",
  "sol_log_pubkey",
  "sol_log_data",
  "sol_invoke_signed_c",
  "sol_invoke_signed_rust",
  "sol_create_program_address",
  "sol_try_find_program_address",
  "sol_sha256",
  "sol_keccak256",
  "sol_blake3",
  "sol_secp256k1_recover",
  "sol_get_clock_sysvar",
  "sol_get_rent_sysvar",
  "sol_set_return_data",
  "sol_get_return_data",
  "sol_memcpy_",
  "sol_memmove_",
  "sol_memset_",
  "sol_panic_",
  "abort",
];

function inspectSolanaSbpf(buf: Buffer): Record<string, unknown> | null {
  if (buf.length < 64) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  const isLe = buf[5] === 1;
  const eMachine = isLe ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
  if (eMachine !== 247 && eMachine !== 263) return null;

  const text = buf.toString("latin1");
  const syscallsFound = SOLANA_SYSCALLS.filter((s) => text.includes(s));
  const anchorMarkers = ["anchor_lang", "InstructionFallbackNotFound", "AccountDidNotDeserialize", "ConstraintSeeds"]
    .filter((m) => text.includes(m));

  // Base58 program ID candidates (32-44 base58 chars near known markers or isolated)
  const base58Re = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g;
  const candidates: string[] = [];
  const seen = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = base58Re.exec(text)) !== null && candidates.length < 20) {
    const tok = m[0];
    if (seen.has(tok)) continue;
    // Filter out obvious ASCII words (all lowercase or all uppercase without digits)
    if (!/[0-9]/.test(tok) || !/[A-Z]/.test(tok) || !/[a-z]/.test(tok)) continue;
    seen.add(tok);
    candidates.push(tok);
  }

  return {
    ecosystem: "solana_sbpf",
    elf_machine: eMachine,
    elf_machine_name: eMachine === 263 ? "EM_SBPF" : "EM_BPF",
    is_anchor_program: anchorMarkers.length > 0,
    anchor_markers: anchorMarkers,
    syscalls: syscallsFound,
    base58_candidates: candidates,
  };
}

function inspectEvmBytecode(rawBuf: Buffer): Record<string, unknown> {
  const hex = rawBuf.toString("hex").toLowerCase();

  // 1) EIP-1167 Minimal Proxy detection (standard + PUSH0 variant)
  const eip1167Re = /363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3/;
  const eip1167Push0Re = /365f5f375f5f365f73([0-9a-f]{40})5af43d5f5f3e903d91602b57fd5bf3/;
  const proxyMatch = eip1167Re.exec(hex) ?? eip1167Push0Re.exec(hex);
  const eip1167 = proxyMatch
    ? { detected: true, implementation: `0x${proxyMatch[1]}` }
    : { detected: false, implementation: null };

  // 2) ERC-1967 storage slots present in bytecode
  const erc1967Slots = ERC1967_SLOTS.filter((s) => hex.includes(s.hex)).map((s) => ({
    slot_name: s.name,
    slot_hex: `0x${s.hex}`,
  }));

  // 3) Solidity CBOR metadata trailer
  let cborMetadata: Record<string, unknown> | null = null;
  if (rawBuf.length >= 6) {
    const cborLen = rawBuf.readUInt16BE(rawBuf.length - 2);
    if (cborLen >= 4 && cborLen <= 512 && cborLen + 2 <= rawBuf.length) {
      const slice = rawBuf.subarray(rawBuf.length - 2 - cborLen, rawBuf.length - 2);
      const decoded = decodeCbor(slice, { pos: 0 });
      if (decoded && typeof decoded === "object" && !Array.isArray(decoded) && !Buffer.isBuffer(decoded)) {
        const obj = decoded as Record<string, unknown>;
        const formatted: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(obj)) {
          if (Buffer.isBuffer(v)) {
            if (k === "solc" && v.length === 3) {
              formatted.solc = `${v[0]}.${v[1]}.${v[2]}`;
            } else {
              formatted[k] = `0x${v.toString("hex")}`;
            }
          } else {
            formatted[k] = v;
          }
        }
        if ("solc" in formatted || "ipfs" in formatted || "bzzr1" in formatted || "bzzr0" in formatted || "experimental" in formatted) {
          cborMetadata = { cbor_length: cborLen, fields: formatted };
        }
      }
    }
  }

  // 4) Extract 4-byte PUSH4 selectors (0x63 <4 bytes>)
  const selectors = new Set<string>();
  for (let i = 0; i + 5 <= rawBuf.length && selectors.size < 64; i++) {
    if (rawBuf[i] === 0x63) {
      const sel = rawBuf.subarray(i + 1, i + 5).toString("hex");
      if (sel !== "ffffffff" && sel !== "00000000") {
        selectors.add(`0x${sel}`);
      }
    }
  }

  return {
    ecosystem: "evm_bytecode",
    bytecode_bytes: rawBuf.length,
    eip1167_minimal_proxy: eip1167,
    erc1967_slots: erc1967Slots,
    cbor_metadata: cborMetadata,
    push4_selectors: [...selectors],
  };
}

export function reaWeb3DeepInspect(input: string): NextgenToolResult {
  if (!input || typeof input !== "string") return engel("input boş");
  const trimmed = input.trim();
  let buf: Buffer;
  let sourceKind: "hex" | "file" = "file";

  // Var olan dosya önceliklidir; aksi halde 0x önekli ya da öneksiz hex bytecode kabul edilir.
  if (!(fs.existsSync(trimmed) && fs.statSync(trimmed).isFile()) && /^(?:0x)?[0-9a-fA-F]{8,}$/.test(trimmed) && trimmed.length % 2 === 0) {
    buf = Buffer.from(trimmed.replace(/^0x/, ""), "hex");
    sourceKind = "hex";
  } else if (fs.existsSync(trimmed) && fs.statSync(trimmed).isFile()) {
    try {
      buf = readBounded(trimmed, 8 * 1024 * 1024).buf;
    } catch (e) {
      return engel(`dosya okunamadı: ${(e as Error).message}`);
    }
    // If the file is ASCII hex (e.g. 0x6080...), decode it
    const maybeAscii = buf.toString("utf8").trim();
    if (/^(?:0x)?[0-9a-fA-F]{8,}$/.test(maybeAscii) && maybeAscii.replace(/^0x/, "").length % 2 === 0) {
      buf = Buffer.from(maybeAscii.replace(/^0x/, ""), "hex");
    }
  } else {
    return engel(`Input must be an existing file path or hex bytecode: ${trimmed.slice(0, 80)}`);
  }

  const solana = inspectSolanaSbpf(buf);
  if (solana) {
    return {
      ok: true,
      tool: "reaplus_web3_deep_inspect",
      summary: `Solana sBPF ELF (${String(solana.elf_machine_name)}): ${(solana.syscalls as string[]).length} syscall(s), Anchor=${String(solana.is_anchor_program)}.`,
      details: { source_kind: sourceKind, ...solana },
    };
  }

  const evm = inspectEvmBytecode(buf);
  const proxyImpl = (evm.eip1167_minimal_proxy as { detected: boolean; implementation: string | null }).implementation;
  const slotsCount = (evm.erc1967_slots as unknown[]).length;
  const solcVer = (evm.cbor_metadata as { fields?: Record<string, unknown> } | null)?.fields?.solc ?? null;

  return {
    ok: true,
    tool: "reaplus_web3_deep_inspect",
    summary: `EVM bytecode (${buf.length}B): EIP-1167=${proxyImpl ?? "none"}, ERC-1967 slots=${slotsCount}, solc=${String(solcVer ?? "none")}.`,
    details: { source_kind: sourceKind, ...evm },
  };
}

function parseUnrealPak(buf: Buffer, fileSize: number): Record<string, unknown> | null {
  // Unreal Engine .pak footer magic 0x5A6F12E1 sits near the end across v1..v11
  const magic = 0x5a6f12e1;
  const tailWindow = Math.min(buf.length, 512);
  const tailStart = buf.length - tailWindow;

  for (let rel = buf.length - 4; rel >= tailStart; rel--) {
    if (buf.readUInt32LE(rel) !== magic) continue;
    // Standard layout: [optional EncryptionKeyGuid 16B][optional bEncryptedIndex 1B] Magic(4) Version(4) IndexOffset(8) IndexSize(8) IndexHash(20)
    if (rel + 44 <= buf.length) {
      const version = buf.readUInt32LE(rel + 4);
      if (version >= 1 && version <= 12) {
        const indexOffset = Number(buf.readBigUInt64LE(rel + 8));
        const indexSize = Number(buf.readBigUInt64LE(rel + 16));
        const indexSha1 = buf.subarray(rel + 24, rel + 44).toString("hex");
        const encryptedIndex = rel >= 1 && version >= 4 ? buf[rel - 1] === 1 : false;
        return {
          format: "unreal_pak",
          pak_version: version,
          file_size: fileSize,
          footer_offset: rel,
          index_offset: indexOffset,
          index_size: indexSize,
          index_sha1: indexSha1,
          encrypted_index: encryptedIndex,
        };
      }
    }
  }
  return null;
}

function parseUnityAsset(buf: Buffer, limit: number): Record<string, unknown> | null {
  // 1) UnityFS / UnityWeb / UnityRaw bundle
  const sig8 = buf.subarray(0, Math.min(8, buf.length)).toString("latin1");
  if (sig8.startsWith("UnityFS\0") || sig8.startsWith("UnityWeb") || sig8.startsWith("UnityRaw")) {
    const sigEnd = buf.indexOf(0);
    const signature = buf.subarray(0, sigEnd > 0 ? sigEnd : 7).toString("latin1");
    let pos = sigEnd + 1;
    if (pos + 4 > buf.length) return null;
    const formatVersion = buf.readUInt32BE(pos);
    pos += 4;
    const readCStr = () => {
      const z = buf.indexOf(0, pos);
      if (z < 0 || z - pos > 128) return "";
      const s = buf.subarray(pos, z).toString("utf8");
      pos = z + 1;
      return s;
    };
    const unityVersion = readCStr();
    const unityRevision = readCStr();
    let totalSize = 0;
    let compBlocksSize = 0;
    let uncompBlocksSize = 0;
    let flags = 0;
    if (pos + 20 <= buf.length) {
      totalSize = Number(buf.readBigInt64BE(pos));
      compBlocksSize = buf.readUInt32BE(pos + 8);
      uncompBlocksSize = buf.readUInt32BE(pos + 12);
      flags = buf.readUInt32BE(pos + 16);
    }
    const compNames = ["none", "lzma", "lz4", "lz4hc", "lzham"];
    const unaccountedBytes = totalSize > 0 ? Math.max(0, buf.length - totalSize) : buf.length;
    const coverage = totalSize > 0 && unaccountedBytes === 0 && totalSize <= buf.length ? "complete" : "unknown";
    return {
      format: "unity_bundle",
      signature,
      format_version: formatVersion,
      unity_version: unityVersion,
      unity_revision: unityRevision,
      bundle_size: totalSize,
      actual_file_size: buf.length,
      unaccounted_bytes: unaccountedBytes,
      coverage,
      compressed_blocks_info_size: compBlocksSize,
      uncompressed_blocks_info_size: uncompBlocksSize,
      compression: compNames[flags & 0x3f] ?? `unknown(${flags & 0x3f})`,
      flags: `0x${flags.toString(16)}`,
    };
  }

  // 2) Unity Addressables catalog.json
  const trimmedHead = buf.subarray(0, Math.min(buf.length, 256)).toString("utf8").trimStart();
  if (trimmedHead.startsWith("{") && buf.length <= 8 * 1024 * 1024) {
    try {
      const obj = JSON.parse(buf.toString("utf8")) as Record<string, unknown>;
      if (typeof obj.m_LocatorId === "string" || Array.isArray(obj.m_InternalIds)) {
        const internalIds = Array.isArray(obj.m_InternalIds) ? obj.m_InternalIds.map(String) : [];
        const providerIds = Array.isArray(obj.m_ProviderIds) ? obj.m_ProviderIds.map(String) : [];
        return {
          format: "unity_addressables_catalog",
          locator_id: obj.m_LocatorId ?? null,
          provider_count: providerIds.length,
          providers: providerIds.slice(0, limit),
          internal_id_count: internalIds.length,
          internal_ids: internalIds.slice(0, limit),
          internal_ids_truncated: internalIds.length > limit,
        };
      }
    } catch {
      // not JSON
    }
  }

  // 3) Unity SerializedFile header (Big-Endian v9..v22)
  if (buf.length >= 20) {
    const metadataSize = buf.readUInt32BE(0);
    const fileSizeField = buf.readUInt32BE(4);
    const version = buf.readUInt32BE(8);
    const dataOffset = buf.readUInt32BE(12);
    if (version >= 9 && version <= 22 && metadataSize > 0 && metadataSize < buf.length && dataOffset > 0 && dataOffset <= buf.length && fileSizeField >= buf.length) {
      return {
        format: "unity_serialized_file",
        format_version: version,
        metadata_size: metadataSize,
        declared_file_size: fileSizeField,
        data_offset: dataOffset,
        endianness: buf[16] === 1 ? "big" : "little",
      };
    }
  }
  return null;
}

function parseParamSfo(buf: Buffer, baseOff = 0): Record<string, unknown> | null {
  if (baseOff + 20 > buf.length) return null;
  if (buf[baseOff] !== 0x00 || buf.subarray(baseOff + 1, baseOff + 4).toString("latin1") !== "PSF") {
    return null;
  }
  const version = `${buf[baseOff + 4]}.${buf[baseOff + 5]}`;
  const keyTableStart = buf.readUInt32LE(baseOff + 8);
  const dataTableStart = buf.readUInt32LE(baseOff + 12);
  const entryCount = buf.readUInt32LE(baseOff + 16);
  if (entryCount > 256) return null;

  const entries: Record<string, string | number> = {};
  for (let i = 0; i < entryCount; i++) {
    const eOff = baseOff + 20 + i * 16;
    if (eOff + 16 > buf.length) break;
    const keyOffset = buf.readUInt16LE(eOff);
    const dataFmt = buf.readUInt16LE(eOff + 2);
    const dataLen = buf.readUInt32LE(eOff + 4);
    const dataOffset = buf.readUInt32LE(eOff + 12);

    const kPos = baseOff + keyTableStart + keyOffset;
    const kEnd = buf.indexOf(0, kPos);
    if (kPos >= buf.length || kEnd < 0) continue;
    const key = buf.subarray(kPos, kEnd).toString("utf8");

    const dPos = baseOff + dataTableStart + dataOffset;
    if (dPos + dataLen > buf.length) continue;
    if (dataFmt === 0x0404 && dataLen >= 4) {
      entries[key] = buf.readUInt32LE(dPos);
    } else {
      entries[key] = buf.subarray(dPos, dPos + dataLen).toString("utf8").replace(/\0+$/, "");
    }
  }

  return {
    format: "sony_param_sfo",
    version,
    entry_count: Object.keys(entries).length,
    entries,
  };
}

function parsePspPbp(buf: Buffer): Record<string, unknown> | null {
  if (buf.length < 40) return null;
  if (buf[0] !== 0x00 || buf.subarray(1, 4).toString("latin1") !== "PBP") return null;

  const version = `0x${buf.readUInt32LE(4).toString(16).padStart(8, "0")}`;
  const sectionNames = [
    "PARAM.SFO",
    "ICON0.PNG",
    "ICON1.PMF",
    "PIC0.PNG",
    "PIC1.PNG",
    "SND0.AT3",
    "DATA.PSP",
    "DATA.PSAR",
  ];
  const offsets: number[] = [];
  for (let i = 0; i < 8; i++) offsets.push(buf.readUInt32LE(8 + i * 4));

  const sections = sectionNames.map((name, i) => {
    const start = offsets[i];
    const end = i < 7 ? offsets[i + 1] : buf.length;
    return { name, offset: start, size: Math.max(0, end - start) };
  });

  const sfo = sections[0].size >= 20 ? parseParamSfo(buf, sections[0].offset) : null;
  return {
    format: "sony_psp_pbp",
    version,
    sections,
    param_sfo: sfo ? sfo.entries : null,
  };
}

export function reaGameArchiveInspect(yol: string, limit = 100): NextgenToolResult {
  if (!yol || typeof yol !== "string") return engel("dosya yolu boş");
  let readRes: { buf: Buffer; fileSize: number; truncated: boolean };
  try {
    readRes = readBounded(yol);
  } catch (e) {
    return engel(`dosya okunamadı: ${(e as Error).message}`);
  }
  const maxItems = clampLimit(limit, 100);
  const { buf, fileSize, truncated } = readRes;

  const parsed =
    parsePspPbp(buf) ??
    parseParamSfo(buf, 0) ??
    parseUnityAsset(buf, maxItems) ??
    parseUnrealPak(buf, fileSize);

  const fmt = parsed ? String(parsed.format) : "unknown";
  return {
    ok: true,
    tool: "reaplus_game_archive_inspect",
    summary: parsed
      ? `Parsed game archive format '${fmt}' (${fileSize} bytes).`
      : `No supported game archive signature (Unreal .pak, UnityFS/Addressables, PSP PBP/PARAM.SFO) detected in ${fileSize} bytes.`,
    details: {
      path: yol,
      file_size: fileSize,
      truncated,
      detected: parsed !== null,
      format: fmt,
      ...(parsed ?? {}),
    },
  };
}

function probeBinary(candidates: string[], args: string[]): { available: boolean; command: string | null; version?: string } {
  for (const cmd of candidates) {
    if (!cmd) continue;
    try {
      const out = execFileSync(cmd, args, { timeout: 4000, maxBuffer: 256 * 1024, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      const firstLine = out.trim().split(/\r?\n/)[0]?.slice(0, 120) ?? "";
      return { available: true, command: cmd, version: firstLine };
    } catch {
      // try next candidate
    }
  }
  return { available: false, command: null };
}

export function reaProBridgesCaps(yol?: string, mode: "probe" | "floss" = "probe"): NextgenToolOutput {
  const flossCandidates = [process.env.REA_FLOSS_BIN ?? "", "floss"].filter(Boolean);
  const floss = probeBinary(flossCandidates, ["--version"]);

  const pythonCmds = process.platform === "win32" ? ["python", "py"] : ["python3", "python"];
  const unicorn = probeBinary(pythonCmds, ["-c", "import unicorn; print(unicorn.__version__)"]);

  const binjaUrl = process.env.REA_BINJA_MCP_URL ?? null;
  const binjaBin = probeBinary(
    [process.env.REA_BINJA_BIN ?? "", "binaryninja"].filter(Boolean),
    ["--version"],
  );

  const scriptsDir = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..", "ghidra", "scripts");
  const hasFindTypeRefs = fs.existsSync(path.join(scriptsDir, "FindTypeRefs.py"));
  const hasDumpBatch = fs.existsSync(path.join(scriptsDir, "DumpBatchDecompile.py"));

  let flossResult: Record<string, unknown> | null = null;
  if (mode === "floss") {
    if (!yol) {
      flossResult = { executed: false, reason: "Missing target file path (yol)." };
    } else if (!floss.available || !floss.command) {
      flossResult = {
        executed: false,
        status: "capability_unsupported",
        reason: "FLARE FLOSS binary not found in PATH or REA_FLOSS_BIN.",
        install_hint: "Install flare-floss (pip install flare-floss or GitHub release) and set REA_FLOSS_BIN.",
      };
    } else {
      try {
        const raw = execFileSync(floss.command, ["--json", "--no", "static", yol], {
          timeout: 30000,
          maxBuffer: 8 * 1024 * 1024,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        });
        const parsed = JSON.parse(raw) as { strings?: Record<string, unknown[]> };
        const stringsObj = parsed.strings ?? {};
        flossResult = {
          executed: true,
          stack_strings: Array.isArray(stringsObj.stack_strings) ? stringsObj.stack_strings.slice(0, 100) : [],
          tight_strings: Array.isArray(stringsObj.tight_strings) ? stringsObj.tight_strings.slice(0, 100) : [],
          decoded_strings: Array.isArray(stringsObj.decoded_strings) ? stringsObj.decoded_strings.slice(0, 100) : [],
        };
      } catch (err) {
        flossResult = {
          executed: false,
          error: err instanceof Error ? err.message.slice(0, 300) : String(err),
        };
      }
    }
  }

  return {
    ok: true,
    tool: "reaplus_pro_bridges_caps",
    summary: `Pro bridges probe: FLOSS=${floss.available}, Unicorn=${unicorn.available}, BinaryNinja=${Boolean(binjaUrl || binjaBin.available)}, GhidraFindTypeRefs=${hasFindTypeRefs}.`,
    details: {
      mode,
      floss: {
        ...floss,
        install_hint: floss.available ? null : "Install flare-floss and optionally set REA_FLOSS_BIN.",
      },
      unicorn: {
        ...unicorn,
        install_hint: unicorn.available ? null : "pip install unicorn",
      },
      binary_ninja: {
        available: Boolean(binjaUrl || binjaBin.available),
        mcp_url_configured: Boolean(binjaUrl),
        cli_available: binjaBin.available,
        install_hint: binjaUrl || binjaBin.available ? null : "Set REA_BINJA_MCP_URL for Binary Ninja MCP bridge.",
      },
      ghidra_advanced: {
        find_type_refs_script: hasFindTypeRefs,
        dump_batch_decompile_script: hasDumpBatch,
        raw_processor_override: true,
        windows_macho_admitted: true,
      },
      ...(flossResult ? { floss_result: flossResult } : {}),
    },
  };
}
