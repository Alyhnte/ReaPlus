import crypto from "node:crypto";
import fs from "node:fs";
import zlib from "node:zlib";
import { openSquashFs } from "../firmware-browser/SquashFs.js";

export interface NextgenToolOutput {
  ok: true;
  tool: string;
  summary: string;
  details: Record<string, unknown>;
}

export type NextgenToolResult = NextgenToolOutput | { ok: false; code: "capability_unsupported"; reason: string };

export const FIRMWARE_HARDWARE_NEXT_TOOLS = [
  "reaplus_firmware_fs_inspect",
  "reaplus_firmware_mmio_scan",
] as const;

const engel = (reason: string): NextgenToolResult => ({ ok: false, code: "capability_unsupported", reason });

const MAX_READ_BYTES = 16 * 1024 * 1024;
const MAX_GUNZIP_BYTES = 16 * 1024 * 1024;
const MAX_LIMIT = 500;

function readBounded(yol: string, maxBytes = MAX_READ_BYTES): { buf: Buffer; fileSize: number; truncated: boolean } {
  const st = fs.statSync(yol);
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${yol}`);
  }
  const toRead = Math.min(st.size, maxBytes);
  const fd = fs.openSync(yol, "r");
  try {
    const buf = Buffer.alloc(toRead);
    const bytesRead = fs.readSync(fd, buf, 0, toRead, 0);
    return {
      buf: bytesRead === toRead ? buf : buf.subarray(0, bytesRead),
      fileSize: st.size,
      truncated: st.size > maxBytes,
    };
  } finally {
    fs.closeSync(fd);
  }
}

function clampLimit(limit?: number, def = 100): number {
  if (typeof limit !== "number" || !Number.isFinite(limit)) return def;
  return Math.max(1, Math.min(MAX_LIMIT, Math.floor(limit)));
}

const SQUASHFS_COMP: Record<number, string> = {
  1: "gzip",
  2: "lzma",
  3: "lzo",
  4: "xz",
  5: "lz4",
  6: "zstd",
};

const UYE_SINIRI = 256 * 1024;
function uye(yol: string, boyut: number, veri: Buffer): Record<string, unknown> {
  return {
    path: yol,
    size: boyut,
    truncated: boyut > veri.length,
    sha256: crypto.createHash("sha256").update(veri).digest("hex"),
    base64: veri.toString("base64"),
    utf8_preview: veri.subarray(0, 1024).toString("utf8").replace(/[\x00-\x08\x0b-\x1f]/g, "."),
  };
}
const uyeAdi = (ad: string) => ad.replace(/^(?:\.\/|\/)+/, "");

// Ağaç listesi ve istenen üye: tablolar imajın sonunda olduğundan dosyadan okunur.
function squashListele(yol: string, sq: Record<string, unknown>, limit: number, extractPath?: string): void {
  const fd = fs.openSync(yol, "r");
  try {
    const gezgin = openSquashFs((o, n) => { const b = Buffer.alloc(n); return b.subarray(0, fs.readSync(fd, b, 0, n, o)); }, sq.offset as number);
    const { entries, inodes, truncated } = gezgin.list(extractPath ? 100_000 : limit);
    sq.entries = entries.slice(0, limit);
    sq.entry_count = entries.length;
    sq.entries_truncated = truncated || entries.length > limit;
    const hedef = extractPath ? inodes.get(uyeAdi(extractPath)) : undefined;
    if (hedef?.blockSizes) sq.extracted_member = uye(uyeAdi(extractPath!), hedef.size, gezgin.readFile(hedef, UYE_SINIRI));
  } catch (e) {
    sq.listing_error = (e as Error).message;
  } finally {
    fs.closeSync(fd);
  }
}

function parseSquashFs(buf: Buffer, offset: number): Record<string, unknown> | null {
  if (offset + 96 > buf.length) return null;
  const magic = buf.subarray(offset, offset + 4).toString("latin1");
  const isLe = magic === "hsqs";
  const isBe = magic === "sqsh";
  if (!isLe && !isBe) return null;

  const r16 = (o: number) => (isLe ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  const r32 = (o: number) => (isLe ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const r64 = (o: number) => (isLe ? buf.readBigUInt64LE(o) : buf.readBigUInt64BE(o));

  const inodes = r32(offset + 4);
  const mtime = r32(offset + 8);
  const blockSize = r32(offset + 12);
  const fragments = r32(offset + 16);
  const compId = r16(offset + 20);
  const blockLog = r16(offset + 22);
  const flags = r16(offset + 24);
  const noIds = r16(offset + 26);
  const major = r16(offset + 28);
  const minor = r16(offset + 30);
  const bytesUsed = r64(offset + 40);

  return {
    format: "squashfs",
    offset,
    endianness: isLe ? "little" : "big",
    version: `${major}.${minor}`,
    inodes,
    mtime_iso: mtime > 0 ? new Date(mtime * 1000).toISOString() : null,
    block_size: blockSize,
    block_log: blockLog,
    fragments,
    compression_id: compId,
    compression: SQUASHFS_COMP[compId] ?? `unknown(${compId})`,
    flags: `0x${flags.toString(16).padStart(4, "0")}`,
    id_count: noIds,
    bytes_used: Number(bytesUsed),
  };
}

function parseCpioNewc(raw: Buffer, limit: number, extractPath?: string): Record<string, unknown> | null {
  let extracted: Record<string, unknown> | null = null;
  let buf = raw;
  let gzipped = false;
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    try {
      buf = zlib.gunzipSync(raw, { maxOutputLength: MAX_GUNZIP_BYTES });
      gzipped = true;
    } catch {
      return null;
    }
  }
  if (buf.length < 110) return null;
  const sig = buf.subarray(0, 6).toString("latin1");
  if (sig !== "070701" && sig !== "070702") return null;

  const entries: Array<Record<string, unknown>> = [];
  let pos = 0;
  let totalEntries = 0;
  let suidCount = 0;
  let sgidCount = 0;
  let execCount = 0;

  while (pos + 110 <= buf.length) {
    const magic = buf.subarray(pos, pos + 6).toString("latin1");
    if (magic !== "070701" && magic !== "070702") break;

    const hexField = (rel: number) => parseInt(buf.subarray(pos + rel, pos + rel + 8).toString("latin1"), 16);
    const mode = hexField(14);
    const uid = hexField(22);
    const gid = hexField(30);
    const filesize = hexField(54);
    const namesize = hexField(94);
    if (!Number.isFinite(namesize) || !Number.isFinite(filesize) || namesize <= 0 || namesize > 4096) break;

    const nameStart = pos + 110;
    const nameEnd = nameStart + namesize;
    if (nameEnd > buf.length) break;

    const name = buf.subarray(nameStart, nameEnd).toString("utf8").replace(/\0+$/, "");
    const dataStart = (nameEnd + 3) & ~3;
    const nextPos = (dataStart + filesize + 3) & ~3;

    if (name === "TRAILER!!!") {
      break;
    }

    if (extractPath && uyeAdi(name) === uyeAdi(extractPath) && (mode & 0o170000) === 0o100000 && dataStart + filesize <= buf.length) {
      extracted = uye(uyeAdi(name), filesize, buf.subarray(dataStart, dataStart + Math.min(filesize, UYE_SINIRI)));
    }

    totalEntries++;
    const suid = (mode & 0o4000) !== 0;
    const sgid = (mode & 0o2000) !== 0;
    const executable = (mode & 0o111) !== 0;
    if (suid) suidCount++;
    if (sgid) sgidCount++;
    if (executable) execCount++;

    if (entries.length < limit) {
      entries.push({
        path: name,
        size: filesize,
        mode: `0${(mode & 0o7777).toString(8).padStart(4, "0")}`,
        uid,
        gid,
        suid,
        sgid,
        executable,
      });
    }

    if (nextPos <= pos || nextPos > buf.length) break;
    pos = nextPos;
  }

  return {
    format: gzipped ? "initramfs_cpio_gzip" : "cpio_newc",
    cpio_magic: sig,
    gzipped,
    decompressed_bytes: buf.length,
    total_entries: totalEntries,
    suid_count: suidCount,
    sgid_count: sgidCount,
    executable_count: execCount,
    entries,
    entries_truncated: totalEntries > entries.length,
    ...(extracted ? { extracted_member: extracted } : {}),
  };
}

function parseIntelIfd(buf: Buffer): Record<string, unknown> | null {
  let sigOff = -1;
  if (buf.length >= 0x40 && buf.readUInt32LE(0x10) === 0x0ff0a55a) {
    sigOff = 0x10;
  } else if (buf.length >= 0x30 && buf.readUInt32LE(0x00) === 0x0ff0a55a) {
    sigOff = 0x00;
  }
  if (sigOff < 0) return null;

  const flmap0 = buf.readUInt32LE(sigOff + 0x04);
  const flmap1 = buf.readUInt32LE(sigOff + 0x08);
  const frba = ((flmap0 >> 16) & 0xff) << 4;
  const nr = ((flmap0 >> 24) & 0x07) + 1;
  const fmba = (flmap1 & 0xff) << 4;
  const nm = ((flmap1 >> 8) & 0x07) + 1;

  const regionNames = ["Descriptor", "BIOS", "ME", "GbE", "PlatformData", "DevExp1", "BIOS2", "EC"];
  const regions: Array<Record<string, unknown>> = [];
  for (let i = 0; i < Math.min(nr, 8); i++) {
    const off = frba + i * 4;
    if (off + 4 > buf.length) break;
    const val = buf.readUInt32LE(off);
    const base = (val & 0x7fff) << 12;
    const limit = (((val >> 16) & 0x7fff) << 12) | 0xfff;
    const enabled = limit >= base && val !== 0xffffffff && val !== 0x00007fff;
    regions.push({
      index: i,
      name: regionNames[i] ?? `Region${i}`,
      enabled,
      base: enabled ? `0x${base.toString(16)}` : null,
      limit: enabled ? `0x${limit.toString(16)}` : null,
      size: enabled ? limit - base + 1 : 0,
    });
  }

  const masterNames = ["BIOS", "ME", "GbE", "EC"];
  const masters: Array<Record<string, unknown>> = [];
  const securityFindings: string[] = [];

  for (let i = 0; i < Math.min(nm, 4); i++) {
    const off = fmba + i * 4;
    if (off + 4 > buf.length) break;
    const val = buf.readUInt32LE(off);
    // Classic IFD FLMSTR layout: bits 16..23 read access mask, bits 24..31 write access mask
    const readMask = (val >> 16) & 0xff;
    const writeMask = (val >> 24) & 0xff;
    const mName = masterNames[i] ?? `Master${i}`;
    masters.push({
      index: i,
      name: mName,
      raw: `0x${val.toString(16).padStart(8, "0")}`,
      read_mask: `0x${readMask.toString(16).padStart(2, "0")}`,
      write_mask: `0x${writeMask.toString(16).padStart(2, "0")}`,
      can_write_descriptor: (writeMask & 0x01) !== 0,
      can_write_me: (writeMask & 0x04) !== 0,
    });
    if (i === 0 && (writeMask & 0x01) !== 0) {
      securityFindings.push("Descriptor region is writable by Host/BIOS master (FDOPSS unlocked)");
    }
    if (i === 0 && (writeMask & 0x04) !== 0) {
      securityFindings.push("Intel ME region is writable by Host/BIOS master");
    }
  }

  return {
    format: "intel_ifd",
    signature_offset: sigOff,
    frba: `0x${frba.toString(16)}`,
    fmba: `0x${fmba.toString(16)}`,
    region_count: regions.length,
    regions,
    masters,
    security_findings: securityFindings,
  };
}

function parseCorebootFmapCbfs(buf: Buffer, limit: number): Record<string, unknown> | null {
  const fmapMagic = Buffer.from("__FMAP__", "latin1");
  const cbfsMagic = Buffer.from("LARCHIVE", "latin1");
  const fmapIdx = buf.indexOf(fmapMagic);
  const firstCbfsIdx = buf.indexOf(cbfsMagic);
  if (fmapIdx < 0 && firstCbfsIdx < 0) return null;

  let fmap: Record<string, unknown> | null = null;
  if (fmapIdx >= 0 && fmapIdx + 56 <= buf.length) {
    const verMajor = buf.readUInt8(fmapIdx + 8);
    const verMinor = buf.readUInt8(fmapIdx + 9);
    const base = Number(buf.readBigUInt64LE(fmapIdx + 10));
    const size = buf.readUInt32LE(fmapIdx + 18);
    const name = buf.subarray(fmapIdx + 22, fmapIdx + 54).toString("utf8").replace(/\0+$/, "");
    const nareas = buf.readUInt16LE(fmapIdx + 54);
    const areas: Array<Record<string, unknown>> = [];
    for (let i = 0; i < Math.min(nareas, limit, 256); i++) {
      const aOff = fmapIdx + 56 + i * 42;
      if (aOff + 42 > buf.length) break;
      const offset = buf.readUInt32LE(aOff);
      const areaSize = buf.readUInt32LE(aOff + 4);
      const areaName = buf.subarray(aOff + 8, aOff + 40).toString("utf8").replace(/\0+$/, "");
      const flags = buf.readUInt16LE(aOff + 40);
      areas.push({
        name: areaName,
        offset: `0x${offset.toString(16)}`,
        size: areaSize,
        flags: `0x${flags.toString(16).padStart(4, "0")}`,
      });
    }
    fmap = { offset: fmapIdx, version: `${verMajor}.${verMinor}`, base: `0x${base.toString(16)}`, size, name, area_count: nareas, areas };
  }

  const cbfsFiles: Array<Record<string, unknown>> = [];
  if (firstCbfsIdx >= 0) {
    let searchFrom = firstCbfsIdx;
    while (searchFrom >= 0 && searchFrom + 24 <= buf.length && cbfsFiles.length < limit) {
      const idx = buf.indexOf(cbfsMagic, searchFrom);
      if (idx < 0 || idx + 24 > buf.length) break;
      const len = buf.readUInt32BE(idx + 8);
      const type = buf.readUInt32BE(idx + 12);
      const dataOffset = buf.readUInt32BE(idx + 20);
      let fileName = "";
      if (dataOffset >= 24 && dataOffset <= 256 && idx + dataOffset <= buf.length) {
        fileName = buf.subarray(idx + 24, idx + dataOffset).toString("utf8").replace(/\0+$/, "");
      }
      cbfsFiles.push({
        offset: `0x${idx.toString(16)}`,
        name: fileName || "(unnamed)",
        type: `0x${type.toString(16)}`,
        length: len,
        data_offset: dataOffset,
      });
      const step = dataOffset >= 24 && len < buf.length ? Math.max(24, dataOffset + len) : 24;
      searchFrom = idx + step;
    }
  }

  return {
    format: "coreboot_fmap_cbfs",
    fmap,
    cbfs_file_count: cbfsFiles.length,
    cbfs_files: cbfsFiles,
  };
}

function parseBroadcomTrx(buf: Buffer): Record<string, unknown> | null {
  if (buf.length < 28 || buf.subarray(0, 4).toString("latin1") !== "HDR0") return null;
  const length = buf.readUInt32LE(4);
  const crc32 = buf.readUInt32LE(8);
  const flagsVersion = buf.readUInt32LE(12);
  const flags = flagsVersion & 0xffff;
  const version = (flagsVersion >> 16) & 0xffff;
  const offsets = [buf.readUInt32LE(16), buf.readUInt32LE(20), buf.readUInt32LE(24)];
  if (version >= 2 && buf.length >= 32) {
    offsets.push(buf.readUInt32LE(28));
  }
  return {
    format: "broadcom_trx",
    version,
    length,
    crc32: `0x${crc32.toString(16).padStart(8, "0")}`,
    flags: `0x${flags.toString(16).padStart(4, "0")}`,
    partition_offsets: offsets.filter((o) => o > 0).map((o) => `0x${o.toString(16)}`),
  };
}

function parseZigbeeMatterOta(buf: Buffer): Record<string, unknown> | null {
  if (buf.length < 56) return null;
  const magic = buf.readUInt32LE(0);
  if (magic !== 0x0beef11e && magic !== 0x1beef11e) return null;

  const isMatter = magic === 0x1beef11e;
  if (isMatter) {
    const totalSize = Number(buf.readBigUInt64LE(4));
    const headerSize = buf.readUInt32LE(12);
    return {
      format: "matter_ota",
      magic: `0x${magic.toString(16)}`,
      total_size: totalSize,
      header_size: headerSize,
    };
  }

  const headerVersion = buf.readUInt16LE(4);
  const headerLength = buf.readUInt16LE(6);
  const fieldControl = buf.readUInt16LE(8);
  const manufacturerCode = buf.readUInt16LE(10);
  const imageType = buf.readUInt16LE(12);
  const fileVersion = buf.readUInt32LE(14);
  const zigbeeStackVersion = buf.readUInt16LE(18);
  const headerString = buf.subarray(20, 52).toString("utf8").replace(/\0+$/, "");
  const totalImageSize = buf.readUInt32LE(52);

  const subElements: Array<Record<string, unknown>> = [];
  let pos = headerLength;
  while (pos >= 56 && pos + 6 <= buf.length && subElements.length < 32) {
    const tagId = buf.readUInt16LE(pos);
    const subLen = buf.readUInt32LE(pos + 2);
    subElements.push({ tag_id: `0x${tagId.toString(16).padStart(4, "0")}`, length: subLen, offset: pos });
    if (subLen === 0 || pos + 6 + subLen > buf.length) break;
    pos += 6 + subLen;
  }

  return {
    format: "zigbee_ota",
    magic: `0x${magic.toString(16)}`,
    header_version: `0x${headerVersion.toString(16).padStart(4, "0")}`,
    header_length: headerLength,
    field_control: `0x${fieldControl.toString(16).padStart(4, "0")}`,
    manufacturer_code: `0x${manufacturerCode.toString(16).padStart(4, "0")}`,
    image_type: `0x${imageType.toString(16).padStart(4, "0")}`,
    file_version: `0x${fileVersion.toString(16).padStart(8, "0")}`,
    zigbee_stack_version: zigbeeStackVersion,
    header_string: headerString,
    total_image_size: totalImageSize,
    sub_elements: subElements,
  };
}

function parseFpgaBitstream(buf: Buffer): Record<string, unknown> | null {
  const xilinxSync = Buffer.from([0xaa, 0x99, 0x55, 0x66]);
  const ice40Sync = Buffer.from([0x7e, 0xaa, 0x99, 0x7e]);
  const xIdx = buf.indexOf(xilinxSync);
  if (xIdx >= 0 && xIdx < 65536) {
    const fields: Record<string, string | number> = {};
    // Xilinx .bit TLV header starts with 2-byte length 0x0009 (9 bytes preamble) then 2-byte 0x0001 then 'a'..'e'
    if (buf.length > 16 && buf.readUInt16BE(0) === 9) {
      let pos = 13;
      while (pos + 3 <= Math.min(buf.length, xIdx)) {
        const key = String.fromCharCode(buf[pos]);
        pos++;
        if (key === "e") {
          if (pos + 4 <= buf.length) {
            fields.bitstream_bytes = buf.readUInt32BE(pos);
          }
          break;
        }
        if (!["a", "b", "c", "d"].includes(key)) break;
        const len = buf.readUInt16BE(pos);
        pos += 2;
        if (pos + len > buf.length) break;
        const val = buf.subarray(pos, pos + len).toString("utf8").replace(/\0+$/, "");
        const keyMap: Record<string, string> = { a: "design", b: "part", c: "date", d: "time" };
        fields[keyMap[key] ?? key] = val;
        pos += len;
      }
    }
    return {
      format: "fpga_xilinx_7series",
      sync_word: "0xAA995566",
      sync_offset: xIdx,
      metadata: fields,
    };
  }
  const iIdx = buf.indexOf(ice40Sync);
  if (iIdx >= 0 && iIdx < 65536) {
    return {
      format: "fpga_lattice_ice40",
      sync_word: "0x7EAA997E",
      sync_offset: iIdx,
    };
  }
  return null;
}

function parseChromiumPak(buf: Buffer, limit: number): Record<string, unknown> | null {
  if (buf.length < 16) return null;
  const version = buf.readUInt32LE(0);
  if (version !== 4 && version !== 5) return null;

  let encoding = 0;
  let resourceCount = 0;
  let aliasCount = 0;
  let tableStart = 0;

  if (version === 4) {
    resourceCount = buf.readUInt32LE(4);
    encoding = buf.readUInt8(8);
    tableStart = 9;
  } else {
    encoding = buf.readUInt8(4);
    resourceCount = buf.readUInt16LE(8);
    aliasCount = buf.readUInt16LE(10);
    tableStart = 12;
  }

  if (encoding > 3 || resourceCount === 0 || resourceCount > 100000) return null;
  const requiredTable = tableStart + (resourceCount + 1) * 6;
  if (requiredTable > buf.length) return null;

  const firstOffset = buf.readUInt32LE(tableStart + 2);
  const sentinelOffset = buf.readUInt32LE(tableStart + resourceCount * 6 + 2);
  if (firstOffset < requiredTable || sentinelOffset > buf.length || sentinelOffset < firstOffset) {
    return null;
  }

  const resources: Array<Record<string, unknown>> = [];
  for (let i = 0; i < Math.min(resourceCount, limit); i++) {
    const off = tableStart + i * 6;
    const id = buf.readUInt16LE(off);
    const dataOffset = buf.readUInt32LE(off + 2);
    const nextOffset = buf.readUInt32LE(off + 8);
    resources.push({
      id,
      offset: dataOffset,
      size: Math.max(0, nextOffset - dataOffset),
    });
  }

  const encNames: Record<number, string> = { 0: "binary", 1: "utf8", 2: "utf16", 3: "gzip" };
  return {
    format: "chromium_pak",
    version,
    encoding: encNames[encoding] ?? `unknown(${encoding})`,
    resource_count: resourceCount,
    alias_count: aliasCount,
    resources,
    resources_truncated: resourceCount > resources.length,
  };
}

// Linux romfs ("-rom1fs-") offline browser & bounded file extractor (#15138)
const ROMFS_MAGIC = Buffer.from("-rom1fs-", "ascii");
const ROMFS_TYPES = ["hardlink", "directory", "regular", "symlink", "blockdev", "chardev", "socket", "fifo"] as const;

export function parseRomfs(buf: Buffer, limit: number, extractPath?: string): Record<string, unknown> | null {
  if (buf.length < 32 || !buf.subarray(0, 8).equals(ROMFS_MAGIC)) return null;
  const fullSize = buf.readUInt32BE(8);
  const checksum = buf.readUInt32BE(12);
  if (fullSize < 32 || fullSize > 1024 * 1024 * 1024) return null;

  // Verify big-endian 32-bit additive checksum over first min(512, fullSize) bytes
  const chkLen = Math.min(512, fullSize, buf.length) & ~3;
  let sum = 0;
  for (let i = 0; i < chkLen; i += 4) sum = (sum + buf.readUInt32BE(i)) >>> 0;
  const checksumValid = sum === 0;

  const volNul = buf.indexOf(0, 16);
  if (volNul < 16 || volNul > 256) return null;
  const volumeName = buf.subarray(16, volNul).toString("utf8");
  const rootOff = ((volNul + 16) & ~15);

  const entries: Array<{ path: string; type: string; size: number; offset: number; executable: boolean; link_target?: string }> = [];
  const visited = new Set<number>();
  let extracted: Record<string, unknown> | null = null;
  const normExtract = extractPath ? extractPath.replace(/^\/+/, "") : null;

  const walk = (startOff: number, prefix: string, depth: number) => {
    if (depth > 16 || entries.length >= limit * 2) return;
    let off = startOff;
    let steps = 0;
    while (off >= rootOff && off + 16 <= buf.length && steps < 4096) {
      steps++;
      if (visited.has(off)) break;
      visited.add(off);
      const nextWord = buf.readUInt32BE(off);
      const nextOff = nextWord & ~0x0f;
      const typeId = nextWord & 0x07;
      const executable = (nextWord & 0x08) !== 0;
      const specInfo = buf.readUInt32BE(off + 4);
      const fileSize = buf.readUInt32BE(off + 8);
      const nameNul = buf.indexOf(0, off + 16);
      if (nameNul < off + 16 || nameNul - (off + 16) > 256) break;
      const name = buf.subarray(off + 16, nameNul).toString("utf8");
      const dataOff = ((nameNul + 16) & ~15);
      const typeName = ROMFS_TYPES[typeId] ?? `type_${typeId}`;

      if (name !== "." && name !== "..") {
        const rel = prefix ? `${prefix}/${name}` : name;
        let linkTarget: string | undefined;
        if (typeId === 3 && fileSize > 0 && fileSize <= 1024 && dataOff + fileSize <= buf.length) {
          linkTarget = buf.subarray(dataOff, dataOff + fileSize).toString("utf8").replace(/\0+$/, "");
        }
        if (entries.length < limit) {
          entries.push({ path: rel, type: typeName, size: fileSize, offset: dataOff, executable, ...(linkTarget ? { link_target: linkTarget } : {}) });
        }
        if (normExtract && rel === normExtract && typeId === 2) {
          const readLen = Math.min(fileSize, 256 * 1024);
          const slice = dataOff + readLen <= buf.length ? buf.subarray(dataOff, dataOff + readLen) : Buffer.alloc(0);
          extracted = {
            path: rel,
            size: fileSize,
            truncated: fileSize > readLen,
            sha256: crypto.createHash("sha256").update(slice).digest("hex"),
            base64: slice.toString("base64"),
            utf8_preview: slice.subarray(0, 1024).toString("utf8").replace(/[\x00-\x08\x0b-\x1f]/g, "."),
          };
        }
        if (typeId === 1 && specInfo >= rootOff && specInfo < buf.length) {
          walk(specInfo, rel, depth + 1);
        }
      }
      if (nextOff === 0 || nextOff === off) break;
      off = nextOff;
    }
  };

  walk(rootOff, "", 0);

  return {
    format: "linux_romfs",
    volume_name: volumeName,
    declared_size: fullSize,
    checksum: `0x${checksum.toString(16).padStart(8, "0")}`,
    checksum_valid: checksumValid,
    entry_count: entries.length,
    entries,
    ...(extracted ? { extracted_member: extracted } : {}),
  };
}

// ISO 9660 + inline Rock Ridge SUSP (NM alternate names, PX POSIX mode, SL symlinks) (#15848)
export function parseIso9660(buf: Buffer, limit: number): Record<string, unknown> | null {
  const SECTOR = 2048;
  const PVD_OFF = 16 * SECTOR;
  if (buf.length < PVD_OFF + SECTOR) return null;
  if (buf[PVD_OFF] !== 1 || buf.subarray(PVD_OFF + 1, PVD_OFF + 6).toString("ascii") !== "CD001") return null;

  const systemId = buf.subarray(PVD_OFF + 8, PVD_OFF + 40).toString("ascii").trim();
  const volumeId = buf.subarray(PVD_OFF + 40, PVD_OFF + 72).toString("ascii").trim();
  const volumeSpaceBlocks = buf.readUInt32LE(PVD_OFF + 80);
  const logicalBlockSize = buf.readUInt16LE(PVD_OFF + 128) || SECTOR;
  const rootRecOff = PVD_OFF + 156;
  const rootExtent = buf.readUInt32LE(rootRecOff + 2);
  const rootLen = buf.readUInt32LE(rootRecOff + 10);

  // Check for Joliet Supplementary Volume Descriptor
  let hasJoliet = false;
  for (let sec = 17; sec < 32 && (sec + 1) * SECTOR <= buf.length; sec++) {
    const o = sec * SECTOR;
    if (buf.subarray(o + 1, o + 6).toString("ascii") !== "CD001") break;
    if (buf[o] === 255) break;
    if (buf[o] === 2) {
      const esc = buf.subarray(o + 88, o + 91).toString("latin1");
      if (esc === "%/@" || esc === "%/C" || esc === "%/E") hasJoliet = true;
    }
  }

  let rockRidgeDetected = false;
  const entries: Array<{
    path: string;
    iso_name: string;
    rock_ridge_name?: string;
    is_dir: boolean;
    size: number;
    lba: number;
    posix_mode?: string;
    symlink_target?: string;
  }> = [];

  const parseSusp = (su: Buffer) => {
    let nmParts = "";
    let posixMode: string | undefined;
    let symlink: string | undefined;
    let p = 0;
    while (p + 4 <= su.length) {
      const sig = su.subarray(p, p + 2).toString("ascii");
      const len = su[p + 2]!;
      if (len < 4 || p + len > su.length) break;
      if (sig === "NM" && len >= 5) {
        rockRidgeDetected = true;
        const nmFlags = su[p + 4]!;
        if ((nmFlags & 0x02) !== 0) nmParts += ".";
        else if ((nmFlags & 0x04) !== 0) nmParts += "..";
        else nmParts += su.subarray(p + 5, p + len).toString("utf8");
      } else if (sig === "PX" && len >= 12) {
        rockRidgeDetected = true;
        const mode = su.readUInt32LE(p + 4);
        posixMode = `0${(mode & 0o7777).toString(8)}`;
      } else if (sig === "SL" && len >= 7) {
        rockRidgeDetected = true;
        let sp = p + 5;
        const segs: string[] = [];
        while (sp + 2 <= p + len) {
          const cf = su[sp]!;
          const cl = su[sp + 1]!;
          if (sp + 2 + cl > p + len) break;
          if (cf & 0x08) segs.push("");
          else if (cf & 0x04) segs.push("..");
          else if (cf & 0x02) segs.push(".");
          else segs.push(su.subarray(sp + 2, sp + 2 + cl).toString("utf8"));
          sp += 2 + cl;
        }
        symlink = segs.join("/") || "/";
      } else if (sig === "RR" || sig === "SP") {
        rockRidgeDetected = true;
      }
      p += len;
    }
    return { rockRidgeName: nmParts || undefined, posixMode, symlink };
  };

  const visitedLba = new Set<number>();
  const walkDir = (lba: number, dirLen: number, prefix: string, depth: number) => {
    if (depth > 8 || entries.length >= limit || visitedLba.has(lba)) return;
    visitedLba.add(lba);
    const start = lba * logicalBlockSize;
    const end = Math.min(buf.length, start + dirLen);
    if (start < 0 || start >= buf.length) return;
    let pos = start;
    while (pos < end && entries.length < limit) {
      const recLen = buf[pos]!;
      if (recLen === 0) {
        const nextBlock = Math.floor((pos - start) / logicalBlockSize + 1) * logicalBlockSize + start;
        if (nextBlock <= pos || nextBlock >= end) break;
        pos = nextBlock;
        continue;
      }
      if (recLen < 34 || pos + recLen > end) break;
      const extentLba = buf.readUInt32LE(pos + 2);
      const dataLen = buf.readUInt32LE(pos + 10);
      const fileFlags = buf[pos + 25]!;
      const idLen = buf[pos + 32]!;
      const isDir = (fileFlags & 0x02) !== 0;
      if (pos + 33 + idLen > pos + recLen) break;
      const rawId = buf.subarray(pos + 33, pos + 33 + idLen);
      const isDot = idLen === 1 && (rawId[0] === 0x00 || rawId[0] === 0x01);
      if (!isDot) {
        const isoName = rawId.toString("latin1").replace(/;1$/, "");
        const suOff = pos + 33 + idLen + (idLen % 2 === 0 ? 1 : 0);
        const su = suOff < pos + recLen ? buf.subarray(suOff, pos + recLen) : Buffer.alloc(0);
        const susp = parseSusp(su);
        const effectiveName = susp.rockRidgeName ?? isoName;
        const fullPath = prefix ? `${prefix}/${effectiveName}` : effectiveName;
        entries.push({
          path: fullPath,
          iso_name: isoName,
          ...(susp.rockRidgeName ? { rock_ridge_name: susp.rockRidgeName } : {}),
          is_dir: isDir,
          size: dataLen,
          lba: extentLba,
          ...(susp.posixMode ? { posix_mode: susp.posixMode } : {}),
          ...(susp.symlink ? { symlink_target: susp.symlink } : {}),
        });
        if (isDir && extentLba > 0 && dataLen > 0) {
          walkDir(extentLba, dataLen, fullPath, depth + 1);
        }
      }
      pos += recLen;
    }
  };

  if (rootExtent > 0 && rootLen > 0) {
    walkDir(rootExtent, rootLen, "", 0);
  }

  return {
    format: "iso9660",
    system_id: systemId,
    volume_id: volumeId,
    logical_block_size: logicalBlockSize,
    volume_space_blocks: volumeSpaceBlocks,
    has_joliet: hasJoliet,
    rock_ridge_detected: rockRidgeDetected,
    entry_count: entries.length,
    entries,
  };
}

export function reaFirmwareFsInspect(yol: string, limit = 100, extractPath?: string): NextgenToolResult {
  if (!yol || typeof yol !== "string") return engel("dosya yolu boş");
  let readRes: { buf: Buffer; fileSize: number; truncated: boolean };
  try {
    readRes = readBounded(yol);
  } catch (e) {
    return engel(`dosya okunamadı: ${(e as Error).message}`);
  }
  const maxEntries = clampLimit(limit, 100);
  const { buf, fileSize, truncated } = readRes;

  const detected: Array<Record<string, unknown>> = [];

  // Check exact-header formats first
  const romfs = parseRomfs(buf, maxEntries, extractPath);
  if (romfs) detected.push(romfs);

  const iso = parseIso9660(buf, maxEntries);
  if (iso) detected.push(iso);

  const trx = parseBroadcomTrx(buf);
  if (trx) detected.push(trx);

  const ota = parseZigbeeMatterOta(buf);
  if (ota) detected.push(ota);

  const ifd = parseIntelIfd(buf);
  if (ifd) detected.push(ifd);

  const coreboot = parseCorebootFmapCbfs(buf, maxEntries);
  if (coreboot) detected.push(coreboot);

  const cpio = parseCpioNewc(buf, maxEntries, extractPath);
  if (cpio) detected.push(cpio);

  // Check SquashFS at offset 0 or embedded within first 4 MiB
  const sq0 = parseSquashFs(buf, 0);
  if (sq0) {
    detected.push(sq0);
  } else {
    const scanSlice = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024));
    const idxLe = scanSlice.indexOf(Buffer.from("hsqs", "latin1"));
    const idxBe = scanSlice.indexOf(Buffer.from("sqsh", "latin1"));
    const cand = idxLe >= 0 ? idxLe : idxBe;
    if (cand > 0) {
      const emb = parseSquashFs(buf, cand);
      if (emb && typeof emb.version === "string" && emb.version === "4.0") {
        detected.push(emb);
      }
    }
  }

  for (const sq of detected) if (sq.format === "squashfs" && sq.endianness === "little") squashListele(yol, sq, maxEntries, extractPath);

  const fpga = parseFpgaBitstream(buf);
  if (fpga) detected.push(fpga);

  const pak = parseChromiumPak(buf, maxEntries);
  if (pak) detected.push(pak);

  const primaryFormat = detected.length > 0 ? String(detected[0].format) : "unknown";
  const formatNames = detected.map((d) => String(d.format));

  return {
    ok: true,
    tool: "reaplus_firmware_fs_inspect",
    summary:
      detected.length > 0
        ? `Detected ${detected.length} firmware/container format(s): ${formatNames.join(", ")} (${fileSize} bytes).`
        : `No supported firmware/container signature found in ${fileSize} bytes.`,
    details: {
      path: yol,
      file_size: fileSize,
      truncated,
      primary_format: primaryFormat,
      detected_formats: formatNames,
      parsers: detected,
      // extract_path sessizce yok sayılmaz.
      ...(extractPath && !detected.some((d) => d.extracted_member)
        ? { extract_error: detected.some((d) => ["linux_romfs", "cpio_newc", "initramfs_cpio_gzip", "squashfs"].includes(String(d.format)))
          ? `üye bulunamadı veya normal dosya değil: ${extractPath}`
          : "extract_path yalnız romfs, cpio ve SquashFS için desteklenir" }
        : {}),
    },
  };
}

interface SvdRegister {
  peripheral: string;
  register: string;
  address: number;
  description?: string;
  fields: string[];
}

function parseSvdXml(svdXml: string): SvdRegister[] {
  const regs: SvdRegister[] = [];
  const periphRe = /<peripheral\b([^>]*)>([\s\S]*?)<\/peripheral>/gi;
  const bloklar = [...svdXml.matchAll(periphRe)].map((m) => ({ attrs: m[1]!, block: m[2]! }));
  // derivedFrom: kendi <register> listesi olmayan çevre birimi kaynağınınkini devralır.
  const adaGore = new Map(bloklar.map((b) => [/<name>\s*([^<]+?)\s*<\/name>/i.exec(b.block)?.[1]?.trim(), b]));
  const registerKaynagi = (b: (typeof bloklar)[number], derinlik = 0): string => {
    const ata = /\bderivedFrom\s*=\s*["']([^"']+)["']/i.exec(b.attrs)?.[1];
    const kaynak = ata && !/<register\b/i.test(b.block) && derinlik < 8 ? adaGore.get(ata) : undefined;
    return kaynak ? registerKaynagi(kaynak, derinlik + 1) : b.block;
  };
  for (const periph of bloklar) {
    const block = periph.block;
    const pName = /<name>\s*([^<]+?)\s*<\/name>/i.exec(block)?.[1]?.trim();
    const baseStr = /<baseAddress>\s*([^<]+?)\s*<\/baseAddress>/i.exec(block)?.[1]?.trim();
    if (!pName || !baseStr) continue;
    const baseAddr = parseInt(baseStr, baseStr.toLowerCase().startsWith("0x") ? 16 : 10);
    if (!Number.isFinite(baseAddr)) continue;

    const regRe = /<register\b[^>]*>([\s\S]*?)<\/register>/gi;
    let rm: RegExpExecArray | null;
    const regBlock = registerKaynagi(periph);
    while ((rm = regRe.exec(regBlock)) !== null) {
      const rBlock = rm[1];
      const rName = /<name>\s*([^<]+?)\s*<\/name>/i.exec(rBlock)?.[1]?.trim();
      const offStr = /<addressOffset>\s*([^<]+?)\s*<\/addressOffset>/i.exec(rBlock)?.[1]?.trim();
      if (!rName || !offStr) continue;
      const off = parseInt(offStr, offStr.toLowerCase().startsWith("0x") ? 16 : 10);
      if (!Number.isFinite(off)) continue;
      const desc = /<description>\s*([^<]{1,120})/i.exec(rBlock)?.[1]?.trim();
      const fields: string[] = [];
      const fRe = /<field\b[^>]*>[\s\S]*?<name>\s*([^<]+?)\s*<\/name>[\s\S]*?<\/field>/gi;
      let fm: RegExpExecArray | null;
      while ((fm = fRe.exec(rBlock)) !== null && fields.length < 16) {
        fields.push(fm[1].trim());
      }
      regs.push({
        peripheral: pName,
        register: rName,
        address: (baseAddr + off) >>> 0,
        ...(desc ? { description: desc } : {}),
        fields,
      });
    }
  }
  return regs;
}

function classifyMmioAperture(addr: number): string | null {
  if (addr >= 0x40000000 && addr <= 0x5fffffff) return "ARM_CortexM_Peripheral";
  if (addr >= 0xe0000000 && addr <= 0xe00fffff) return "ARM_CortexM_PPB_SystemControl";
  if (addr >= 0x3f000000 && addr <= 0x3fffffff) return "ESP32_Or_BCM283x_Peripheral";
  if (addr >= 0xfe000000 && addr <= 0xfeffffff) return "BCM2711_RPi4_Peripheral";
  if (addr >= 0x10000000 && addr <= 0x1fffffff) return "SoC_Low_MMIO_Aperture";
  return null;
}

export function reaFirmwareMmioScan(yol: string, svdXml?: string, limit = 100): NextgenToolResult {
  if (!yol || typeof yol !== "string") return engel("dosya yolu boş");
  let readRes: { buf: Buffer; fileSize: number; truncated: boolean };
  try {
    readRes = readBounded(yol, 8 * 1024 * 1024);
  } catch (e) {
    return engel(`dosya okunamadı: ${(e as Error).message}`);
  }
  const maxItems = clampLimit(limit, 100);
  const { buf, fileSize, truncated } = readRes;

  const svdRegs = svdXml ? parseSvdXml(svdXml) : [];
  const svdByAddr = new Map<number, SvdRegister>();
  for (const r of svdRegs) {
    svdByAddr.set(r.address >>> 0, r);
  }

  const hits = new Map<number, { count: number; sources: Set<string>; aperture: string; offsets: number[] }>();

  const recordAddr = (addr: number, source: string, fileOff: number) => {
    const u = addr >>> 0;
    const aperture = classifyMmioAperture(u);
    const hasSvd = svdByAddr.has(u);
    if (!aperture && !hasSvd) return;
    // Skip noisy round-zero or all-FF words unless exact SVD hit
    if (!hasSvd && (u === 0x40000000 || u === 0x50000000 || (u & 0x3) !== 0)) return;
    let entry = hits.get(u);
    if (!entry) {
      entry = { count: 0, sources: new Set<string>(), aperture: aperture ?? "SVD_Matched", offsets: [] };
      hits.set(u, entry);
    }
    entry.count++;
    entry.sources.add(source);
    if (entry.offsets.length < 4) entry.offsets.push(fileOff);
  };

  // 1) Scan 4-byte aligned literal pool 32-bit LE words & ARM64 MOVZ/MOVK pairs
  const regState = new Map<number, { value: number; off: number }>();
  for (let i = 0; i + 4 <= buf.length; i += 4) {
    const w = buf.readUInt32LE(i);

    // Check ARM64 MOVZ (0x52800000 / 0xD2800000) and MOVK (0x72800000 / 0xF2800000)
    const opTop = (w >>> 23) & 0x1ff;
    const hw = (w >>> 21) & 0x3;
    const imm16 = (w >>> 5) & 0xffff;
    const rd = w & 0x1f;
    if (opTop === 0x0a5 || opTop === 0x1a5) {
      // MOVZ Wd/Xd, #imm16, LSL #(hw*16)
      const val = hw === 0 ? imm16 : hw === 1 ? (imm16 << 16) >>> 0 : 0;
      regState.set(rd, { value: val, off: i });
    } else if (opTop === 0x0e5 || opTop === 0x1e5) {
      // MOVK Wd/Xd, #imm16, LSL #(hw*16)
      const prev = regState.get(rd);
      if (prev && i - prev.off <= 16) {
        const merged =
          hw === 0
            ? ((prev.value & 0xffff0000) | imm16) >>> 0
            : hw === 1
              ? ((prev.value & 0x0000ffff) | (imm16 << 16)) >>> 0
              : prev.value;
        regState.set(rd, { value: merged, off: i });
        recordAddr(merged, "arm64_movz_movk", prev.off);
      }
    }

    // Literal pool 32-bit LE candidate
    if (svdByAddr.has(w) || (classifyMmioAperture(w) && (w & 0xfff) <= 0x400)) {
      recordAddr(w, "literal32_le", i);
    }
  }

  const sorted = [...hits.entries()]
    .sort((a, b) => {
      const aSvd = svdByAddr.has(a[0]) ? 1 : 0;
      const bSvd = svdByAddr.has(b[0]) ? 1 : 0;
      if (aSvd !== bSvd) return bSvd - aSvd;
      return b[1].count - a[1].count;
    })
    .slice(0, maxItems);

  const apertureCounts: Record<string, number> = {};
  const svdMatches: Array<Record<string, unknown>> = [];
  const addresses: Array<Record<string, unknown>> = [];

  for (const [addr, info] of sorted) {
    apertureCounts[info.aperture] = (apertureCounts[info.aperture] ?? 0) + 1;
    const svd = svdByAddr.get(addr);
    const row: Record<string, unknown> = {
      address: `0x${addr.toString(16).padStart(8, "0")}`,
      aperture: info.aperture,
      count: info.count,
      sources: [...info.sources],
      sample_offsets: info.offsets.map((o) => `0x${o.toString(16)}`),
    };
    if (svd) {
      row.svd = {
        peripheral: svd.peripheral,
        register: svd.register,
        fields: svd.fields,
        ...(svd.description ? { description: svd.description } : {}),
      };
      svdMatches.push(row);
    }
    addresses.push(row);
  }

  return {
    ok: true,
    tool: "reaplus_firmware_mmio_scan",
    summary: `Found ${hits.size} MMIO candidate address(es) (${svdMatches.length} SVD register matches) in ${fileSize} bytes.`,
    details: {
      path: yol,
      file_size: fileSize,
      truncated,
      total_unique_candidates: hits.size,
      svd_registers_loaded: svdRegs.length,
      svd_match_count: svdMatches.length,
      aperture_counts: apertureCounts,
      svd_matches: svdMatches,
      candidates: addresses,
    },
  };
}
