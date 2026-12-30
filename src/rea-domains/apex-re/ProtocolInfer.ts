// apex-re/ProtocolInfer.ts — Multi-Sample Unknown Binary Protocol & Framing Auto-Inferencer.
// Aligns 2+ binary messages (hex/base64 or PCAP TCP streams) to infer constant magic,
// LE/BE length fields, monotonic sequence counters, trailing CRC32 checksums, TLV framing,
// and text/encrypted payloads — generating ready-to-use Kaitai Struct (.ksy) & Wireshark Lua dissectors.
import fs from "node:fs";
import { crc32Buffer } from "../binary-intel/BinaryIntel.js";
import { reaplus_pcap_streams_ja3 } from "../re-workbench/DeepDomainUpgrades.js";

export const PROTOCOL_INFER_TOOLS = ["reaplus_protocol_infer"] as const;

export interface InferredField {
  name: string;
  offset: number;
  size: number | "variable";
  kind: "magic" | "length" | "sequence" | "constant" | "opcode_or_flags" | "utf8_text" | "encrypted_payload" | "binary_payload" | "crc32_trailer";
  endian?: "le" | "be";
  kaitai_type: string;
  lua_field_type: string;
  evidence: string;
}

function decodeSample(raw: string, encoding: "auto" | "hex" | "base64"): Buffer | null {
  const s = raw.trim();
  if (!s) return null;
  if (encoding === "hex" || (encoding === "auto" && /^(?:0x)?[0-9a-fA-F\s:,-]+$/.test(s))) {
    const clean = s.replace(/0x|[\s:,-]/gi, "");
    if (clean.length >= 2 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
      return Buffer.from(clean, "hex");
    }
  }
  if (encoding === "base64" || encoding === "auto") {
    try {
      const b = Buffer.from(s, "base64");
      if (b.length > 0) return b;
    } catch { /* fallthrough */ }
  }
  return null;
}

function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]!]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (!c) continue;
    const p = c / buf.length;
    e -= p * Math.log2(p);
  }
  return Math.round(e * 1000) / 1000;
}

function detectTlvStructure(payloads: Buffer[]): { detected: boolean; type_bytes?: number; length_bytes?: number; endian?: "le" | "be"; sample_records?: number } {
  const validPayloads = payloads.filter((p) => p.length >= 4);
  if (validPayloads.length === 0) return { detected: false };

  const variants: Array<{ tBytes: number; lBytes: number; endian: "le" | "be" }> = [
    { tBytes: 1, lBytes: 1, endian: "be" },
    { tBytes: 1, lBytes: 2, endian: "be" },
    { tBytes: 1, lBytes: 2, endian: "le" },
    { tBytes: 2, lBytes: 2, endian: "be" },
    { tBytes: 2, lBytes: 2, endian: "le" },
  ];

  for (const v of variants) {
    let allExact = true;
    let totalRecs = 0;
    for (const p of validPayloads) {
      let pos = 0;
      let recs = 0;
      while (pos + v.tBytes + v.lBytes <= p.length && recs < 64) {
        const lOff = pos + v.tBytes;
        const len = v.lBytes === 1 ? p[lOff]! : (v.endian === "le" ? p.readUInt16LE(lOff) : p.readUInt16BE(lOff));
        pos = lOff + v.lBytes + len;
        recs++;
      }
      if (pos !== p.length || recs < 2) { allExact = false; break; }
      totalRecs += recs;
    }
    if (allExact) {
      return { detected: true, type_bytes: v.tBytes, length_bytes: v.lBytes, endian: v.endian, sample_records: totalRecs };
    }
  }
  return { detected: false };
}

/** Kaitai size expression of the payload, from what the length field counts. */
function payloadSize(len: InferredField, payloadAt: number, trailer: number): string {
  const between = payloadAt - len.offset - Number(len.size);
  const extra = /^payload_length_offset_(-?\d+)/.exec(len.evidence);
  const delta = len.evidence.startsWith("total_packet_length") ? -(payloadAt + trailer)
    : len.evidence.startsWith("remaining_bytes_after_length") ? -(between + trailer)
    : extra ? Number(extra[1]) - payloadAt - trailer
    : -between;
  return delta === 0 ? len.name : `${len.name} ${delta < 0 ? "-" : "+"} ${Math.abs(delta)}`;
}

function generateKaitaiYaml(protoName: string, fields: InferredField[]): string {
  const safeId = protoName.toLowerCase().replace(/[^a-z0-9_]/g, "_").replace(/^[^a-z]/, "p_");
  const lines = [
    `meta:`,
    `  id: ${safeId}`,
    `  title: Auto-inferred by ReaPlus Apex RE Engine`,
    `  endian: le`,
    `seq:`,
  ];
  const lenField = fields.find((f) => f.kind === "length");
  for (const f of fields) {
    lines.push(`  - id: ${f.name}`);
    if (f.kind === "magic") {
      lines.push(`    contents: [${f.evidence.replace(/^magic=0x/, "").match(/.{2}/g)?.map((h) => `0x${h}`).join(", ") ?? ""}]`);
    } else if (f.size === "variable") {
      if (lenField) lines.push(`    size: ${payloadSize(lenField, f.offset, fields.some((x) => x.kind === "crc32_trailer") ? 4 : 0)}`);
      else lines.push(`    size-eos: true`);
      if (f.kind === "utf8_text") {
        lines.push(`    type: str`, `    encoding: UTF-8`);
      }
    } else {
      lines.push(`    type: ${f.kaitai_type}`);
    }
  }
  return lines.join("\n");
}

function generateWiresharkLua(protoName: string, fields: InferredField[], defaultPort = 9000): string {
  const safeId = protoName.toLowerCase().replace(/[^a-z0-9_]/g, "_").replace(/^[^a-z]/, "p_");
  const lines = [
    `-- Auto-generated Wireshark Lua Dissector by ReaPlus Apex RE Engine`,
    `local proto = Proto("${safeId}", "${protoName} Protocol")`,
  ];
  const fDecls: string[] = [];
  for (const f of fields) {
    lines.push(`local f_${f.name} = ProtoField.${f.lua_field_type}("${safeId}.${f.name}", "${f.name}")`);
    fDecls.push(`f_${f.name}`);
  }
  lines.push(`proto.fields = { ${fDecls.join(", ")} }`);
  lines.push(`function proto.dissector(buf, pinfo, tree)`);
  lines.push(`  pinfo.cols.protocol = proto.name`);
  lines.push(`  local sub = tree:add(proto, buf(), "${protoName} Message")`);
  for (const f of fields) {
    const addFn = f.endian === "le" ? "add_le" : "add";
    if (f.size === "variable") {
      lines.push(`  if buf:len() > ${f.offset} then sub:add(f_${f.name}, buf(${f.offset})) end`);
    } else if (f.kind === "crc32_trailer") {
      lines.push(`  if buf:len() >= 4 then sub:${addFn}(f_${f.name}, buf(buf:len() - 4, 4)) end`);
    } else {
      lines.push(`  if buf:len() >= ${f.offset + f.size} then sub:${addFn}(f_${f.name}, buf(${f.offset}, ${f.size})) end`);
    }
  }
  lines.push(`end`);
  lines.push(`DissectorTable.get("tcp.port"):add(${defaultPort}, proto)`);
  return lines.join("\n");
}

export function reaplus_protocol_infer(opts: {
  samples?: string[];
  pcap_path?: string;
  encoding?: "auto" | "hex" | "base64";
  protocol_name?: string;
}) {
  const enc = opts.encoding ?? "auto";
  const protoName = opts.protocol_name?.trim() || "inferred_proto";
  let buffers: Buffer[] = [];

  if (opts.samples && opts.samples.length > 0) {
    for (const s of opts.samples.slice(0, 64)) {
      const b = decodeSample(s, enc);
      if (b && b.length > 0) buffers.push(b);
    }
  } else if (opts.pcap_path && fs.existsSync(opts.pcap_path)) {
    const pcapRes = reaplus_pcap_streams_ja3(opts.pcap_path, { max_streams: 32 });
    if (pcapRes.ok && Array.isArray(pcapRes.details.tcp_streams)) {
      for (const st of pcapRes.details.tcp_streams) {
        if (st.preview) {
          const b = Buffer.from(st.preview, "utf8");
          if (b.length >= 4) buffers.push(b);
        }
      }
    }
  }

  if (buffers.length < 2) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: "At least 2 binary samples (or a PCAP with >=2 streams) are required to infer framing and field semantics.",
    };
  }

  const minLen = Math.min(...buffers.map((b) => b.length));
  const maxLen = Math.max(...buffers.map((b) => b.length));

  // 1. Check trailing IEEE CRC32 across all samples
  let crcTrailer: "le" | "be" | null = null;
  if (minLen >= 8) {
    const allCrcLe = buffers.every((b) => crc32Buffer(b.subarray(0, b.length - 4)) === b.readUInt32LE(b.length - 4));
    const allCrcBe = !allCrcLe && buffers.every((b) => crc32Buffer(b.subarray(0, b.length - 4)) === b.readUInt32BE(b.length - 4));
    if (allCrcLe) crcTrailer = "le";
    else if (allCrcBe) crcTrailer = "be";
  }
  const bodyEndOffset = crcTrailer ? 4 : 0;
  const headerScanLimit = Math.min(minLen - bodyEndOffset, 32);

  const fields: InferredField[] = [];
  let cursor = 0;

  // 2. Leading constant magic bytes
  let magicLen = 0;
  while (magicLen < Math.min(headerScanLimit, 8)) {
    const ref = buffers[0]![magicLen]!;
    if (buffers.every((b) => b[magicLen] === ref)) magicLen++;
    else break;
  }
  // A length field whose high bytes are 00 looks constant across short samples
  // and would be swallowed by the magic: look for it before cutting.
  if (maxLen !== minLen) {
    cut: for (let at = 0; at < magicLen; at++) {
      for (const sz of [4, 2] as const) {
        if (at + sz <= magicLen || at + sz > headerScanLimit) continue;
        for (const endian of ["be", "le"] as const) {
          const vals = buffers.map((b) => (sz === 2 ? (endian === "le" ? b.readUInt16LE(at) : b.readUInt16BE(at)) : endian === "le" ? b.readUInt32LE(at) : b.readUInt32BE(at)));
          const exact = [(b: Buffer) => b.length, (b: Buffer) => b.length - at - sz, (b: Buffer) => b.length - at - sz - bodyEndOffset];
          if (exact.some((want) => buffers.every((b, i) => vals[i] === want(b)))) {
            magicLen = at;
            break cut;
          }
        }
      }
    }
  }
  if (magicLen >= 2) {
    const hex = buffers[0]!.subarray(0, magicLen).toString("hex");
    fields.push({
      name: "magic",
      offset: 0,
      size: magicLen,
      kind: "magic",
      kaitai_type: `bytes(${magicLen})`,
      lua_field_type: "bytes",
      evidence: `magic=0x${hex}`,
    });
    cursor = magicLen;
  }

  // 3. Walk remaining aligned header offsets to classify length fields, sequence counters, constants, flags
  const hasLengthVariance = maxLen !== minLen;
  let foundLength = false;
  let foundSeq = false;
  let fieldIdx = 0;

  while (cursor < headerScanLimit) {
    const rem = headerScanLimit - cursor;
    // Check 2-byte and 4-byte length fields (correlating directly with sample lengths!)
    if (!foundLength && rem >= 2) {
      const checkLen = (sz: 2 | 4, endian: "le" | "be"): string | null => {
        const read = (b: Buffer) => sz === 2
          ? (endian === "le" ? b.readUInt16LE(cursor) : b.readUInt16BE(cursor))
          : (endian === "le" ? b.readUInt32LE(cursor) : b.readUInt32BE(cursor));
        const vals = buffers.map(read);
        if (buffers.every((b, i) => vals[i] === b.length)) return "total_packet_length";
        if (buffers.every((b, i) => vals[i] === b.length - cursor - sz)) return "remaining_bytes_after_length";
        if (buffers.every((b, i) => vals[i] === b.length - cursor - sz - bodyEndOffset)) return "payload_length_excl_trailer";
        if (hasLengthVariance && buffers.every((b, i) => b.length - vals[i]! === buffers[0]!.length - vals[0]! && vals[i]! > 0)) {
          return `payload_length_offset_${buffers[0]!.length - vals[0]!}`;
        }
        return null;
      };
      let lenHit: { sz: 2 | 4; endian: "le" | "be"; formula: string } | null = null;
      for (const sz of (rem >= 4 ? [2, 4] as const : [2] as const)) {
        for (const endian of ["be", "le"] as const) {
          const f = checkLen(sz, endian);
          if (f) { lenHit = { sz, endian, formula: f }; break; }
        }
        if (lenHit) break;
      }
      if (lenHit) {
        foundLength = true;
        fields.push({
          name: "payload_len",
          offset: cursor,
          size: lenHit.sz,
          kind: "length",
          endian: lenHit.endian,
          kaitai_type: `u${lenHit.sz}${lenHit.endian}`,
          lua_field_type: lenHit.sz === 2 ? "uint16" : "uint32",
          evidence: `${lenHit.formula} (${lenHit.sz}B ${lenHit.endian})`,
        });
        cursor += lenHit.sz;
        continue;
      }
    }

    // Check monotonic sequence counter (u32, u16, u8)
    if (!foundSeq) {
      const checkSeq = (sz: 1 | 2 | 4, endian: "le" | "be"): boolean => {
        if (rem < sz) return false;
        const vals = buffers.map((b) =>
          sz === 1 ? b[cursor]!
          : sz === 2 ? (endian === "le" ? b.readUInt16LE(cursor) : b.readUInt16BE(cursor))
          : (endian === "le" ? b.readUInt32LE(cursor) : b.readUInt32BE(cursor)),
        );
        for (let i = 1; i < vals.length; i++) {
          if (vals[i]! - vals[i - 1]! !== 1) return false;
        }
        return true;
      };
      let seqHit: { sz: 1 | 2 | 4; endian: "le" | "be" } | null = null;
      for (const sz of [4, 2, 1] as const) {
        for (const endian of (sz === 1 ? ["be"] as const : ["be", "le"] as const)) {
          if (checkSeq(sz, endian)) { seqHit = { sz, endian }; break; }
        }
        if (seqHit) break;
      }
      if (seqHit) {
        foundSeq = true;
        fields.push({
          name: "seq_num",
          offset: cursor,
          size: seqHit.sz,
          kind: "sequence",
          ...(seqHit.sz > 1 ? { endian: seqHit.endian } : {}),
          kaitai_type: seqHit.sz === 1 ? "u1" : `u${seqHit.sz}${seqHit.endian}`,
          lua_field_type: seqHit.sz === 1 ? "uint8" : seqHit.sz === 2 ? "uint16" : "uint32",
          evidence: `monotonic +1 counter (${seqHit.sz}B${seqHit.sz > 1 ? ` ${seqHit.endian}` : ""})`,
        });
        cursor += seqHit.sz;
        continue;
      }
    }

    // If remaining body looks like ASCII/UTF-8 text or high-entropy payload starting here, stop header walk
    const slices = buffers.map((b) => b.subarray(cursor, b.length - bodyEndOffset));
    const printableRatio = (() => {
      let tot = 0, pr = 0;
      for (const sl of slices) for (let i = 0; i < sl.length; i++) { tot++; if (sl[i]! >= 0x20 && sl[i]! <= 0x7e) pr++; }
      return tot > 0 ? pr / tot : 0;
    })();
    if (printableRatio >= 0.85 && slices.every((sl) => sl.length >= 3)) break;
    if (foundLength && foundSeq) break;

    // Otherwise inspect single byte: constant vs low-cardinality opcode/flags
    const distinct = new Set(buffers.map((b) => b[cursor]!));
    fieldIdx++;
    if (distinct.size === 1) {
      fields.push({
        name: `const_${fieldIdx}`,
        offset: cursor,
        size: 1,
        kind: "constant",
        kaitai_type: "u1",
        lua_field_type: "uint8",
        evidence: `constant=0x${buffers[0]![cursor]!.toString(16).padStart(2, "0")}`,
      });
    } else if (distinct.size <= Math.max(2, Math.floor(buffers.length * 0.75))) {
      fields.push({
        name: `opcode_or_flags_${fieldIdx}`,
        offset: cursor,
        size: 1,
        kind: "opcode_or_flags",
        kaitai_type: "u1",
        lua_field_type: "uint8",
        evidence: `${distinct.size} distinct values: ${[...distinct].slice(0, 6).map((v) => `0x${v.toString(16)}`).join(",")}`,
      });
    } else {
      break;
    }
    cursor++;
  }

  // 4. Classify remaining variable payload region + check TLV framing
  const payloadSlices = buffers.map((b) => b.subarray(cursor, Math.max(cursor, b.length - bodyEndOffset)));
  const combinedPayload = Buffer.concat(payloadSlices);
  const tlv = detectTlvStructure(payloadSlices);
  if (combinedPayload.length > 0) {
    const ent = shannonEntropy(combinedPayload);
    let pr = 0;
    for (let i = 0; i < combinedPayload.length; i++) if (combinedPayload[i]! >= 0x20 && combinedPayload[i]! <= 0x7e) pr++;
    const prRatio = pr / combinedPayload.length;
    const pKind: InferredField["kind"] = prRatio >= 0.85 ? "utf8_text" : ent >= 7.0 ? "encrypted_payload" : "binary_payload";
    fields.push({
      name: "payload",
      offset: cursor,
      size: "variable",
      kind: pKind,
      kaitai_type: pKind === "utf8_text" ? "str" : "bytes",
      lua_field_type: pKind === "utf8_text" ? "string" : "bytes",
      evidence: `entropy=${ent} printable=${Math.round(prRatio * 100)}%${tlv.detected ? ` TLV(T=${tlv.type_bytes}B,L=${tlv.length_bytes}B,${tlv.endian})` : ""}`,
    });
  }

  if (crcTrailer) {
    fields.push({
      name: "crc32",
      offset: Math.max(0, minLen - 4),
      size: 4,
      kind: "crc32_trailer",
      endian: crcTrailer,
      kaitai_type: `u4${crcTrailer}`,
      lua_field_type: "uint32",
      evidence: `Verified IEEE CRC32 trailer (${crcTrailer}) across all ${buffers.length} samples`,
    });
  }

  const kaitaiYaml = generateKaitaiYaml(protoName, fields);
  const wiresharkLua = generateWiresharkLua(protoName, fields);

  return {
    ok: true as const,
    tool: "reaplus_protocol_infer" as const,
    summary: `Inferred '${protoName}' from ${buffers.length} sample(s) (${minLen}-${maxLen}B): ${fields.length} field(s)${foundLength ? ", length-prefixed" : ""}${foundSeq ? ", sequence-numbered" : ""}${crcTrailer ? `, CRC32(${crcTrailer})` : ""}${tlv.detected ? ", TLV" : ""}.`,
    details: {
      protocol_name: protoName,
      sample_count: buffers.length,
      min_length: minLen,
      max_length: maxLen,
      framing: {
        has_magic: magicLen >= 2,
        has_length_field: foundLength,
        has_sequence_counter: foundSeq,
        crc32_trailer: crcTrailer,
        tlv,
      },
      fields,
      kaitai_struct_ksy: kaitaiYaml,
      wireshark_lua_dissector: wiresharkLua,
    },
  };
}
