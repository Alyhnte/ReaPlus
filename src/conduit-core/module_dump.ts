/**
 * Two things Scylla and ScyllaHide are used for, done through the debug engine
 * itself: dumping the main module from memory, and clearing the PEB debugger
 * flags of the debuggee.
 */
import { readFile, writeFile } from "node:fs/promises";

import { CdbError } from "./engines/cdb.js";
import type { LiveDebugEngine } from "./engines/registry.js";

const MAX_IMAGE = 256 * 1024 * 1024;
const CHUNK = 0x1000;

export interface ModuleDump {
  module: string;
  base: string;
  size: number;
  sections: number;
  unreadable_pages: number;
}

async function mainImage(engine: LiveDebugEngine, sessionId: string): Promise<{ name: string; base: string; size: number }> {
  if (engine.id === "cdb") {
    const range = await engine.moduleRange(sessionId);
    return { name: "main", base: range.start, size: range.length };
  }
  if (engine.id === "x64dbg") {
    const main = await engine.mainModule(sessionId);
    return { name: main.name, base: main.base, size: Number(main.size) };
  }
  // The first module frida lists is the program itself.
  const first = (await engine.callAgent<Array<{ name: string; base: string; size: number }>>(sessionId, "listModules", []))[0];
  if (first === undefined) {
    throw new CdbError("engine_error", "frida listed no modules");
  }
  return first;
}

/** Rewrite section headers so that file offsets equal memory offsets. */
export function unmapHeaders(image: Buffer, base: bigint): number {
  if (image.length < 0x40 || image.readUInt16LE(0) !== 0x5a4d) {
    throw new CdbError("engine_error", "the module in memory has no MZ header (it was erased or packed away)");
  }
  const pe = image.readUInt32LE(0x3c);
  if (pe + 24 > image.length || image.readUInt32LE(pe) !== 0x4550) {
    throw new CdbError("engine_error", "the module in memory has no PE header");
  }
  const count = image.readUInt16LE(pe + 6);
  const optional = pe + 24;
  const table = optional + image.readUInt16LE(pe + 20);
  if (table + count * 40 > image.length) {
    throw new CdbError("engine_error", "the section table in memory is truncated");
  }
  const alignment = image.readUInt32LE(optional + 32) || CHUNK;
  if (image.readUInt16LE(optional) === 0x20b) image.writeBigUInt64LE(base, optional + 24);
  else image.writeUInt32LE(Number(base & 0xffffffffn), optional + 28);
  image.writeUInt32LE(alignment, optional + 36);
  for (let i = 0; i < count; i += 1) {
    const row = table + i * 40;
    const virtualSize = image.readUInt32LE(row + 8);
    const address = image.readUInt32LE(row + 12);
    const rawSize = image.readUInt32LE(row + 16);
    const wanted = Math.ceil(Math.max(virtualSize, rawSize) / alignment) * alignment;
    image.writeUInt32LE(Math.max(0, Math.min(wanted, image.length - address)), row + 16);
    image.writeUInt32LE(address, row + 20);
  }
  return count;
}

async function readChunk(engine: LiveDebugEngine, sessionId: string, address: string, size: number): Promise<Buffer | null> {
  try {
    const raw =
      engine.id === "frida"
        ? await engine.callAgent<{ hex: string }>(sessionId, "readMemory", [address, size])
        : engine.id === "x64dbg"
          ? await engine.bridgeCall<{ hex: string }>(sessionId, "memory.read", { address, size })
          : null;
    return raw === null ? null : Buffer.from(raw.hex, "hex");
  } catch {
    return null;
  }
}

/** Write the main module as it is in memory now. Imports are not rebuilt. */
export async function dumpMainModule(engine: LiveDebugEngine, sessionId: string, outputPath: string): Promise<ModuleDump> {
  const main = await mainImage(engine, sessionId);
  if (!(main.size > 0) || main.size > MAX_IMAGE) {
    throw new CdbError("invalid_argument", `main module size ${main.size} is outside the dump limit of ${MAX_IMAGE} bytes`);
  }
  let image: Buffer;
  let unreadable = 0;
  if (engine.id === "cdb") {
    if (/["\r\n;]/.test(outputPath)) {
      throw new CdbError("invalid_argument", "output_path may not contain quotes, semicolons or line breaks");
    }
    const body = await engine.debuggerCommand(sessionId, `.writemem "${outputPath.replace(/\\/g, "/")}" ${main.base} L?0x${main.size.toString(16)}`);
    try {
      image = await readFile(outputPath);
    } catch {
      throw new CdbError("engine_error", "cdb did not write the dump", { excerpt: body.slice(0, 400) });
    }
    if (image.length < main.size) {
      unreadable = Math.ceil((main.size - image.length) / CHUNK);
      image = Buffer.concat([image, Buffer.alloc(main.size - image.length)]);
    }
  } else {
    image = Buffer.alloc(main.size);
    for (let offset = 0; offset < main.size; offset += CHUNK) {
      const at = `0x${(BigInt(main.base) + BigInt(offset)).toString(16)}`;
      const piece = await readChunk(engine, sessionId, at, Math.min(CHUNK, main.size - offset));
      if (piece === null) unreadable += 1;
      else piece.copy(image, offset);
    }
  }
  const sections = unmapHeaders(image, BigInt(main.base));
  await writeFile(outputPath, image);
  return { module: main.name, base: main.base, size: image.length, sections, unreadable_pages: unreadable };
}

/** Clear PEB.BeingDebugged and PEB.NtGlobalFlag (cdb) or run x64dbg's `hide`. */
export async function hideDebugger(engine: LiveDebugEngine & { id: "cdb" | "x64dbg" }, sessionId: string): Promise<string[]> {
  if (engine.id === "x64dbg") {
    await engine.bridgeCall(sessionId, "debug.hide", {});
    return ["x64dbg hide command"];
  }
  const { arch } = await engine.state(sessionId);
  const flags = arch === "x86" ? "0x68" : "0xbc";
  await engine.debuggerCommand(sessionId, "eb @$peb+2 0");
  await engine.debuggerCommand(sessionId, `ed @$peb+${flags} 0`);
  const check = await engine.debuggerCommand(sessionId, "db @$peb+2 L1");
  if (!/^\s*[0-9a-fA-F`]{8,17}\s+00\b/m.test(check)) {
    throw new CdbError("engine_error", "PEB.BeingDebugged could not be cleared", { excerpt: check.slice(0, 200) });
  }
  return ["PEB.BeingDebugged", "PEB.NtGlobalFlag"];
}
