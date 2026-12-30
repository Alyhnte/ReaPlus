// Shared input/output shapes of the offline forensic tools.
import { closeSync, fstatSync, openSync, readSync } from "node:fs";

export const fail = (reason: string, code = "invalid_input") => ({ ok: false as const, code, reason });

/** Whole file, refusing (not truncating) anything above the cap. */
export function readEvidence(path: string, maxBytes = 64 * 1024 * 1024): Buffer {
  const fd = openSync(path, "r");
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error("not a regular file");
    if (stat.size > maxBytes) throw new Error(`file is ${stat.size} bytes, above the ${maxBytes} byte limit`);
    const buf = Buffer.alloc(stat.size);
    let got = 0;
    while (got < buf.length) {
      const n = readSync(fd, buf, got, buf.length - got, got);
      if (n <= 0) break;
      got += n;
    }
    return buf.subarray(0, got);
  } finally {
    closeSync(fd);
  }
}

/** Windows FILETIME to ISO-8601; null for zero or out of range. */
export function filetimeIso(value: bigint): string | null {
  if (value === 0n) return null;
  const ms = Number(value / 10000n - 11644473600000n);
  return ms > -2_000_000_000_000 && ms < 8.64e15 ? new Date(ms).toISOString() : null;
}
