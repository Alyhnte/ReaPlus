// apex-re/ApiHashEmu.ts — API Hash Resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM)
// + Safe Isolated Pure-TS x86/x64 Decryptor & Stack-String Micro-Emulator (Zero Native Deps).
import { basOku } from "../basOku.js";
import fs from "node:fs";
import path from "node:path";
import { crc32Buffer } from "../binary-intel/BinaryIntel.js";

export const API_HASH_EMU_TOOLS = ["reaplus_api_hash_emu"] as const;

// ===========================================================================
// 1. Canonical API Hash Algorithms (ROR13, ROR13-Metasploit, ROR7, DJB2, FNV-1a, CRC32, SDBM)
// ===========================================================================

function ror32(val: number, bits: number): number {
  return ((val >>> bits) | (val << (32 - bits))) >>> 0;
}

export function hashRor13(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (ror32(h, 13) + name.charCodeAt(i)) >>> 0;
  }
  return h;
}

/** Stephen Fewer / Metasploit / CobaltStrike module+function ROR13 hash (UTF-16LE upper DLL + ASCII func + NULs). */
export function hashRor13ModFunc(dllName: string, funcName: string): number {
  let modHash = 0;
  const upperDll = `${dllName.toUpperCase()}\0`;
  for (let i = 0; i < upperDll.length; i++) {
    const ch = upperDll.charCodeAt(i);
    modHash = (ror32(modHash, 13) + (ch & 0xff)) >>> 0;
    modHash = (ror32(modHash, 13) + ((ch >>> 8) & 0xff)) >>> 0;
  }
  let fnHash = 0;
  const fnWithNul = `${funcName}\0`;
  for (let i = 0; i < fnWithNul.length; i++) {
    fnHash = (ror32(fnHash, 13) + fnWithNul.charCodeAt(i)) >>> 0;
  }
  return (modHash + fnHash) >>> 0;
}

export function hashRor7(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (ror32(h, 7) + name.charCodeAt(i)) >>> 0;
  return h;
}

export function hashDjb2(name: string): number {
  let h = 5381;
  for (let i = 0; i < name.length; i++) h = (((h << 5) + h) + name.charCodeAt(i)) >>> 0;
  return h;
}

export function hashFnv1a32(name: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) {
    h ^= name.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

export function hashSdbm(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (name.charCodeAt(i) + (h << 6) + (h << 16) - h) >>> 0;
  }
  return h;
}

export function hashCrc32(name: string): number {
  return crc32Buffer(Buffer.from(name, "ascii"));
}

const API_CATALOG: ReadonlyArray<[string, readonly string[]]> = [
  ["kernel32.dll", [
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "VirtualFree", "WriteProcessMemory", "ReadProcessMemory",
    "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx", "OpenProcess", "OpenThread", "ResumeThread", "SuspendThread",
    "GetThreadContext", "SetThreadContext", "QueueUserAPC", "CreateProcessA", "CreateProcessW", "WinExec", "ExitProcess", "ExitThread",
    "TerminateProcess", "WaitForSingleObject", "Sleep", "SleepEx", "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA", "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
    "CloseHandle", "DeleteFileA", "DeleteFileW", "MoveFileExA", "MoveFileExW", "CopyFileA", "CopyFileW", "FindFirstFileA", "FindFirstFileW",
    "FindNextFileA", "FindNextFileW", "GetTempPathA", "GetTempPathW", "GetSystemDirectoryA", "GetWindowsDirectoryA", "GetComputerNameA",
    "GetVolumeInformationA", "CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First", "GlobalAlloc", "HeapAlloc",
    "CreateNamedPipeA", "ConnectNamedPipe", "CreatePipe", "PeekNamedPipe", "DuplicateHandle", "SetHandleInformation", "FlushInstructionCache",
  ]],
  ["ntdll.dll", [
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory", "NtCreateThreadEx",
    "NtUnmapViewOfSection", "NtMapViewOfSection", "NtCreateSection", "NtOpenProcess", "NtQueryInformationProcess",
    "NtQuerySystemInformation", "NtSetInformationThread", "NtDelayExecution", "NtResumeThread", "NtQueueApcThread",
    "NtGetContextThread", "NtSetContextThread", "NtClose", "LdrLoadDll", "LdrGetProcedureAddress", "RtlMoveMemory",
    "RtlCopyMemory", "RtlZeroMemory", "RtlCreateUserThread", "EtwEventWrite", "NtTraceEvent", "ZwAllocateVirtualMemory",
    "ZwWriteVirtualMemory", "ZwProtectVirtualMemory", "ZwUnmapViewOfSection", "ZwCreateThreadEx",
  ]],
  ["wininet.dll", [
    "InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW",
    "HttpSendRequestA", "HttpSendRequestW", "InternetReadFile", "InternetOpenUrlA", "InternetOpenUrlW", "InternetSetOptionA",
    "InternetCloseHandle", "HttpQueryInfoA",
  ]],
  ["winhttp.dll", [
    "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse",
    "WinHttpReadData", "WinHttpQueryHeaders", "WinHttpSetOption", "WinHttpCloseHandle",
  ]],
  ["ws2_32.dll", [
    "WSAStartup", "WSACleanup", "WSASocketA", "WSASocketW", "WSAConnect", "socket", "connect", "bind", "listen", "accept",
    "send", "recv", "sendto", "recvfrom", "closesocket", "getaddrinfo", "gethostbyname", "inet_addr", "htons",
  ]],
  ["advapi32.dll", [
    "RegOpenKeyExA", "RegOpenKeyExW", "RegCreateKeyExA", "RegSetValueExA", "RegSetValueExW", "RegQueryValueExA", "RegCloseKey",
    "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueA", "OpenSCManagerA", "CreateServiceA", "StartServiceA",
    "CryptAcquireContextA", "CryptCreateHash", "CryptHashData", "CryptDeriveKey", "CryptEncrypt", "CryptDecrypt", "CryptGenRandom",
    "GetUserNameA", "GetUserNameW", "ImpersonateLoggedOnUser",
  ]],
  ["user32.dll", [
    "MessageBoxA", "MessageBoxW", "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW", "CallNextHookEx",
    "GetForegroundWindow", "GetWindowTextA", "GetDC", "GetClipboardData", "OpenClipboard", "EnumWindows", "ShowWindow",
  ]],
  ["shell32.dll", ["ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "SHGetFolderPathA", "CommandLineToArgvW"]],
  ["urlmon.dll", ["URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA"]],
  ["crypt32.dll", ["CryptUnprotectData", "CryptProtectData", "CryptStringToBinaryA", "CryptBinaryToStringA"]],
  ["dbghelp.dll", ["MiniDumpWriteDump"]],
  ["amsi.dll", ["AmsiScanBuffer", "AmsiInitialize", "AmsiOpenSession"]],
  ["bcrypt.dll", ["BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey", "BCryptEncrypt", "BCryptDecrypt", "BCryptCreateHash"]],
];

interface HashCatalogEntry {
  dll: string;
  api: string;
  algorithm: string;
}

let cachedHashLookup: Map<number, HashCatalogEntry[]> | null = null;
function getHashLookup(): Map<number, HashCatalogEntry[]> {
  if (cachedHashLookup) return cachedHashLookup;
  const map = new Map<number, HashCatalogEntry[]>();
  const add = (hash: number, entry: HashCatalogEntry) => {
    const u = hash >>> 0;
    if (u === 0 || u === 0xffffffff) return;
    const arr = map.get(u);
    if (!arr) map.set(u, [entry]);
    else if (!arr.some((e) => e.api === entry.api && e.algorithm === entry.algorithm)) arr.push(entry);
  };
  for (const [dll, apis] of API_CATALOG) {
    for (const api of apis) {
      add(hashRor13ModFunc(dll, api), { dll, api, algorithm: "ror13_metasploit" });
      add(hashRor13(api), { dll, api, algorithm: "ror13" });
      add(hashRor7(api), { dll, api, algorithm: "ror7" });
      add(hashDjb2(api), { dll, api, algorithm: "djb2" });
      add(hashFnv1a32(api), { dll, api, algorithm: "fnv1a_32" });
      add(hashCrc32(api), { dll, api, algorithm: "crc32" });
      add(hashSdbm(api), { dll, api, algorithm: "sdbm" });
    }
  }
  cachedHashLookup = map;
  return map;
}

export interface ApiHashHit {
  offset: string;
  hash_hex: string;
  algorithm: string;
  dll: string;
  api: string;
  context: "x86_immediate" | "data_dword";
}

// Katalog dışı adlar için aynı algoritmalarla ek tablo.
function ekAdlar(adlar: string[]): Map<number, HashCatalogEntry[]> {
  const map = new Map(getHashLookup());
  for (const api of adlar) {
    for (const [algorithm, fn] of [["ror13", hashRor13], ["ror7", hashRor7], ["djb2", hashDjb2], ["fnv1a_32", hashFnv1a32], ["crc32", hashCrc32], ["sdbm", hashSdbm]] as const) {
      const h = fn(api) >>> 0;
      map.set(h, [...(map.get(h) ?? []), { dll: "", api, algorithm }]);
    }
  }
  return map;
}

export function scanApiHashes(buf: Buffer, maxHits = 100, adlar: string[] = []): ApiHashHit[] {
  const lookup = adlar.length ? ekAdlar(adlar) : getHashLookup();
  const hits: ApiHashHit[] = [];
  const seen = new Set<string>();
  const lim = Math.min(buf.length, 4 * 1024 * 1024);

  // Pass 1: high-precision x86/x64 immediate operands (`push imm32` 0x68, `mov r32, imm32` 0xB8..0xBF, `cmp/mov/xor imm32`)
  for (let i = 0; i + 5 <= lim && hits.length < maxHits; i++) {
    const op = buf[i]!;
    const isImmOp = op === 0x68 || (op >= 0xb8 && op <= 0xbf) || op === 0x3d || op === 0x35;
    if (!isImmOp) continue;
    const val = buf.readUInt32LE(i + 1);
    const entries = lookup.get(val);
    if (!entries) continue;
    for (const e of entries) {
      const key = `${e.algorithm}:${e.api}:${val}`;
      if (seen.has(key)) continue;
      seen.add(key);
      hits.push({
        offset: `0x${(i + 1).toString(16)}`,
        hash_hex: `0x${val.toString(16).padStart(8, "0")}`,
        algorithm: e.algorithm,
        dll: e.dll,
        api: e.api,
        context: "x86_immediate",
      });
    }
  }

  // Pass 2: aligned 4-byte hash tables (e.g. `.rdata` hash arrays)
  for (let i = 0; i + 4 <= lim && hits.length < maxHits; i += 4) {
    const val = buf.readUInt32LE(i);
    const entries = lookup.get(val);
    if (!entries) continue;
    for (const e of entries) {
      const key = `${e.algorithm}:${e.api}:${val}`;
      if (seen.has(key)) continue;
      seen.add(key);
      hits.push({
        offset: `0x${i.toString(16)}`,
        hash_hex: `0x${val.toString(16).padStart(8, "0")}`,
        algorithm: e.algorithm,
        dll: e.dll,
        api: e.api,
        context: "data_dword",
      });
    }
  }

  return hits;
}

// ===========================================================================
// 2. Safe Isolated Pure-TS x86/x64 Micro-Emulator (Stack-Strings & Decryptor Loops)
// ===========================================================================

const REG_NAMES = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"] as const;

export interface MicroEmuResult {
  start_offset: string;
  instructions_executed: number;
  halt_reason: "ret" | "gas_limit" | "unsupported_opcode" | "out_of_bounds";
  recovered_strings: string[];
  registers: Record<string, string>;
  written_byte_count: number;
}

/**
 * Isolated pure-TS x86/x64 micro-emulator with strict gas limit (max 2048 insns).
 * Safely executes straight-line stack-string constructors and XOR/ADD/SUB/ROL/ROR
 * byte-decryptor loops in virtual memory without ever invoking the OS.
 */
export function emulateX86Block(codeBuf: Buffer, startOff = 0, maxSteps = 2048): MicroEmuResult {
  const MEM_SIZE = 65536;
  const CODE_BASE = 0x1000;
  const STACK_TOP = 0xe800;
  const mem = Buffer.alloc(MEM_SIZE);
  const copyLen = Math.min(codeBuf.length - startOff, 0xb000);
  if (copyLen > 0) codeBuf.subarray(startOff, startOff + copyLen).copy(mem, CODE_BASE);

  const regs = new BigUint64Array(16); // rax..rdi, r8..r15
  let rexR = 0, rexX = 0, rexB = 0;
  regs[4] = BigInt(STACK_TOP); // rsp
  regs[5] = BigInt(STACK_TOP + 0x200); // rbp

  let ip = CODE_BASE;
  let zf = false;
  let cf = false;
  let steps = 0;
  const writtenOffsets = new Set<number>();
  let haltReason: MicroEmuResult["halt_reason"] = "gas_limit";

  const mask64 = (v: bigint) => BigInt.asUintN(64, v);
  const mask32 = (v: bigint) => BigInt.asUintN(32, v);
  const inMem = (addr: number, sz: number) => addr >= 0 && addr + sz <= MEM_SIZE;
  const writeBytes = (addr: number, bytes: Buffer) => {
    if (!inMem(addr, bytes.length)) return false;
    bytes.copy(mem, addr);
    for (let k = 0; k < bytes.length; k++) writtenOffsets.add(addr + k);
    return true;
  };
  const writeU8 = (addr: number, v: number) => {
    if (!inMem(addr, 1)) return false;
    mem[addr] = v & 0xff;
    writtenOffsets.add(addr);
    return true;
  };
  const writeU32 = (addr: number, v: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v >>> 0, 0);
    return writeBytes(addr, b);
  };
  const writeU64 = (addr: number, v: bigint) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(mask64(v), 0);
    return writeBytes(addr, b);
  };

  // Decode ModRM memory address (supports [reg], [reg+disp8], [reg+disp32], [rip+disp32], SIB [rsp+disp])
  const decodeMem = (pos: number, modrm: number, insnEndAfterModrm: number): { addr: number; next: number } | null => {
    const mod = (modrm >>> 6) & 3;
    const rm = modrm & 7;
    let p = pos;
    if (mod === 0 && rm === 5) { // [rip + disp32]
      if (p + 4 > MEM_SIZE) return null;
      const disp = mem.readInt32LE(p);
      return { addr: (insnEndAfterModrm + 4 + disp) >>> 0, next: p + 4 };
    }
    let base = Number(regs[rm | rexB]!);
    if (rm === 4) { // SIB byte
      if (p >= MEM_SIZE) return null;
      const sib = mem[p++]!;
      const scale = 1 << ((sib >>> 6) & 3);
      const indexReg = ((sib >>> 3) & 7) | rexX;
      const baseReg = sib & 7;
      base = Number(regs[baseReg | rexB]!) + (indexReg !== 4 ? Number(regs[indexReg]!) * scale : 0);
      if (mod === 0 && baseReg === 5) { // tabansız: [index*scale + disp32]
        if (p + 4 > MEM_SIZE) return null;
        base += mem.readInt32LE(p) - Number(regs[5 | rexB]!);
        p += 4;
      }
    }
    if (mod === 0) return { addr: base >>> 0, next: p };
    if (mod === 1) {
      if (p >= MEM_SIZE) return null;
      const disp8 = mem.readInt8(p++);
      return { addr: (base + disp8) >>> 0, next: p };
    }
    if (mod === 2) {
      if (p + 4 > MEM_SIZE) return null;
      const disp32 = mem.readInt32LE(p);
      return { addr: (base + disp32) >>> 0, next: p + 4 };
    }
    return null;
  };

  const gasLimit = Math.min(Math.max(16, maxSteps), 4096);
  while (steps < gasLimit) {
    if (ip < CODE_BASE || ip >= CODE_BASE + copyLen) { haltReason = "out_of_bounds"; break; }
    steps++;
    let p = ip;
    let rexW = false;
    rexR = rexX = rexB = 0;
    let op = mem[p++]!;
    // Handle REX prefix 0x40..0x4F
    if (op >= 0x40 && op <= 0x4f) {
      rexW = (op & 0x08) !== 0;
      rexR = (op & 4) << 1; rexX = (op & 2) << 2; rexB = (op & 1) << 3;
      if (p >= MEM_SIZE) { haltReason = "out_of_bounds"; break; }
      op = mem[p++]!;
    }

    if (op === 0x90) { ip = p; continue; } // NOP
    if (op === 0xc3 || op === 0xcc) { haltReason = "ret"; break; } // RET / INT3

    // PUSH r64 (50..57) / POP r64 (58..5F)
    if (op >= 0x50 && op <= 0x57) {
      regs[4] = mask64(regs[4]! - 8n);
      writeU64(Number(regs[4]!), regs[(op - 0x50) | rexB]!);
      ip = p; continue;
    }
    if (op >= 0x58 && op <= 0x5f) {
      const sp = Number(regs[4]!);
      if (inMem(sp, 8)) regs[(op - 0x58) | rexB] = mem.readBigUInt64LE(sp);
      regs[4] = mask64(regs[4]! + 8n);
      ip = p; continue;
    }

    // PUSH imm32 (68) / PUSH imm8 (6A) — classic x86 shellcode stack-string construction
    if (op === 0x68) {
      if (p + 4 > MEM_SIZE) { haltReason = "out_of_bounds"; break; }
      const imm = mem.readUInt32LE(p);
      regs[4] = mask64(regs[4]! - 4n);
      writeU32(Number(regs[4]!), imm);
      ip = p + 4; continue;
    }
    if (op === 0x6a) {
      if (p + 1 > MEM_SIZE) { haltReason = "out_of_bounds"; break; }
      const imm = mem.readInt8(p) >>> 0;
      regs[4] = mask64(regs[4]! - 4n);
      writeU32(Number(regs[4]!), imm);
      ip = p + 1; continue;
    }

    // MOV r32/r64, imm32/imm64 (B8..BF)
    if (op >= 0xb8 && op <= 0xbf) {
      const r = (op - 0xb8) | rexB;
      if (rexW) {
        if (p + 8 > MEM_SIZE) { haltReason = "out_of_bounds"; break; }
        regs[r] = mem.readBigUInt64LE(p);
        ip = p + 8; continue;
      } else {
        if (p + 4 > MEM_SIZE) { haltReason = "out_of_bounds"; break; }
        regs[r] = BigInt(mem.readUInt32LE(p));
        ip = p + 4; continue;
      }
    }

    // MOV r8, imm8 (B0..B7)
    if (op >= 0xb0 && op <= 0xb7) {
      const r = (op - 0xb0) | rexB;
      const imm = mem[p++]!;
      regs[r] = (regs[r]! & ~0xffn) | BigInt(imm);
      ip = p; continue;
    }

    // MOV r/m64|32, r64|32 (0x89)
    if (op === 0x89) {
      const modrm = mem[p++]!;
      const reg = ((modrm >>> 3) & 7) | rexR;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      if (mod === 3) {
        regs[rm] = rexW ? regs[reg]! : mask32(regs[reg]!);
        ip = p; continue;
      }
      const dm = decodeMem(p, modrm, p);
      if (!dm) { haltReason = "unsupported_opcode"; break; }
      if (rexW) writeU64(dm.addr, regs[reg]!);
      else writeU32(dm.addr, Number(mask32(regs[reg]!)));
      ip = dm.next; continue;
    }

    // MOV r64|32, r/m64|32 (0x8B)
    if (op === 0x8b) {
      const modrm = mem[p++]!;
      const reg = ((modrm >>> 3) & 7) | rexR;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      if (mod === 3) {
        regs[reg] = rexW ? regs[rm]! : mask32(regs[rm]!);
        ip = p; continue;
      }
      const dm = decodeMem(p, modrm, p);
      if (!dm || !inMem(dm.addr, rexW ? 8 : 4)) { haltReason = "out_of_bounds"; break; }
      regs[reg] = rexW ? mem.readBigUInt64LE(dm.addr) : BigInt(mem.readUInt32LE(dm.addr));
      ip = dm.next; continue;
    }

    // LEA r64, [mem] (0x8D)
    if (op === 0x8d) {
      const modrm = mem[p++]!;
      const reg = ((modrm >>> 3) & 7) | rexR;
      const dm = decodeMem(p, modrm, p);
      if (!dm) { haltReason = "unsupported_opcode"; break; }
      regs[reg] = BigInt(dm.addr);
      ip = dm.next; continue;
    }

    // MOV byte [mem], imm8 (0xC6 /0)
    if (op === 0xc6) {
      const modrm = mem[p++]!;
      const dm = decodeMem(p, modrm, p + 1);
      if (!dm || dm.next >= MEM_SIZE) { haltReason = "unsupported_opcode"; break; }
      const imm = mem[dm.next]!;
      writeU8(dm.addr, imm);
      ip = dm.next + 1; continue;
    }

    // MOV dword [mem], imm32 (0xC7 /0)
    if (op === 0xc7) {
      const modrm = mem[p++]!;
      const dm = decodeMem(p, modrm, p + 4);
      if (!dm || dm.next + 4 > MEM_SIZE) { haltReason = "unsupported_opcode"; break; }
      const imm = mem.readUInt32LE(dm.next);
      writeU32(dm.addr, imm);
      ip = dm.next + 4; continue;
    }

    // Byte ALU on memory or reg: 0x80 (/0 ADD, /4 AND, /5 SUB, /6 XOR, /7 CMP) imm8
    if (op === 0x80) {
      const modrm = mem[p++]!;
      const ext = (modrm >>> 3) & 7;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      if (mod === 3) {
        const imm = mem[p++]!;
        let v = Number(regs[rm]! & 0xffn);
        if (ext === 0) v = (v + imm) & 0xff;
        else if (ext === 4) v = v & imm;
        else if (ext === 5) v = (v - imm) & 0xff;
        else if (ext === 6) v = v ^ imm;
        else if (ext === 7) { zf = ((v - imm) & 0xff) === 0; cf = v < imm; ip = p; continue; }
        regs[rm] = (regs[rm]! & ~0xffn) | BigInt(v);
        zf = v === 0;
        ip = p; continue;
      }
      const dm = decodeMem(p, modrm, p + 1);
      if (!dm || dm.next >= MEM_SIZE || !inMem(dm.addr, 1)) { haltReason = "unsupported_opcode"; break; }
      const imm = mem[dm.next]!;
      let v = mem[dm.addr]!;
      if (ext === 0) v = (v + imm) & 0xff;
      else if (ext === 4) v = v & imm;
      else if (ext === 5) v = (v - imm) & 0xff;
      else if (ext === 6) v = v ^ imm;
      else if (ext === 7) { zf = ((v - imm) & 0xff) === 0; cf = v < imm; ip = dm.next + 1; continue; }
      writeU8(dm.addr, v);
      zf = v === 0;
      ip = dm.next + 1; continue;
    }

    // XOR byte [mem], r8 (0x30) / ADD byte [mem], r8 (0x00) / SUB byte [mem], r8 (0x28)
    if (op === 0x30 || op === 0x00 || op === 0x28) {
      const modrm = mem[p++]!;
      const reg = ((modrm >>> 3) & 7) | rexR;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      const rhs = Number(regs[reg]! & 0xffn);
      if (mod === 3) {
        let v = Number(regs[rm]! & 0xffn);
        if (op === 0x30) v ^= rhs;
        else if (op === 0x00) v = (v + rhs) & 0xff;
        else v = (v - rhs) & 0xff;
        regs[rm] = (regs[rm]! & ~0xffn) | BigInt(v);
        zf = v === 0;
        ip = p; continue;
      }
      const dm = decodeMem(p, modrm, p);
      if (!dm || !inMem(dm.addr, 1)) { haltReason = "out_of_bounds"; break; }
      let v = mem[dm.addr]!;
      if (op === 0x30) v ^= rhs;
      else if (op === 0x00) v = (v + rhs) & 0xff;
      else v = (v - rhs) & 0xff;
      writeU8(dm.addr, v);
      zf = v === 0;
      ip = dm.next; continue;
    }

    // XOR r, r (0x31 / 0x33)
    if (op === 0x31 || op === 0x33) {
      const modrm = mem[p++]!;
      if (((modrm >>> 6) & 3) !== 3) { haltReason = "unsupported_opcode"; break; }
      const reg = ((modrm >>> 3) & 7) | rexR;
      const rm = (modrm & 7) | rexB;
      const dst = op === 0x31 ? rm : reg;
      const src = op === 0x31 ? reg : rm;
      const res = rexW ? mask64(regs[dst]! ^ regs[src]!) : mask32(regs[dst]! ^ regs[src]!);
      regs[dst] = res;
      zf = res === 0n;
      ip = p; continue;
    }

    // ALU r/m, imm8 (0x83: /0 ADD, /5 SUB, /6 XOR, /7 CMP)
    if (op === 0x83) {
      const modrm = mem[p++]!;
      const ext = (modrm >>> 3) & 7;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      if (mod !== 3 || p >= MEM_SIZE) { haltReason = "unsupported_opcode"; break; }
      const imm = BigInt(mem.readInt8(p++));
      const cur = rexW ? regs[rm]! : mask32(regs[rm]!);
      if (ext === 0) { const r = rexW ? mask64(cur + imm) : mask32(cur + imm); regs[rm] = r; zf = r === 0n; }
      else if (ext === 5) { const r = rexW ? mask64(cur - imm) : mask32(cur - imm); regs[rm] = r; zf = r === 0n; cf = cur < mask64(imm); }
      else if (ext === 6) { const r = rexW ? mask64(cur ^ imm) : mask32(cur ^ imm); regs[rm] = r; zf = r === 0n; }
      else if (ext === 7) { const rhs = rexW ? mask64(imm) : mask32(imm); zf = cur === rhs; cf = cur < rhs; }
      else { haltReason = "unsupported_opcode"; break; }
      ip = p; continue;
    }

    // INC / DEC r64|32 (0xFF /0 INC, /1 DEC)
    if (op === 0xff) {
      const modrm = mem[p++]!;
      const ext = (modrm >>> 3) & 7;
      const mod = (modrm >>> 6) & 3;
      const rm = (modrm & 7) | rexB;
      if (mod !== 3 || (ext !== 0 && ext !== 1)) { haltReason = "unsupported_opcode"; break; }
      const delta = ext === 0 ? 1n : -1n;
      const res = rexW ? mask64(regs[rm]! + delta) : mask32(regs[rm]! + delta);
      regs[rm] = res;
      zf = res === 0n;
      ip = p; continue;
    }

    // Byte rotate/shift [mem], imm8 (0xC0: /0 ROL, /1 ROR, /4 SHL, /5 SHR)
    if (op === 0xc0) {
      const modrm = mem[p++]!;
      const ext = (modrm >>> 3) & 7;
      const dm = decodeMem(p, modrm, p + 1);
      if (!dm || dm.next >= MEM_SIZE || !inMem(dm.addr, 1)) { haltReason = "unsupported_opcode"; break; }
      const cnt = mem[dm.next]! & 7;
      let v = mem[dm.addr]!;
      if (ext === 0) v = ((v << cnt) | (v >>> (8 - cnt))) & 0xff;
      else if (ext === 1) v = ((v >>> cnt) | (v << (8 - cnt))) & 0xff;
      else if (ext === 4) v = (v << cnt) & 0xff;
      else if (ext === 5) v = (v >>> cnt) & 0xff;
      else { haltReason = "unsupported_opcode"; break; }
      writeU8(dm.addr, v);
      ip = dm.next + 1; continue;
    }

    // Short conditional / unconditional jumps & LOOP (74 JZ, 75 JNZ, 72 JB, 73 JAE, 7C JL, EB JMP, E2 LOOP)
    if (op === 0x74 || op === 0x75 || op === 0x72 || op === 0x73 || op === 0x7c || op === 0xeb || op === 0xe2) {
      const rel = mem.readInt8(p++);
      let take = false;
      if (op === 0xeb) take = true;
      else if (op === 0x74) take = zf;
      else if (op === 0x75) take = !zf;
      else if (op === 0x72 || op === 0x7c) take = cf;
      else if (op === 0x73) take = !cf;
      else if (op === 0xe2) {
        regs[1] = mask64(regs[1]! - 1n);
        take = regs[1]! !== 0n;
      }
      ip = take ? (p + rel) >>> 0 : p;
      continue;
    }

    haltReason = "unsupported_opcode";
    break;
  }

  // Extract printable ASCII & UTF-16LE strings materialized in virtual memory
  const recovered: string[] = [];
  if (writtenOffsets.size > 0) {
    const sorted = [...writtenOffsets].sort((a, b) => a - b);
    const ranges: Array<[number, number]> = [];
    let s = sorted[0]!, e = sorted[0]! + 1;
    for (let i = 1; i < sorted.length; i++) {
      const v = sorted[i]!;
      if (v <= e + 2) e = Math.max(e, v + 1);
      else { ranges.push([s, e]); s = v; e = v + 1; }
    }
    ranges.push([s, e]);
    for (const [rs, re] of ranges) {
      const slice = mem.subarray(rs, Math.min(MEM_SIZE, re));
      let cur = "";
      for (let i = 0; i < slice.length; i++) {
        const b = slice[i]!;
        if (b >= 0x20 && b <= 0x7e) cur += String.fromCharCode(b);
        else {
          if (cur.length >= 4 && !recovered.includes(cur)) recovered.push(cur);
          cur = "";
        }
      }
      if (cur.length >= 4 && !recovered.includes(cur)) recovered.push(cur);
    }
  }

  const regOut: Record<string, string> = {};
  for (let i = 0; i < 16; i++) regOut[REG_NAMES[i]!] = `0x${regs[i]!.toString(16)}`;

  return {
    start_offset: `0x${startOff.toString(16)}`,
    instructions_executed: steps,
    halt_reason: haltReason,
    recovered_strings: recovered,
    registers: regOut,
    written_byte_count: writtenOffsets.size,
  };
}

export function reaplus_api_hash_emu(
  targetPath: string,
  opts: { mode?: "both" | "hashes" | "emulate"; offset?: number; max_steps?: number; hex_code?: string; names?: string[] } = {},
) {
  const mode = opts.mode ?? "both";
  let buf: Buffer;
  let resolvedPath = targetPath;

  if (opts.hex_code && opts.hex_code.trim()) {
    const clean = opts.hex_code.replace(/0x|\\x|[\s,]+/gi, "");
    if (clean.length < 2 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
      return { ok: false as const, code: "invalid_argument" as const, reason: "Invalid hex_code" };
    }
    buf = Buffer.from(clean, "hex");
    resolvedPath = "<inline-hex>";
  } else {
    if (!targetPath || !fs.existsSync(targetPath)) {
      return { ok: false as const, code: "capability_unsupported" as const, reason: `File not found: ${targetPath}` };
    }
    buf = basOku(targetPath, 8 * 1024 * 1024);
    resolvedPath = path.resolve(targetPath);
  }

  const hashHits = mode === "emulate" ? [] : scanApiHashes(buf, 100, opts.names);
  const emuRuns: MicroEmuResult[] = [];

  if (mode !== "hashes") {
    if (opts.offset !== undefined || opts.hex_code) {
      emuRuns.push(emulateX86Block(buf, Math.max(0, Math.trunc(opts.offset ?? 0)), opts.max_steps ?? 2048));
    } else {
      // Auto-discover stack-string / decryptor loop sites (MOVABS 48 B8..BF or MOV [rbp-disp], imm32 C7 45)
      const candidates: number[] = [];
      for (let i = 0; i + 8 <= Math.min(buf.length, 2 * 1024 * 1024) && candidates.length < 16; i++) {
        const isC745 = buf[i] === 0xc7 && buf[i + 1] === 0x45;
        const isMovAbs = buf[i] === 0x48 && buf[i + 1]! >= 0xb8 && buf[i + 1]! <= 0xbf;
        if (isC745 || isMovAbs) {
          if (candidates.length === 0 || i - candidates[candidates.length - 1]! >= 64) {
            candidates.push(i);
          }
        }
      }
      for (const off of candidates) {
        const res = emulateX86Block(buf, off, opts.max_steps ?? 512);
        if (res.recovered_strings.length > 0) emuRuns.push(res);
      }
    }
  }

  const allRecovered = [...new Set(emuRuns.flatMap((r) => r.recovered_strings))];
  return {
    ok: true as const,
    tool: "reaplus_api_hash_emu" as const,
    path: resolvedPath,
    summary: `API hash & micro-emu: ${hashHits.length} API hash hit(s), ${emuRuns.length} emulation run(s), ${allRecovered.length} recovered plaintext string(s).`,
    details: {
      mode,
      api_hash_count: hashHits.length,
      api_hashes: hashHits,
      emulation_runs: emuRuns,
      recovered_strings: allRecovered,
    },
  };
}
