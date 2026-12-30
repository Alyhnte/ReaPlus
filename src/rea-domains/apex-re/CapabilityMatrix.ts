// apex-re/CapabilityMatrix.ts — Pure-TS CAPA-Lite Behavioral Capability & MITRE ATT&CK Engine.
// Combines PE imports, ELF PT_DYNAMIC symbols, Mach-O dylds, Android AXML permissions,
// crypto constants, anti-analysis signals, and bounded strings through multi-indicator
// boolean combination rules (not naive single-string grep) at 0 extra LLM tokens.
import fs from "node:fs";
import path from "node:path";
import { reaplus_pe_imports } from "../winpe/PeReader.js";
import { machoSymbols } from "../apple/MachoSymbols.js";
import { reaplus_elf_deep, reaplus_byte_entropy } from "../binary-intel/BinaryIntel.js";
import { reaplus_crypto_constants, reaplus_anti_analysis_scan } from "../re-workbench/CoreReIntel.js";
import { reaplus_android_axml_inspect } from "../nextgen/AndroidMobileNext.js";

export const CAPABILITY_MATRIX_TOOLS = ["reaplus_capability_matrix"] as const;

export interface CapabilityMatch {
  id: string;
  name: string;
  tactic: string;
  attack_id: string;
  mbc_id?: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: "medium" | "high";
  evidence: string[];
}

interface IndicatorBag {
  apis: Set<string>;       // lowercase API / symbol names
  apisRaw: Map<string, string>; // lowercase -> original case
  textLower: string;
  cryptoAlgos: string[];
  antiCategories: Set<string>;
  antiHits: string[];
  permissions: Set<string>;
  highEntropyPacked: boolean;
  format: "pe" | "elf" | "macho" | "apk" | "script_or_blob";
}

interface RuleClause {
  any_api?: string[];
  any_substr?: string[];
  any_perm?: string[];
  any_anti?: string[];
  require_crypto?: boolean;
  require_packed?: boolean;
}

interface CapabilityRule {
  id: string;
  name: string;
  tactic: string;
  attack_id: string;
  mbc_id?: string;
  severity: "low" | "medium" | "high" | "critical";
  // ALL clauses in `all` must match (true multi-indicator logic!)
  all?: RuleClause[];
  // At least `min_match` clauses in `any_of` must match
  any_of?: RuleClause[];
  min_match?: number;
}

const CAPABILITY_RULES: readonly CapabilityRule[] = [
  // --- Defense Evasion / Injection ---
  {
    id: "process_injection_remote_thread",
    name: "Remote Process Memory Injection",
    tactic: "Defense Evasion / Privilege Escalation",
    attack_id: "T1055.001",
    mbc_id: "E1055",
    severity: "critical",
    all: [
      { any_api: ["virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory"] },
      { any_api: ["writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"] },
      { any_api: ["createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc"] },
    ],
  },
  {
    id: "process_hollowing",
    name: "Process Hollowing",
    tactic: "Defense Evasion",
    attack_id: "T1055.012",
    mbc_id: "E1055.012",
    severity: "critical",
    all: [
      { any_api: ["createprocessa", "createprocessw", "createprocessinternalw"] },
      { any_api: ["ntunmapviewofsection", "zwunmapviewofsection"] },
      { any_api: ["setthreadcontext", "ntsetcontextthread", "resumethread", "ntresumethread"] },
    ],
  },
  {
    id: "apc_injection",
    name: "Asynchronous Procedure Call (APC) Injection",
    tactic: "Defense Evasion",
    attack_id: "T1055.004",
    severity: "high",
    all: [
      { any_api: ["queueuserapc", "ntqueueapcthread"] },
      { any_api: ["openthread", "virtualallocex", "writeprocessmemory", "resumethread"] },
    ],
  },
  {
    id: "reflective_rwx_loader",
    name: "In-Memory RWX Code Allocation / Shellcode Execution",
    tactic: "Defense Evasion",
    attack_id: "T1620",
    severity: "high",
    all: [
      { any_api: ["virtualalloc", "virtualprotect", "mmap", "mprotect"] },
      { any_api: ["createthread", "enumwindows", "callwindowproca", "pthread_create", "ntprotectvirtualmemory"] },
    ],
  },
  {
    id: "amsi_etw_tampering",
    name: "AMSI / ETW Telemetry Patching Indicators",
    tactic: "Defense Evasion",
    attack_id: "T1562.001",
    mbc_id: "F0004",
    severity: "critical",
    all: [
      { any_substr: ["amsiscanbuffer", "etweventwrite", "nttraceevent"] },
      { any_api: ["virtualprotect", "ntprotectvirtualmemory", "writeprocessmemory", "getprocaddress"] },
    ],
  },
  {
    id: "anti_debug_techniques",
    name: "Anti-Debugging Checks",
    tactic: "Defense Evasion",
    attack_id: "T1622",
    mbc_id: "B0001",
    severity: "medium",
    all: [{ any_anti: ["anti-debug"] }],
  },
  {
    id: "anti_vm_sandbox",
    name: "Virtualization / Sandbox Evasion",
    tactic: "Defense Evasion",
    attack_id: "T1497.001",
    mbc_id: "B0009",
    severity: "medium",
    all: [{ any_anti: ["anti-vm"] }],
  },
  {
    id: "anti_frida_instrumentation",
    name: "Anti-Instrumentation / Anti-Frida Detection",
    tactic: "Defense Evasion",
    attack_id: "T1622",
    severity: "medium",
    all: [{ any_anti: ["anti-frida"] }],
  },
  {
    id: "packed_high_entropy",
    name: "Packed or Encrypted Payload Container",
    tactic: "Defense Evasion",
    attack_id: "T1027.002",
    mbc_id: "F0001",
    severity: "medium",
    all: [{ require_packed: true }],
  },

  // --- Execution ---
  {
    id: "dynamic_api_resolution",
    name: "Dynamic API / Symbol Resolution",
    tactic: "Execution",
    attack_id: "T1106",
    mbc_id: "B0023",
    severity: "low",
    all: [
      { any_api: ["loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "ldrloaddll", "dlopen"] },
      { any_api: ["getprocaddress", "ldrgetprocedureaddress", "dlsym"] },
    ],
  },
  {
    id: "powershell_execution",
    name: "PowerShell Command Invocation",
    tactic: "Execution",
    attack_id: "T1059.001",
    severity: "high",
    all: [
      { any_substr: ["powershell.exe", "powershell -", "-encodedcommand", "-enc ", "bypass -nop"] },
      { any_api: ["createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "winexec", "system"] },
    ],
  },
  {
    id: "shell_command_exec",
    name: "OS Command / Shell Execution",
    tactic: "Execution",
    attack_id: "T1059.003",
    severity: "medium",
    all: [
      { any_api: ["createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "winexec", "execve", "popen", "system"] },
      { any_substr: ["cmd.exe", "/bin/sh", "/bin/bash", "cmd /c"] },
    ],
  },

  // --- Credential Access ---
  {
    id: "lsass_credential_dump",
    name: "LSASS Memory / Credential Dumping",
    tactic: "Credential Access",
    attack_id: "T1003.001",
    mbc_id: "C0036",
    severity: "critical",
    all: [
      { any_substr: ["lsass.exe", "sedebugprivilege", "comsvcs.dll"] },
      { any_api: ["minidumpwritedump", "openprocess", "readprocessmemory", "adjusttokenprivileges"] },
    ],
  },
  {
    id: "browser_credential_theft",
    name: "Browser Credential / Cookie Store Access",
    tactic: "Credential Access",
    attack_id: "T1555.003",
    severity: "critical",
    all: [
      { any_substr: ["login data", "local state", "web data", "logins.json", "key4.db"] },
      { any_api: ["cryptunprotectdata", "bcryptdecrypt", "sqlite3_open", "createfilea", "createfilew"] },
    ],
  },
  {
    id: "keylogger_hook",
    name: "Keyboard Input Capture (Keylogging)",
    tactic: "Credential Access / Collection",
    attack_id: "T1056.001",
    mbc_id: "F0002",
    severity: "high",
    all: [
      { any_api: ["setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate", "getkeyboardstate"] },
      { any_api: ["getforegroundwindow", "getwindowtexta", "getwindowtextw", "tounicode", "callnexthookex"] },
    ],
  },

  // --- Persistence ---
  {
    id: "registry_run_persistence",
    name: "Windows Registry Run-Key Persistence",
    tactic: "Persistence",
    attack_id: "T1547.001",
    mbc_id: "F0012",
    severity: "high",
    all: [
      { any_api: ["regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw", "ntsetvaluekey"] },
      { any_substr: ["currentversion\\run", "currentversion\\runonce", "winlogon\\shell", "winlogon\\userinit"] },
    ],
  },
  {
    id: "windows_service_persistence",
    name: "Windows Service Installation / Modification",
    tactic: "Persistence",
    attack_id: "T1543.003",
    severity: "high",
    all: [
      { any_api: ["openscmanagera", "openscmanagerw"] },
      { any_api: ["createservicea", "createservicew", "changeserviceconfiga", "changeserviceconfigw", "startservicea", "startservicew"] },
    ],
  },
  {
    id: "scheduled_task_persistence",
    name: "Scheduled Task Creation",
    tactic: "Persistence",
    attack_id: "T1053.005",
    severity: "high",
    all: [
      { any_substr: ["schtasks", "taskscheduler", "\\microsoft\\windows\\taskscheduler"] },
      { any_api: ["createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "cocreateinstance"] },
    ],
  },
  {
    id: "linux_systemd_cron_persistence",
    name: "Linux Systemd / Cron / Init Persistence",
    tactic: "Persistence",
    attack_id: "T1543.002",
    severity: "high",
    all: [
      { any_substr: ["/etc/systemd/system", "/etc/cron", "/var/spool/cron", "/etc/rc.local", "/etc/init.d/"] },
      { any_api: ["open", "open64", "fopen", "write", "chmod", "symlink"] },
    ],
  },

  // --- Discovery ---
  {
    id: "process_discovery",
    name: "Process Enumeration",
    tactic: "Discovery",
    attack_id: "T1057",
    severity: "low",
    any_of: [
      { any_api: ["createtoolhelp32snapshot", "process32first", "process32firstw", "process32next", "enumprocesses"] },
      { any_substr: ["/proc/self/status", "/proc/net/tcp", "/proc/modules"] },
    ],
    min_match: 1,
  },
  {
    id: "system_fingerprinting",
    name: "System & Host Fingerprinting",
    tactic: "Discovery",
    attack_id: "T1082",
    severity: "low",
    all: [
      { any_api: ["getcomputernamea", "getcomputernamew", "getusernamea", "getusernamew", "uname", "sysctl"] },
      { any_api: ["getvolumeinformationa", "getvolumeinformationw", "getadaptersinfo", "getsysteminfo", "gethostbyname"] },
    ],
  },

  // --- Collection ---
  {
    id: "screen_capture",
    name: "Screen Capture",
    tactic: "Collection",
    attack_id: "T1113",
    mbc_id: "E1113",
    severity: "medium",
    all: [
      { any_api: ["getdc", "getwindowdc", "createdca", "createdcw"] },
      { any_api: ["bitblt", "stretchblt", "createcompatiblebitmap"] },
    ],
  },
  {
    id: "clipboard_capture",
    name: "Clipboard Data Collection",
    tactic: "Collection",
    attack_id: "T1115",
    severity: "medium",
    all: [
      { any_api: ["openclipboard"] },
      { any_api: ["getclipboarddata", "addclipboardformatlistener", "setclipboardviewer"] },
    ],
  },

  // --- Impact / Ransomware ---
  {
    id: "ransomware_file_encryption",
    name: "Bulk File Enumeration + Cryptographic Encryption (Ransomware Pattern)",
    tactic: "Impact",
    attack_id: "T1486",
    mbc_id: "E1486",
    severity: "critical",
    all: [
      { any_api: ["findfirstfilea", "findfirstfilew", "findnextfilea", "findnextfilew", "opendir", "readdir"] },
      { require_crypto: true },
      { any_api: ["movefileexa", "movefileexw", "writefile", "deletefilea", "deletefilew", "rename", "unlink"] },
    ],
  },
  {
    id: "inhibit_system_recovery",
    name: "Shadow Copy / System Recovery Deletion",
    tactic: "Impact",
    attack_id: "T1490",
    severity: "critical",
    all: [
      { any_substr: ["vssadmin", "delete shadows", "wmic shadowcopy", "wbadmin delete", "recoveryenabled no"] },
    ],
  },

  // --- Command & Control / Exfiltration ---
  {
    id: "http_c2_communication",
    name: "HTTP/HTTPS Network Communication",
    tactic: "Command and Control",
    attack_id: "T1071.001",
    mbc_id: "C0002",
    severity: "medium",
    any_of: [
      { any_api: ["internetopena", "internetopenw", "internetopenurla", "internetopenurlw", "httpsendrequesta", "httpsendrequestw"] },
      { any_api: ["winhttpopen", "winhttpconnect", "winhttpsendrequest", "urldownloadtofilea", "urldownloadtofilew"] },
      { any_api: ["curl_easy_perform", "curl_easy_init"] },
    ],
    min_match: 1,
  },
  {
    id: "raw_socket_c2",
    name: "Raw TCP/UDP Socket Networking",
    tactic: "Command and Control",
    attack_id: "T1095",
    mbc_id: "C0001",
    severity: "medium",
    all: [
      { any_api: ["socket", "wsasocketa", "wsasocketw"] },
      { any_api: ["connect", "wsaconnect", "bind", "listen"] },
      { any_api: ["send", "recv", "wsasend", "wsarecv", "sendto", "recvfrom"] },
    ],
  },
  {
    id: "encrypted_c2_channel",
    name: "Encrypted Network Channel (Crypto + Networking)",
    tactic: "Command and Control",
    attack_id: "T1573",
    severity: "high",
    all: [
      { require_crypto: true },
      { any_api: ["connect", "httpsendrequesta", "httpsendrequestw", "winhttpsendrequest", "ssl_write", "ssl_connect", "send", "curl_easy_perform"] },
    ],
  },

  // --- Mobile / Android Capabilities ---
  {
    id: "android_sms_surveillance",
    name: "Android SMS Interception + Network Exfiltration",
    tactic: "Collection (Mobile)",
    attack_id: "T1412",
    severity: "critical",
    all: [
      { any_perm: ["android.permission.read_sms", "android.permission.receive_sms", "android.permission.send_sms"] },
      { any_perm: ["android.permission.internet"] },
    ],
  },
  {
    id: "android_accessibility_abuse",
    name: "Android Accessibility Service Control",
    tactic: "Privilege Escalation / Collection (Mobile)",
    attack_id: "T1453",
    severity: "critical",
    all: [
      { any_perm: ["android.permission.bind_accessibility_service"] },
    ],
  },
  {
    id: "android_surveillance_media",
    name: "Android Audio/Camera Surveillance + Network",
    tactic: "Collection (Mobile)",
    attack_id: "T1429",
    severity: "high",
    all: [
      { any_perm: ["android.permission.record_audio", "android.permission.camera"] },
      { any_perm: ["android.permission.internet"] },
    ],
  },
  {
    id: "android_location_tracking",
    name: "Android Fine Location Tracking + Network",
    tactic: "Discovery / Collection (Mobile)",
    attack_id: "T1430",
    severity: "medium",
    all: [
      { any_perm: ["android.permission.access_fine_location", "android.permission.access_background_location"] },
      { any_perm: ["android.permission.internet"] },
    ],
  },
  {
    id: "android_contacts_exfil",
    name: "Android Contacts / Call Log Access + Network",
    tactic: "Collection (Mobile)",
    attack_id: "T1636.003",
    severity: "high",
    all: [
      { any_perm: ["android.permission.read_contacts", "android.permission.read_call_log"] },
      { any_perm: ["android.permission.internet"] },
    ],
  },
  {
    id: "android_dynamic_code_loading",
    name: "Android Dynamic DEX / Native Code Loading",
    tactic: "Defense Evasion (Mobile)",
    attack_id: "T1409",
    severity: "high",
    all: [
      { any_substr: ["dexclassloader", "inmemorydexclassloader", "pathclassloader"] },
      { any_substr: ["loadclass", "defineclass", "system.load"] },
    ],
  },
];

function evalClause(clause: RuleClause, bag: IndicatorBag): string[] | null {
  const matched: string[] = [];
  if (clause.any_api) {
    for (const api of clause.any_api) {
      if (bag.apis.has(api)) matched.push(`api:${bag.apisRaw.get(api) ?? api}`);
    }
    if (matched.length === 0) return null;
  }
  if (clause.any_substr) {
    const subHits: string[] = [];
    for (const s of clause.any_substr) {
      if (bag.textLower.includes(s)) subHits.push(`str:${s}`);
    }
    if (subHits.length === 0) return null;
    matched.push(...subHits);
  }
  if (clause.any_perm) {
    const pHits: string[] = [];
    for (const p of clause.any_perm) {
      if (bag.permissions.has(p)) pHits.push(`perm:${p}`);
    }
    if (pHits.length === 0) return null;
    matched.push(...pHits);
  }
  if (clause.any_anti) {
    const aHits: string[] = [];
    for (const cat of clause.any_anti) {
      if (bag.antiCategories.has(cat)) aHits.push(`anti:${cat}`);
    }
    if (aHits.length === 0) return null;
    matched.push(...aHits, ...bag.antiHits.slice(0, 3));
  }
  if (clause.require_crypto) {
    const hasCryptoApi = [
      "cryptencrypt", "cryptdecrypt", "bcryptencrypt", "bcryptdecrypt",
      "evp_encryptinit", "evp_encryptupdate", "aes_encrypt", "cryptgenkey",
    ].some((a) => bag.apis.has(a));
    if (bag.cryptoAlgos.length === 0 && !hasCryptoApi) return null;
    if (bag.cryptoAlgos.length > 0) matched.push(`crypto:${bag.cryptoAlgos.slice(0, 4).join(",")}`);
    if (hasCryptoApi) matched.push("api:crypto_encrypt_decrypt");
  }
  if (clause.require_packed) {
    if (!bag.highEntropyPacked) return null;
    matched.push("entropy:high_packed_region");
  }
  return matched;
}

function collectIndicators(targetPath: string, maxBytes: number): IndicatorBag {
  const st = fs.statSync(targetPath);
  const toRead = Math.min(st.size, maxBytes);
  const fd = fs.openSync(targetPath, "r");
  let buf: Buffer;
  try {
    buf = Buffer.allocUnsafe(toRead);
    let pos = 0;
    while (pos < toRead) {
      const n = fs.readSync(fd, buf, pos, toRead - pos, pos);
      if (n <= 0) break;
      pos += n;
    }
    if (pos < toRead) buf = buf.subarray(0, pos);
  } finally {
    fs.closeSync(fd);
  }

  const apis = new Set<string>();
  const apisRaw = new Map<string, string>();
  const addApi = (name: string) => {
    const clean = name.trim().replace(/^_+/, "");
    if (!clean || clean.length < 2) return;
    const lo = clean.toLowerCase();
    apis.add(lo);
    if (!apisRaw.has(lo)) apisRaw.set(lo, clean);
  };

  let format: IndicatorBag["format"] = "script_or_blob";
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) format = "pe";
  else if (buf.length >= 52 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) format = "elf";
  else if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) format = "apk";
  else if (buf.length >= 28 && [0xcffaedfe, 0xfeedfacf, 0xcefaedfe, 0xfeedface, 0xcafebabe, 0xbebafeca].includes(buf.readUInt32BE(0))) format = "macho";

  // 1. Format-specific real symbol/import/permission extraction
  if (format === "pe") {
    const imp = reaplus_pe_imports(targetPath, { limit: 50_000 });
    if (imp.ok && Array.isArray(imp.fonksiyonlar)) {
      for (const rawFn of imp.fonksiyonlar) {
        const bare = rawFn.includes("!") ? rawFn.split("!").pop()! : rawFn;
        addApi(bare);
      }
    }
  } else if (format === "elf") {
    const ed = reaplus_elf_deep(targetPath);
    if (ed.ok && ed.details.dynamic_symbols) {
      for (const s of ed.details.dynamic_symbols.symbols) addApi(s.name);
    }
  }

  if (format === "macho") for (const s of machoSymbols(buf)) addApi(s);

  const permissions = new Set<string>();
  if (format === "apk") {
    const axml = reaplus_android_axml_inspect(targetPath);
    if (axml.ok && axml.details.manifest && Array.isArray(axml.details.manifest.permissions)) {
      for (const p of axml.details.manifest.permissions) {
        permissions.add(p.toLowerCase());
      }
    }
  }

  // 2. Also scan ASCII & UTF-16LE tokens in buffer for dynamically referenced API names (e.g. GetProcAddress strings)
  const ascii = buf.toString("latin1");
  const utf16Sample = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString("utf16le").replace(/\0/g, "");
  const textLower = `${ascii}\n${utf16Sample}`.toLowerCase();

  // Harvest known API tokens even if resolved dynamically via GetProcAddress / dlsym
  const knownApiTokens = new Set<string>();
  for (const r of CAPABILITY_RULES) {
    for (const c of [...(r.all ?? []), ...(r.any_of ?? [])]) {
      for (const a of c.any_api ?? []) knownApiTokens.add(a);
    }
  }
  for (const tok of knownApiTokens) {
    if (tok.length >= 6 && textLower.includes(tok)) addApi(tok);
  }

  // 3. Correlate with existing RE Workbench crypto, anti-analysis & entropy engines
  const cryptoRes = reaplus_crypto_constants(targetPath, { max_bytes: maxBytes });
  const cryptoAlgos = cryptoRes.ok
    ? [...new Set(((cryptoRes.details as { algorithms?: string[] }).algorithms ?? []))]
    : [];

  const antiRes = reaplus_anti_analysis_scan(targetPath, { max_bytes: maxBytes });
  const antiCategories = new Set<string>();
  const antiHits: string[] = [];
  if (antiRes.ok && antiRes.details) {
    const d = antiRes.details as { categories?: Record<string, number>; findings?: Array<{ category?: string; indicator?: string }> };
    for (const [k, v] of Object.entries(d.categories ?? {})) {
      if (v > 0) antiCategories.add(k.toLowerCase());
    }
    for (const f of d.findings ?? []) {
      if (f.category) antiCategories.add(f.category.toLowerCase());
      if (f.indicator) antiHits.push(f.indicator);
    }
  }

  const ent = reaplus_byte_entropy(targetPath);
  const verdict = ent.ok ? (ent.details as { verdict?: string }).verdict : undefined;
  const highEntropyPacked = verdict === "packed_upx" || verdict === "likely_packed_or_encrypted";

  return { apis, apisRaw, textLower, cryptoAlgos, antiCategories, antiHits, permissions, highEntropyPacked, format };
}

export function reaplus_capability_matrix(targetPath: string, opts: { max_bytes?: number } = {}) {
  if (!targetPath || !fs.existsSync(targetPath)) {
    return { ok: false as const, code: "capability_unsupported" as const, reason: `File not found: ${targetPath}` };
  }
  const st = fs.statSync(targetPath);
  if (!st.isFile()) {
    return { ok: false as const, code: "capability_unsupported" as const, reason: `Not a regular file: ${targetPath}` };
  }

  const cap = Math.min(Math.max(65536, opts.max_bytes ?? 16 * 1024 * 1024), 32 * 1024 * 1024);
  const bag = collectIndicators(targetPath, cap);

  const capabilities: CapabilityMatch[] = [];
  for (const rule of CAPABILITY_RULES) {
    const evidence: string[] = [];
    let ok = true;

    if (rule.all && rule.all.length > 0) {
      for (const clause of rule.all) {
        const res = evalClause(clause, bag);
        if (!res) { ok = false; break; }
        evidence.push(...res);
      }
    }
    if (ok && rule.any_of && rule.any_of.length > 0) {
      let matchedCount = 0;
      const needed = rule.min_match ?? 1;
      for (const clause of rule.any_of) {
        const res = evalClause(clause, bag);
        if (res) {
          matchedCount++;
          evidence.push(...res);
        }
      }
      if (matchedCount < needed) ok = false;
    }

    if (ok && evidence.length > 0) {
      const uniq = [...new Set(evidence)].slice(0, 12);
      capabilities.push({
        id: rule.id,
        name: rule.name,
        tactic: rule.tactic,
        attack_id: rule.attack_id,
        ...(rule.mbc_id ? { mbc_id: rule.mbc_id } : {}),
        severity: rule.severity,
        confidence: uniq.length >= 3 ? "high" : "medium",
        evidence: uniq,
      });
    }
  }

  const sevRank: Record<CapabilityMatch["severity"], number> = { critical: 4, high: 3, medium: 2, low: 1 };
  capabilities.sort((a, b) => sevRank[b.severity] - sevRank[a.severity] || a.attack_id.localeCompare(b.attack_id));

  const tacticCounts: Record<string, number> = {};
  const attackIds: string[] = [];
  let behaviorScore = 0;
  const sevWeight = { critical: 30, high: 18, medium: 10, low: 4 };
  for (const c of capabilities) {
    tacticCounts[c.tactic] = (tacticCounts[c.tactic] ?? 0) + 1;
    if (!attackIds.includes(c.attack_id)) attackIds.push(c.attack_id);
    behaviorScore += sevWeight[c.severity];
  }
  behaviorScore = Math.min(100, behaviorScore);

  return {
    ok: true as const,
    tool: "reaplus_capability_matrix" as const,
    path: path.resolve(targetPath),
    summary: `${capabilities.length} behavioral capability match(es) across ${Object.keys(tacticCounts).length} ATT&CK tactic(s) [score=${behaviorScore}/100, format=${bag.format}].`,
    details: {
      format: bag.format,
      behavior_score: behaviorScore,
      capability_count: capabilities.length,
      attack_techniques: attackIds,
      tactic_counts: tacticCounts,
      capabilities,
      signals_observed: {
        apis_indexed: bag.apis.size,
        crypto_algorithms: bag.cryptoAlgos,
        anti_analysis_categories: [...bag.antiCategories],
        android_permissions: bag.permissions.size,
        likely_packed: bag.highEntropyPacked,
      },
    },
  };
}
