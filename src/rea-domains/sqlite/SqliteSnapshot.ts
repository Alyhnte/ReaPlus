// SQLite anlik goruntu + salt-okunur sorgu:
// Node 24 yerlesik node:sqlite (readOnly) ile tam sema (sutunlar, index, view, trigger, satir sayisi)
// cikarir; minimal/hasarli dosyalarda saf-TS B-tree sayfa yuruyucusune duser.
import { existsSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";

export const SQLITE_SNAPSHOT_TOOLS = ["reaplus_sqlite_snapshot", "reaplus_sqlite_query"] as const;

type NodeSqliteModule = {
  DatabaseSync: new (path: string, options?: { readOnly?: boolean; open?: boolean }) => {
    prepare(sql: string): { setReadBigInts?(on: boolean): void; all(...args: unknown[]): Array<Record<string, unknown>>; get(...args: unknown[]): Record<string, unknown> | undefined };
    close(): void;
  };
};

let cachedNodeSqlite: NodeSqliteModule | null | undefined;
function loadNodeSqlite(): NodeSqliteModule | null {
  if (cachedNodeSqlite !== undefined) return cachedNodeSqlite;
  try {
    const req = createRequire(import.meta.url);
    const mod = req("node:sqlite") as NodeSqliteModule;
    cachedNodeSqlite = typeof mod?.DatabaseSync === "function" ? mod : null;
  } catch {
    cachedNodeSqlite = null;
  }
  return cachedNodeSqlite;
}

const SIHIR = Buffer.from("SQLite format 3\0", "utf8");

type Engel = { ok: false; code: "capability_unsupported"; neden: string };
const engel = (neden: string): Engel => ({ ok: false, code: "capability_unsupported", neden });

function varint(b: Buffer, o: number): { v: number; n: number } | null {
  let v = 0;
  for (let i = 0; i < 8; i++) {
    if (o + i >= b.length) return null;
    const c = b[o + i] ?? 0;
    v = v * 128 + (c & 0x7f);
    if ((c & 0x80) === 0) return { v, n: i + 1 };
  }
  if (o + 8 >= b.length) return null;
  return { v: v * 256 + (b[o + 8] ?? 0), n: 9 };
}

function seriBoyut(t: number): number | null {
  if (t === 0 || t === 8 || t === 9) return 0;
  if (t === 1) return 1;
  if (t === 2) return 2;
  if (t === 3) return 3;
  if (t === 4) return 4;
  if (t === 5) return 6;
  if (t === 6 || t === 7) return 8;
  if (t === 10 || t === 11) return null;
  if (t >= 12 && t % 2 === 0) return (t - 12) / 2;
  if (t >= 13) return (t - 13) / 2;
  return null;
}

function sayfaBoyutuOku(b: Buffer): number | null {
  const ham = b.readUInt16BE(16);
  const boy = ham === 1 ? 65536 : ham;
  if (boy < 512 || boy > 65536 || (boy & (boy - 1)) !== 0) return null;
  return boy;
}

function metin(buf: Buffer, o: number, len: number, enc: number): string | null {
  if (o + len > buf.length) return null;
  const parca = buf.subarray(o, o + len);
  if (enc === 1) return parca.toString("utf8");
  // Preserve large UTF-16LE/BE cells with even byte alignment (#19764)
  const evenLen = parca.length & ~1;
  if (enc === 2) return parca.subarray(0, evenLen).toString("utf16le");
  if (enc === 3) {
    const cevrilmis = Buffer.allocUnsafe(evenLen);
    for (let i = 0; i < evenLen; i += 2) {
      cevrilmis[i] = parca[i + 1] ?? 0;
      cevrilmis[i + 1] = parca[i] ?? 0;
    }
    return cevrilmis.toString("utf16le");
  }
  return null;
}

function yerelYuk(payload: number, usable: number): number | null {
  const x = usable - 35;
  if (payload <= x) return payload;
  const m = Math.floor(((usable - 12) * 32) / 255) - 23;
  if (m < 0) return null;
  const k = m + ((payload - m) % (usable - 4));
  return k <= x ? k : m;
}

function tasmaOku(dosya: Buffer, sayfaBoyutu: number, reserved: number, ilk: number, kalan: number): Buffer | null {
  const usable = sayfaBoyutu - reserved;
  const parcalar: Buffer[] = [];
  let sayfa = ilk;
  let beklenen = kalan;
  const gorulen = new Set<number>();
  while (beklenen > 0) {
    if (sayfa === 0 || gorulen.has(sayfa)) return null;
    gorulen.add(sayfa);
    const off = (sayfa - 1) * sayfaBoyutu;
    if (off < 0 || off + sayfaBoyutu > dosya.length) return null;
    const sonraki = dosya.readUInt32BE(off);
    const govde = Math.min(beklenen, usable - 4);
    if (govde < 0) return null;
    parcalar.push(Buffer.from(dosya.subarray(off + 4, off + 4 + govde)));
    beklenen -= govde;
    sayfa = sonraki;
  }
  return Buffer.concat(parcalar);
}

function kayitCoz(payload: Buffer, enc: number): { tur: string; ad: string } | null {
  const bas = varint(payload, 0);
  if (!bas || bas.v < bas.n || bas.v > payload.length) return null;
  const tipler: number[] = [];
  let o = bas.n;
  while (o < bas.v) {
    const t = varint(payload, o);
    if (!t) return null;
    tipler.push(t.v);
    o += t.n;
  }
  if (o !== bas.v) return null;
  const alanlar: { metin: string | null }[] = [];
  for (const tip of tipler) {
    const boy = seriBoyut(tip);
    if (boy === null || o + boy > payload.length) return null;
    const metinMi = tip >= 13 && tip % 2 === 1;
    alanlar.push({ metin: metinMi ? metin(payload, o, boy, enc) : null });
    o += boy;
  }
  const tur = alanlar[0]?.metin;
  const ad = alanlar[1]?.metin;
  if (tur === null || tur === undefined || ad === null || ad === undefined) return null;
  return { tur, ad };
}

function hucreYuku(dosya: Buffer, sayfa: Buffer, hucreOf: number, usable: number, sayfaBoyutu: number, reserved: number): Buffer | null {
  const boyut = varint(sayfa, hucreOf);
  if (!boyut) return null;
  const rowid = varint(sayfa, hucreOf + boyut.n);
  if (!rowid) return null;
  const yerel = yerelYuk(boyut.v, usable);
  if (yerel === null) return null;
  const veri = hucreOf + boyut.n + rowid.n;
  if (veri + yerel > usable || veri + yerel > sayfa.length) return null;
  const govde = Buffer.from(sayfa.subarray(veri, veri + yerel));
  if (yerel === boyut.v) return govde;
  if (veri + yerel + 4 > usable || veri + yerel + 4 > sayfa.length) return null;
  const tasma = tasmaOku(dosya, sayfaBoyutu, reserved, sayfa.readUInt32BE(veri + yerel), boyut.v - yerel);
  if (!tasma) return null;
  return Buffer.concat([govde, tasma]);
}

const MAX_BTREE_DEPTH = 64;

function semaTablolari(dosya: Buffer, sayfaBoyutu: number, reserved: number, enc: number): string[] | null {
  const usable = sayfaBoyutu - reserved;
  if (usable < 480) return null;
  const tablolar: string[] = [];
  const gorulen = new Set<number>();
  const yuru = (sayfaNo: number, derinlik: number): boolean => {
    if (derinlik > MAX_BTREE_DEPTH) return false;
    if (sayfaNo <= 0 || gorulen.has(sayfaNo)) return false;
    gorulen.add(sayfaNo);
    const off = (sayfaNo - 1) * sayfaBoyutu;
    if (off < 0 || off + sayfaBoyutu > dosya.length) return false;
    const sayfa = dosya.subarray(off, off + sayfaBoyutu);
    const bas = sayfaNo === 1 ? 100 : 0;
    if (bas + 8 > usable || bas + 8 > sayfa.length) return false;
    const tur = sayfa[bas];
    if (tur !== 0x0d && tur !== 0x05) return false;
    const ic = tur === 0x05;
    const hucre = sayfa.readUInt16BE(bas + 3);
    const pointer = bas + (ic ? 12 : 8);
    if (pointer + hucre * 2 > usable || pointer + hucre * 2 > sayfa.length) return false;
    const cocuklar: number[] = [];
    for (let i = 0; i < hucre; i++) {
      const hOf = sayfa.readUInt16BE(pointer + i * 2);
      if (hOf >= usable || hOf >= sayfa.length) return false;
      if (ic) {
        if (hOf + 4 > usable || hOf + 4 > sayfa.length) return false;
        cocuklar.push(sayfa.readUInt32BE(hOf));
      } else {
        const yuk = hucreYuku(dosya, sayfa, hOf, usable, sayfaBoyutu, reserved);
        if (!yuk) return false;
        const kayit = kayitCoz(yuk, enc);
        if (kayit && kayit.tur === "table") tablolar.push(kayit.ad);
      }
    }
    if (ic) {
      cocuklar.push(sayfa.readUInt32BE(bas + 8));
      for (const c of cocuklar) if (!yuru(c, derinlik + 1)) return false;
    }
    return true;
  };
  return yuru(1, 0) ? tablolar : null;
}

export function reaplus_sqlite_snapshot(yol: string) {
  if (!yol) return engel("yol boş");
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  let bilgi;
  try { bilgi = statSync(yol); } catch { return engel(`dosya yok: ${yol}`); }
  if (!bilgi.isFile()) return engel("sqlite dosyası değil");
  const b = readFileSync(yol);
  if (b.length < 100) {
    const eslesen = b.length > 0 && b.subarray(0, Math.min(16, b.length)).equals(SIHIR.subarray(0, Math.min(16, b.length)));
    if (eslesen) return engel("SQLite dosyası kesik veya hasarlı (başlık 100 bayttan kısa)");
    return engel("SQLite sihiri yok (yabancı dosya)");
  }
  if (!b.subarray(0, 16).equals(SIHIR)) return engel("SQLite sihiri yok (yabancı dosya)");
  const sayfaBoyutu = sayfaBoyutuOku(b);
  if (!sayfaBoyutu || b.length < sayfaBoyutu) return engel("SQLite sayfa boyutu geçersiz");
  const reserved = b[20] ?? 0;
  if (reserved >= sayfaBoyutu || sayfaBoyutu - reserved < 480) return engel("SQLite ayrılmış bayt geçersiz");
  const enc = b.readUInt32BE(56);
  if (enc !== 1 && enc !== 2 && enc !== 3) return engel("SQLite metin kodlaması yok");
  const tablolar = semaTablolari(b, sayfaBoyutu, reserved, enc);
  if (!tablolar) return engel("SQLite şema sayfası çözülemedi");

  // Node 24 yerleşik node:sqlite ile derin şema (sütunlar, index, view, trigger, satır sayıları).
  let details: {
    engine: "node:sqlite" | "pure-ts-btree";
    journal_mode: string | null;
    indexes: string[];
    index_owners: Record<string, string>;
    views: string[];
    triggers: string[];
    schemas: Record<string, Array<{ name: string; type: string; pk: boolean }>>;
    row_counts: Record<string, number>;
  } = {
    engine: "pure-ts-btree",
    journal_mode: null,
    indexes: [],
    index_owners: {},
    views: [],
    triggers: [],
    schemas: {},
    row_counts: {},
  };

  const sqlite = loadNodeSqlite();
  if (sqlite) {
    let db: ReturnType<NodeSqliteModule["DatabaseSync"]["prototype"]["prepare"]> extends never ? never : InstanceType<NodeSqliteModule["DatabaseSync"]> | null = null;
    try {
      db = new sqlite.DatabaseSync(yol, { readOnly: true });
      const master = db.prepare("SELECT type, name, tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name LIMIT 500").all();
      const indexes: string[] = [];
      const indexOwners: Record<string, string> = {};
      const views: string[] = [];
      const triggers: string[] = [];
      const schemas: Record<string, Array<{ name: string; type: string; pk: boolean }>> = {};
      const rowCounts: Record<string, number> = {};
      for (const row of master) {
        const typ = String(row.type ?? "");
        const name = String(row.name ?? "");
        const tblName = String(row.tbl_name ?? "");
        if (!name) continue;
        if (typ === "index") {
          indexes.push(name);
          // Retain canonical index-owner table name (#19103)
          if (tblName) indexOwners[name] = tblName;
        }
        else if (typ === "view") views.push(name);
        else if (typ === "trigger") triggers.push(name);
      }
      for (const tbl of tablolar.slice(0, 64)) {
        const quoted = `"${tbl.replace(/"/g, '""')}"`;
        try {
          const cols = db.prepare(`PRAGMA table_info(${quoted})`).all();
          schemas[tbl] = cols.map((c) => ({
            name: String(c.name ?? ""),
            type: String(c.type ?? ""),
            pk: Number(c.pk ?? 0) > 0,
          }));
        } catch { /* ignore */ }
        try {
          const cnt = db.prepare(`SELECT COUNT(*) AS n FROM ${quoted}`).get();
          if (cnt && typeof cnt.n === "number") rowCounts[tbl] = cnt.n;
        } catch { /* ignore */ }
      }
      let journalMode: string | null = null;
      try {
        const jm = db.prepare("PRAGMA journal_mode").get();
        if (jm && typeof jm.journal_mode === "string") journalMode = jm.journal_mode;
      } catch { /* ignore */ }
      details = {
        engine: "node:sqlite",
        journal_mode: journalMode,
        indexes,
        index_owners: indexOwners,
        views,
        triggers,
        schemas,
        row_counts: rowCounts,
      };
    } catch {
      // Minimal veya hasarlı DB: saf TS B-tree sonucu korunur.
    } finally {
      if (db) { try { db.close(); } catch { /* kapalı */ } }
    }
  }

  return { ok: true as const, arac: "reaplus_sqlite_snapshot" as const, dosya: yol, sayfaBoyutu, tablolar, details };
}

const READONLY_SQL_START = /^\s*(?:SELECT|WITH|EXPLAIN|PRAGMA)\b/i;
const FORBIDDEN_SQL_TOKENS = /\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE(?!\s*\()|ATTACH|DETACH|VACUUM|REINDEX|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i;

export function reaplus_sqlite_query(yol: string, sql: string, limit = 100) {
  if (!yol) return engel("yol boş");
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  if (!sql || typeof sql !== "string" || sql.trim().length === 0) return engel("SQL sorgusu boş");
  if (sql.length > 4096) return engel("SQL sorgusu çok uzun (maks 4096 karakter)");
  // Çoklu ifade (;) ve yazma komutları kesinlikle yasaktır.
  const cleaned = sql.trim().replace(/;\s*$/, "");
  // Anahtar sözcük denetimi dize, tırnaklı ad ve yorum içeriğine bakmaz.
  const kod = cleaned.replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\]|--[^\n]*|\/\*[\s\S]*?\*\//g, " _ ");
  if (kod.includes(";")) return engel("yalnız tek SQL ifadesi desteklenir (noktalı virgül yasak)");
  if (!READONLY_SQL_START.test(cleaned) || FORBIDDEN_SQL_TOKENS.test(kod)) {
    return engel("yalnız salt-okunur SELECT / WITH / EXPLAIN / PRAGMA sorgularına izin verilir");
  }
  if (/^\s*PRAGMA\b/i.test(cleaned) && kod.includes("=")) {
    return engel("PRAGMA yazma (atama) yasaktır");
  }
  const sqlite = loadNodeSqlite();
  if (!sqlite) return engel("node:sqlite bu Node çalışma zamanında kullanılamıyor (Node 22.5+ gerekir)");
  const maxRows = Math.min(Math.max(1, Math.trunc(limit) || 100), 500);
  const MAX_BYTES = 64 * 1024;
  let db: InstanceType<NodeSqliteModule["DatabaseSync"]> | null = null;
  try {
    db = new sqlite.DatabaseSync(yol, { readOnly: true });
    const stmt = db.prepare(cleaned);
    stmt.setReadBigInts?.(true); // 2^53 üstü tamsayılar hata vermesin
    // iterate() yoksa (eski Node 22) all() ile aynı davranış.
    const rawRows: Iterable<object> = "iterate" in stmt ? (stmt as unknown as { iterate(): Iterable<object> }).iterate() : (stmt as unknown as { all(): object[] }).all();
    const rows: Array<Record<string, unknown>> = [];
    let bytes = 2;
    let truncated = false;
    let total = 0;
    for (const r of rawRows) {
      total++;
      if (truncated) continue;
      if (rows.length >= maxRows) { truncated = true; continue; }
      const safeRow: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(r)) {
        safeRow[k] = v instanceof Uint8Array ? Buffer.from(v).toString("hex") : typeof v === "bigint" ? (Number.isSafeInteger(Number(v)) ? Number(v) : v.toString()) : v;
      }
      const rowBytes = Buffer.byteLength(JSON.stringify(safeRow), "utf8") + 1;
      if (bytes + rowBytes > MAX_BYTES && rows.length > 0) { truncated = true; continue; }
      bytes += rowBytes;
      rows.push(safeRow);
    }
    return {
      ok: true as const,
      tool: "reaplus_sqlite_query" as const,
      summary: `${rows.length} satır${truncated ? " (kesik)" : ""}`,
      details: {
        row_count: rows.length,
        total_returned: total,
        truncated,
        rows,
      },
    };
  } catch (e) {
    return engel(`SQLite sorgusu başarısız: ${(e as Error).message}`);
  } finally {
    if (db) { try { db.close(); } catch { /* kapalı */ } }
  }
}

// Fast O(N) wide-table SQLite state diff using single-pass composite-key hashing (#19846)
export function reaplus_sqlite_diff(yolA: string, yolB: string, maxRowsPerTable = 2000) {
  const snapA = reaplus_sqlite_snapshot(yolA);
  if (!snapA.ok) return snapA;
  const snapB = reaplus_sqlite_snapshot(yolB);
  if (!snapB.ok) return snapB;
  const sqlite = loadNodeSqlite();
  if (!sqlite) return engel("node:sqlite bu Node çalışma zamanında kullanılamıyor");

  const tablesA = new Set(snapA.tablolar);
  const tablesB = new Set(snapB.tablolar);
  const addedTables = snapB.tablolar.filter((t) => !tablesA.has(t));
  const removedTables = snapA.tablolar.filter((t) => !tablesB.has(t));
  const commonTables = snapA.tablolar.filter((t) => tablesB.has(t));

  let dbA: InstanceType<NodeSqliteModule["DatabaseSync"]> | null = null;
  let dbB: InstanceType<NodeSqliteModule["DatabaseSync"]> | null = null;
  const tableDiffs: Array<{ table: string; added: number; removed: number; modified: number; key_columns: string[] }> = [];
  try {
    dbA = new sqlite.DatabaseSync(yolA, { readOnly: true });
    dbB = new sqlite.DatabaseSync(yolB, { readOnly: true });
    const lim = Math.min(Math.max(1, maxRowsPerTable), 10000);
    for (const tbl of commonTables.slice(0, 64)) {
      const q = `"${tbl.replace(/"/g, '""')}"`;
      const cols = snapA.details.schemas[tbl] ?? [];
      const pkCols = cols.filter((c) => c.pk).map((c) => c.name);
      const keyCols = pkCols.length > 0 ? pkCols : cols.slice(0, 2).map((c) => c.name);
      const makeKey = (row: Record<string, unknown>, idx: number) =>
        keyCols.length > 0 ? keyCols.map((k) => JSON.stringify(row[k] ?? null, (_, v) => (typeof v === "bigint" ? v.toString() : v))).join("\u001f") : String(idx);
      const serializeRow = (row: Record<string, unknown>) =>
        JSON.stringify(row, (_, v) => (v instanceof Uint8Array ? Buffer.from(v).toString("hex") : typeof v === "bigint" ? v.toString() : v));

      const tumu = (db: InstanceType<NodeSqliteModule["DatabaseSync"]>) => {
        const st = db.prepare(`SELECT * FROM ${q} LIMIT ${lim}`);
        st.setReadBigInts?.(true);
        return st.all();
      };
      const rowsA = tumu(dbA);
      const rowsB = tumu(dbB);
      const mapA = new Map<string, string>();
      for (let i = 0; i < rowsA.length; i++) mapA.set(makeKey(rowsA[i]!, i), serializeRow(rowsA[i]!));

      let added = 0, modified = 0;
      const seenB = new Set<string>();
      for (let i = 0; i < rowsB.length; i++) {
        const k = makeKey(rowsB[i]!, i);
        seenB.add(k);
        const sB = serializeRow(rowsB[i]!);
        const sA = mapA.get(k);
        if (sA === undefined) added++;
        else if (sA !== sB) modified++;
      }
      let removed = 0;
      for (const k of mapA.keys()) if (!seenB.has(k)) removed++;
      if (added > 0 || removed > 0 || modified > 0) {
        tableDiffs.push({ table: tbl, added, removed, modified, key_columns: keyCols });
      }
    }
    return {
      ok: true as const,
      tool: "reaplus_sqlite_diff" as const,
      summary: `+${addedTables.length} -${removedTables.length} tables, ${tableDiffs.length} changed table(s)`,
      details: { added_tables: addedTables, removed_tables: removedTables, changed_tables: tableDiffs },
    };
  } catch (e) {
    return engel(`SQLite diff başarısız: ${(e as Error).message}`);
  } finally {
    if (dbA) { try { dbA.close(); } catch { /* ok */ } }
    if (dbB) { try { dbB.close(); } catch { /* ok */ } }
  }
}
