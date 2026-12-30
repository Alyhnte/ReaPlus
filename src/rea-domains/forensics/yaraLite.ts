// Built-in YARA subset. Anything outside the subset is a YaraError: a rule that is
// not fully understood must never be reported as "no match".

export class YaraError extends Error {}

const nope = (what: string): never => {
  throw new YaraError(`unsupported by the built-in YARA-lite engine: ${what} (install yara-x/yara, pass a rule file, or simplify the rule)`);
};

type Tok = { t: "id" | "str" | "num" | "sid" | "cnt" | "off" | "len" | "re" | "hex" | "op" | "eof"; v: string; flags?: string; line: number };

const OPS = ["==", "!=", "<=", ">=", "<<", ">>", "..", "=", "<", ">", "+", "-", "*", "\\", "%", "&", "|", "^", "~", "(", ")", "[", "]", "{", "}", ":", ",", "."];

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  let line = 1;
  const push = (t: Tok["t"], v: string, flags?: string) => out.push({ t, v, line, ...(flags !== undefined ? { flags } : {}) });
  const prevIs = (...v: string[]) => out.length > 0 && v.includes(out[out.length - 1]!.v);
  while (i < src.length) {
    const c = src[i]!;
    if (c === "\n") { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (src.startsWith("//", i)) { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (src.startsWith("/*", i)) {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) throw new YaraError(`line ${line}: unterminated comment`);
      line += src.slice(i, end).split("\n").length - 1;
      i = end + 2;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"' && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      if (src[j] !== '"') throw new YaraError(`line ${line}: unterminated string`);
      push("str", src.slice(i + 1, j));
      i = j + 1;
      continue;
    }
    // "/.../" and "{...}" are literals only as a string definition's value.
    if (c === "/" && prevIs("=")) {
      let j = i + 1;
      while (j < src.length && src[j] !== "/" && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      if (src[j] !== "/") throw new YaraError(`line ${line}: unterminated regular expression`);
      const flags = /^[is]*/.exec(src.slice(j + 1))![0];
      push("re", src.slice(i + 1, j), flags);
      i = j + 1 + flags.length;
      continue;
    }
    if (c === "{" && prevIs("=")) {
      const end = src.indexOf("}", i);
      if (end < 0) throw new YaraError(`line ${line}: unterminated hex string`);
      const body = src.slice(i + 1, end);
      push("hex", body.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, " "));
      line += body.split("\n").length - 1;
      i = end + 1;
      continue;
    }
    const rest = src.slice(i, i + 256);
    let m: RegExpExecArray | null;
    if ((m = /^\$[A-Za-z0-9_]*\*?/.exec(rest))) { push("sid", m[0]); i += m[0].length; continue; }
    if (c === "#") { m = /^#[A-Za-z0-9_]*/.exec(rest)!; push("cnt", `$${m[0].slice(1)}`); i += m[0].length; continue; }
    if (c === "@") { m = /^@[A-Za-z0-9_]*/.exec(rest)!; push("off", `$${m[0].slice(1)}`); i += m[0].length; continue; }
    if (c === "!" && src[i + 1] !== "=") { m = /^![A-Za-z0-9_]*/.exec(rest)!; push("len", `$${m[0].slice(1)}`); i += m[0].length; continue; }
    if ((m = /^(0x[0-9a-fA-F]+|0o[0-7]+|\d+(KB|MB)?)/.exec(rest))) { push("num", m[0]); i += m[0].length; continue; }
    if ((m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest))) { push("id", m[0]); i += m[0].length; continue; }
    const op = OPS.find((o) => src.startsWith(o, i));
    if (!op) throw new YaraError(`line ${line}: unexpected character '${c}'`);
    push("op", op);
    i += op.length;
  }
  push("eof", "");
  return out;
}

const byte = (n: number) => `\\x${n.toString(16).padStart(2, "0")}`;
const escapeByte = (n: number) => (/[A-Za-z0-9_ ]/.test(String.fromCharCode(n)) ? String.fromCharCode(n) : byte(n));

/** Hex string body -> regular expression over latin1 text. */
function hexSource(body: string): string {
  const tokens = body.match(/\[[^\]]*\]|\(|\)|\||~?[0-9a-fA-F?]{2}|\S/g) ?? [];
  let depth = 0;
  let out = "";
  for (const t of tokens) {
    if (t === "(") { depth++; out += "(?:"; continue; }
    if (t === ")") { depth--; out += ")"; continue; }
    if (t === "|") { if (depth <= 0) throw new YaraError("hex string: '|' outside parentheses"); out += "|"; continue; }
    if (t.startsWith("[")) {
      const m = /^\[\s*(\d*)\s*(-?)\s*(\d*)\s*\]$/.exec(t);
      if (!m || (!m[1] && !m[2])) throw new YaraError(`hex string: bad jump ${t}`);
      const lo = Number(m[1] || 0);
      const hi = m[2] ? (m[3] ? Number(m[3]) : lo + 4096) : lo;
      if (hi < lo || hi > 100_000) throw new YaraError(`hex string: bad jump ${t}`);
      out += `[\\s\\S]{${lo},${hi}}?`;
      continue;
    }
    const not = t.startsWith("~");
    const pair = not ? t.slice(1) : t;
    if (!/^[0-9a-fA-F?]{2}$/.test(pair)) throw new YaraError(`hex string: unsupported token ${t}`);
    let atom: string;
    if (pair === "??") atom = "[\\s\\S]";
    else if (pair[1] === "?") {
      const hi = parseInt(pair[0]!, 16) << 4;
      atom = `[${byte(hi)}-${byte(hi | 15)}]`;
    } else if (pair[0] === "?") {
      const lo = parseInt(pair[1]!, 16);
      atom = `[${Array.from({ length: 16 }, (_, k) => byte((k << 4) | lo)).join("")}]`;
    } else atom = byte(parseInt(pair, 16));
    if (not) atom = atom.startsWith("[") ? `[^${atom.slice(1)}` : `[^${atom}]`;
    out += atom;
  }
  if (depth !== 0 || !out) throw new YaraError("hex string: unbalanced or empty");
  return out;
}

/** YARA text escapes -> bytes (UTF-8 for non-ASCII source characters). */
function textBytes(raw: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== "\\") {
      const cp = String.fromCodePoint(raw.codePointAt(i)!);
      out.push(...Buffer.from(cp, "utf8"));
      i += cp.length - 1;
      continue;
    }
    const n = raw[++i];
    if (n === "n") out.push(10);
    else if (n === "t") out.push(9);
    else if (n === "r") out.push(13);
    else if (n === "\\" || n === '"') out.push(n.charCodeAt(0));
    else if (n === "x" && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 1, i + 3))) { out.push(parseInt(raw.slice(i + 1, i + 3), 16)); i += 2; }
    else throw new YaraError(`string: bad escape \\${n ?? ""}`);
  }
  return out;
}

interface Match { offset: number; length: number }
interface Pattern { id: string; find: (hay: Haystack) => Match[] }
interface Haystack { text: string; wide: () => Array<{ align: number; text: string }> }

const MAX_HITS = 10_000;

function scan(re: RegExp, text: string, map: (index: number, length: number) => Match, out: Match[]): void {
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while (out.length < MAX_HITS && (m = re.exec(text)) !== null) {
    if (m[0].length > 0) out.push(map(m.index, m[0].length));
    re.lastIndex = m.index + 1;
  }
}

const isAlnum = (c: string | undefined) => c !== undefined && /[A-Za-z0-9]/.test(c);

function pattern(id: string, tok: Tok, mods: Set<string>): Pattern {
  const nocase = mods.has("nocase") || (tok.flags?.includes("i") ?? false);
  const flags = `g${nocase ? "i" : ""}${tok.flags?.includes("s") ? "s" : ""}`;
  const wide = mods.has("wide");
  const ascii = mods.has("ascii") || !wide;
  const sources: Array<{ re: RegExp; encoding: "ascii" | "wide" }> = [];
  try {
    if (tok.t === "hex") {
      if (mods.size > (mods.has("private") ? 1 : 0)) nope(`modifiers on hex string ${id}`);
      sources.push({ re: new RegExp(hexSource(tok.v), "g"), encoding: "ascii" });
    } else if (tok.t === "str") {
      const bytes = textBytes(tok.v);
      if (bytes.length === 0) throw new YaraError(`string ${id} is empty`);
      if (ascii) sources.push({ re: new RegExp(bytes.map(escapeByte).join(""), flags), encoding: "ascii" });
      if (wide) sources.push({ re: new RegExp(bytes.map((b) => `${escapeByte(b)}\\x00`).join(""), flags), encoding: "ascii" });
    } else {
      const re = new RegExp(tok.v, flags);
      if (ascii) sources.push({ re, encoding: "ascii" });
      if (wide) sources.push({ re, encoding: "wide" });
    }
  } catch (e) {
    if (e instanceof YaraError) throw e;
    throw new YaraError(`string ${id}: ${(e as Error).message}`);
  }
  return {
    id,
    find: (hay) => {
      const out: Match[] = [];
      for (const s of sources) {
        if (s.encoding === "ascii") scan(s.re, hay.text, (offset, length) => ({ offset, length }), out);
        else for (const w of hay.wide()) scan(s.re, w.text, (i, n) => ({ offset: w.align + 2 * i, length: 2 * n }), out);
      }
      let hits = out.sort((a, b) => a.offset - b.offset).filter((m, i, all) => i === 0 || m.offset !== all[i - 1]!.offset);
      if (mods.has("fullword")) {
        hits = hits.filter(({ offset, length }) => {
          const isWide = wide && hay.text[offset + 1] === "\0";
          const before = isWide ? (hay.text[offset - 1] === "\0" ? hay.text[offset - 2] : undefined) : hay.text[offset - 1];
          const after = hay.text[offset + length];
          return !isAlnum(before) && !isAlnum(after);
        });
      }
      return hits;
    },
  };
}

type Value = number | boolean | undefined;
interface Env { buf: Buffer; size: number; hits: Map<string, Match[]>; rules: Map<string, boolean> }
type Expr = (env: Env) => Value;

const truthy = (v: Value) => v !== undefined && v !== false && v !== 0;
const num = (v: Value): number | undefined => (v === undefined ? undefined : Number(v));

function parseCondition(toks: Tok[], pos: { i: number }, ids: string[], ruleNames: Set<string>): Expr {
  const peek = () => toks[pos.i]!;
  const next = () => toks[pos.i++]!;
  const eat = (v: string) => (peek().v === v && (peek().t === "op" || peek().t === "id") ? (pos.i++, true) : false);
  const expect = (v: string) => {
    if (!eat(v)) throw new YaraError(`line ${peek().line}: expected '${v}', found '${peek().v || "end of input"}'`);
  };
  const known = (id: string) => {
    if (!ids.includes(id)) throw new YaraError(`condition refers to undefined string ${id}`);
    return id;
  };

  const binary = (ops: Record<string, (a: number, b: number) => Value>, operand: () => Expr) => (): Expr => {
    let left = operand();
    for (;;) {
      const t = peek();
      if (t.t !== "op" || !Object.hasOwn(ops, t.v)) return left;
      pos.i++;
      const l = left, r = operand(), f = ops[t.v]!;
      left = (env) => {
        const a = num(l(env)), b = num(r(env));
        return a === undefined || b === undefined ? undefined : f(a, b);
      };
    }
  };

  const range = (): [Expr, Expr] => {
    expect("(");
    const lo = arith();
    expect("..");
    const hi = arith();
    expect(")");
    return [lo, hi];
  };
  const inRange = (hits: Match[], env: Env, [lo, hi]: [Expr, Expr]) => {
    const a = num(lo(env)), b = num(hi(env));
    return a === undefined || b === undefined ? [] : hits.filter((h) => h.offset >= a && h.offset <= b);
  };

  const stringSet = (): string[] => {
    if (eat("them")) return ids;
    expect("(");
    const out: string[] = [];
    do {
      const t = next();
      if (t.t !== "sid") return nope("'of' over anything but string identifiers");
      if (t.v.endsWith("*")) {
        const matched = ids.filter((id) => id.startsWith(t.v.slice(0, -1)));
        if (!matched.length) throw new YaraError(`no string matches ${t.v}`);
        out.push(...matched);
      } else out.push(known(t.v));
    } while (eat(","));
    expect(")");
    return out;
  };

  const quantified = (quantity: Expr | "all" | "any" | "none", percent: boolean): Expr => {
    const set = stringSet();
    const where = eat("in") ? range() : null;
    if (eat("at")) return nope("'of ... at'");
    return (env) => {
      const count = set.filter((id) => (where ? inRange(env.hits.get(id)!, env, where) : env.hits.get(id)!).length > 0).length;
      if (quantity === "all") return set.length > 0 && count === set.length;
      if (quantity === "any") return count > 0;
      if (quantity === "none") return count === 0;
      const q = num(quantity(env));
      if (q === undefined) return undefined;
      const need = percent ? Math.ceil((set.length * q) / 100) : q;
      return need === 0 ? count === 0 : count >= need;
    };
  };

  const primary = (): Expr => {
    const t = next();
    if (t.t === "num") {
      const scale = t.v.endsWith("KB") ? 1024 : t.v.endsWith("MB") ? 1024 * 1024 : 1;
      const n = t.v.startsWith("0o") ? parseInt(t.v.slice(2), 8) : Number(t.v.replace(/[KM]B$/, "")) * scale;
      return () => n;
    }
    if (t.t === "sid") {
      const id = known(t.v);
      if (eat("at")) {
        const at = arith();
        return (env) => { const a = num(at(env)); return env.hits.get(id)!.some((h) => h.offset === a); };
      }
      if (eat("in")) {
        const where = range();
        return (env) => inRange(env.hits.get(id)!, env, where).length > 0;
      }
      return (env) => env.hits.get(id)!.length > 0;
    }
    if (t.t === "cnt") {
      const id = known(t.v);
      if (eat("in")) {
        const where = range();
        return (env) => inRange(env.hits.get(id)!, env, where).length;
      }
      return (env) => env.hits.get(id)!.length;
    }
    if (t.t === "off" || t.t === "len") {
      const id = known(t.v);
      let index: Expr = () => 1;
      if (eat("[")) { index = arith(); expect("]"); }
      return (env) => {
        const i = num(index(env));
        const hit = i === undefined ? undefined : env.hits.get(id)![i - 1];
        return hit === undefined ? undefined : t.t === "off" ? hit.offset : hit.length;
      };
    }
    if (t.v === "(") {
      const inner = or();
      expect(")");
      return inner;
    }
    if (t.v === "-") { const v = unary(); return (env) => { const n = num(v(env)); return n === undefined ? undefined : -n; }; }
    if (t.v === "~") { const v = unary(); return (env) => { const n = num(v(env)); return n === undefined ? undefined : ~n; }; }
    if (t.t === "id") {
      if (t.v === "true") return () => true;
      if (t.v === "false") return () => false;
      if (t.v === "filesize") return (env) => env.size;
      if (t.v === "all" || t.v === "any" || t.v === "none") { expect("of"); return quantified(t.v, false); }
      const read = /^(u?)int(8|16|32)(be)?$/.exec(t.v);
      if (read) {
        expect("(");
        const at = arith();
        expect(")");
        const size = Number(read[2]) / 8, signed = read[1] !== "u", be = read[3] === "be";
        return (env) => {
          const a = num(at(env));
          if (a === undefined || a < 0 || a + size > env.buf.length) return undefined;
          if (size === 1) return signed ? env.buf.readInt8(a) : env.buf[a];
          return be ? (signed ? env.buf.readIntBE(a, size) : env.buf.readUIntBE(a, size)) : signed ? env.buf.readIntLE(a, size) : env.buf.readUIntLE(a, size);
        };
      }
      if (ruleNames.has(t.v)) return (env) => env.rules.get(t.v);
      return nope(`'${t.v}'${peek().v === "." ? " (module)" : ""}`);
    }
    throw new YaraError(`line ${t.line}: unexpected '${t.v || "end of input"}' in condition`);
  };

  const unary = (): Expr => {
    const value = primary();
    const percent = peek().v === "%" && toks[pos.i + 1]!.v === "of";
    if (percent) pos.i++;
    return eat("of") ? quantified(value, percent) : value;
  };
  const mul = binary({ "*": (a, b) => a * b, "\\": (a, b) => (b === 0 ? undefined : Math.trunc(a / b)), "%": (a, b) => (b === 0 ? undefined : a % b) }, unary);
  // "N% of" is a quantifier, not a modulo: unary() consumes it before mul sees '%'.
  const add = binary({ "+": (a, b) => a + b, "-": (a, b) => a - b }, mul);
  const shift = binary({ "<<": (a, b) => a * 2 ** b, ">>": (a, b) => Math.floor(a / 2 ** b) }, add);
  const band = binary({ "&": (a, b) => Number(BigInt(a) & BigInt(b)) }, shift);
  const bxor = binary({ "^": (a, b) => Number(BigInt(a) ^ BigInt(b)) }, band);
  const arith = binary({ "|": (a, b) => Number(BigInt(a) | BigInt(b)) }, bxor);
  const relational = binary({ "==": (a, b) => a === b, "!=": (a, b) => a !== b, "<": (a, b) => a < b, "<=": (a, b) => a <= b, ">": (a, b) => a > b, ">=": (a, b) => a >= b }, arith);
  const not = (): Expr => {
    if (eat("not")) {
      const v = not();
      return (env) => { const x = v(env); return x === undefined ? undefined : !truthy(x); };
    }
    return relational();
  };
  const and = (): Expr => {
    let left = not();
    while (eat("and")) { const l = left, r = not(); left = (env) => truthy(l(env)) && truthy(r(env)); }
    return left;
  };
  function or(): Expr {
    let left = and();
    while (eat("or")) { const l = left, r = and(); left = (env) => truthy(l(env)) || truthy(r(env)); }
    return left;
  }
  return or();
}

export interface YaraLiteRule { name: string; private: boolean; global: boolean; patterns: Pattern[]; condition: Expr }

const MODIFIERS = new Set(["nocase", "wide", "ascii", "fullword", "private"]);

export function parseYara(source: string): YaraLiteRule[] {
  const toks = lex(source);
  const pos = { i: 0 };
  const peek = () => toks[pos.i]!;
  const next = () => toks[pos.i++]!;
  const expect = (v: string) => {
    const t = next();
    if (t.v !== v) throw new YaraError(`line ${t.line}: expected '${v}', found '${t.v || "end of input"}'`);
  };
  const rules: YaraLiteRule[] = [];
  const names = new Set<string>();
  while (peek().t !== "eof") {
    if (peek().v === "import") { pos.i += 2; continue; } // module use is rejected where it happens
    if (peek().v === "include") nope("include");
    let priv = false, glob = false;
    while (peek().v === "private" || peek().v === "global") (next().v === "private" ? (priv = true) : (glob = true));
    expect("rule");
    const name = next();
    if (name.t !== "id") throw new YaraError(`line ${name.line}: rule name expected`);
    if (peek().v === ":") { next(); while (peek().t === "id") next(); }
    expect("{");
    if (peek().v === "meta") {
      next();
      expect(":");
      while (peek().t === "id" && toks[pos.i + 1]!.v === "=") {
        pos.i += 2;
        if (peek().v === "-") next();
        next();
      }
    }
    const patterns: Pattern[] = [];
    if (peek().v === "strings") {
      next();
      expect(":");
      while (peek().t === "sid") {
        const id = next().v;
        expect("=");
        const value = next();
        if (value.t !== "str" && value.t !== "re" && value.t !== "hex") throw new YaraError(`line ${value.line}: bad value for ${id}`);
        const mods = new Set<string>();
        while (peek().t === "id" && peek().v !== "condition") {
          const mod = next().v;
          if (!MODIFIERS.has(mod)) nope(`string modifier '${mod}'`);
          mods.add(mod);
        }
        patterns.push(pattern(id === "$" ? `$_${patterns.length}` : id, value, mods));
      }
    }
    expect("condition");
    expect(":");
    const condition = parseCondition(toks, pos, patterns.map((p) => p.id), names);
    expect("}");
    names.add(name.v);
    rules.push({ name: name.v, private: priv, global: glob, patterns, condition });
  }
  if (rules.length === 0) throw new YaraError("no rule found");
  return rules;
}

export function scanYara(rules: YaraLiteRule[], buf: Buffer, size = buf.length): Array<{ rule: string; strings: Record<string, number[]> }> {
  const text = buf.toString("latin1");
  let wideViews: Array<{ align: number; text: string }> | undefined;
  const hay: Haystack = {
    text,
    wide: () =>
      (wideViews ??= [0, 1].map((align) => {
        const chars = new Array<string>(Math.max(0, (text.length - align) >> 1));
        // U+0100 never occurs in latin1 text, so it breaks a match at non-UTF-16 pairs.
        for (let i = 0; i < chars.length; i++) chars[i] = text[align + 2 * i + 1] === "\0" ? text[align + 2 * i]! : "\u0100";
        return { align, text: chars.join("") };
      })),
  };
  const env: Env = { buf, size, hits: new Map(), rules: new Map() };
  const matched: Array<{ rule: YaraLiteRule; strings: Record<string, number[]> }> = [];
  let globalsHold = true;
  for (const rule of rules) {
    env.hits = new Map(rule.patterns.map((p) => [p.id, p.find(hay)]));
    const ok = truthy(rule.condition(env));
    env.rules.set(rule.name, ok);
    if (!ok && rule.global) globalsHold = false;
    if (ok && !rule.private) {
      const strings = Object.fromEntries([...env.hits].filter(([, h]) => h.length).map(([id, h]) => [id, h.slice(0, 32).map((m) => m.offset)]));
      matched.push({ rule, strings });
    }
  }
  return globalsHold ? matched.map((m) => ({ rule: m.rule.name, strings: m.strings })) : [];
}
