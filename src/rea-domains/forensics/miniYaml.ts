// The YAML subset Sigma rules use: block maps and lists, flow lists, quoted and
// plain scalars, | and > blocks, multiple documents. Anything else throws.

type Line = { indent: number; text: string; raw: string; no: number };

export function parseYamlDocuments(source: string): unknown[] {
  if (source.includes("\t") && /^\t/m.test(source)) throw new Error("YAML: tabs cannot indent");
  const documents: unknown[] = [];
  for (const chunk of source.replace(/\r\n/g, "\n").split(/^---[ \t]*$/m)) {
    const lines: Line[] = chunk.split("\n").map((raw, i) => ({ indent: raw.length - raw.trimStart().length, text: stripComment(raw.trim()), raw, no: i + 1 }));
    const value = new Parser(lines).document();
    if (value !== undefined) documents.push(value);
  }
  return documents;
}

function stripComment(text: string): string {
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === "\\" && quote === '"') i++;
      else if (c === quote) quote = "";
    } else if ((c === '"' || c === "'") && (i === 0 || /[\s[{,:-]/.test(text[i - 1]!))) quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(text[i - 1]!))) return text.slice(0, i).trimEnd();
  }
  return text;
}

const KEY = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'[{][^:]*?|[^\s"'[{])\s*:(?:\s+(.*))?$/;

class Parser {
  private at = 0;
  constructor(private readonly lines: Line[]) {}

  document(): unknown {
    const first = this.peek();
    if (!first) return undefined;
    const value = this.block(first.indent);
    const rest = this.peek();
    if (rest) throw new Error(`YAML line ${rest.no}: unexpected content`);
    return value;
  }

  private peek(): Line | undefined {
    while (this.at < this.lines.length && !this.lines[this.at]!.text) this.at++;
    return this.lines[this.at];
  }

  private block(indent: number): unknown {
    const line = this.peek()!;
    if (line.text === "-" || line.text.startsWith("- ")) return this.list(indent);
    if (KEY.test(line.text)) return this.map(indent);
    this.at++;
    return scalar(line.text, line.no);
  }

  private list(indent: number): unknown[] {
    const out: unknown[] = [];
    for (let line = this.peek(); line && line.indent === indent && (line.text === "-" || line.text.startsWith("- ")); line = this.peek()) {
      const rest = line.text.slice(1).trimStart();
      if (!rest) {
        this.at++;
        const next = this.peek();
        out.push(next && next.indent > indent ? this.block(next.indent) : null);
      } else if (KEY.test(rest) || rest.startsWith("- ")) {
        // "- key: v" opens a nested block at the column of its first character.
        const inner = indent + line.text.length - rest.length;
        this.lines[this.at] = { ...line, indent: inner, text: rest };
        out.push(this.block(inner));
      } else {
        this.at++;
        out.push(this.value(rest, indent, line.no));
      }
    }
    return out;
  }

  private map(indent: number): Record<string, unknown> {
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (let line = this.peek(); line && line.indent === indent; line = this.peek()) {
      const m = KEY.exec(line.text);
      if (!m) throw new Error(`YAML line ${line.no}: expected "key: value"`);
      const key = String(scalar(m[1]!, line.no));
      if (key in out) throw new Error(`YAML line ${line.no}: duplicate key ${key}`);
      this.at++;
      if (m[2] !== undefined && m[2] !== "") out[key] = this.value(m[2], indent, line.no);
      else {
        const next = this.peek();
        const nested = next && (next.indent > indent || (next.indent === indent && /^-( |$)/.test(next.text)));
        out[key] = nested ? this.block(next.indent) : null;
      }
    }
    const after = this.peek();
    if (after && after.indent > indent) throw new Error(`YAML line ${after.no}: bad indentation`);
    return out;
  }

  private value(text: string, indent: number, no: number): unknown {
    const block = /^([|>])([+-]?)$/.exec(text);
    if (block) {
      const body: string[] = [];
      let base = -1;
      for (; this.at < this.lines.length; this.at++) {
        const l = this.lines[this.at]!;
        if (l.raw.trim() && l.indent <= indent) break;
        if (base < 0 && l.raw.trim()) base = l.indent;
        body.push(l.raw.slice(Math.max(0, base)));
      }
      const joined = body.join(block[1] === "|" ? "\n" : " ").trimEnd();
      return block[2] === "-" ? joined : `${joined}\n`;
    }
    // A plain scalar may continue on deeper-indented lines.
    if (!/^["'[{]/.test(text)) {
      let out = text;
      for (let next = this.peek(); next && next.indent > indent; next = this.peek()) {
        out += ` ${next.text}`;
        this.at++;
      }
      return scalar(out, no);
    }
    return scalar(text, no);
  }
}

function scalar(text: string, no: number): unknown {
  if (text.startsWith('"')) {
    if (!text.endsWith('"') || text.length < 2) throw new Error(`YAML line ${no}: unterminated string`);
    return text.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_, e: string) =>
      e.length > 1 ? String.fromCharCode(parseInt(e.slice(1), 16)) : ({ n: "\n", t: "\t", r: "\r", "0": "\0" } as Record<string, string>)[e] ?? e);
  }
  if (text.startsWith("'")) {
    if (!text.endsWith("'") || text.length < 2) throw new Error(`YAML line ${no}: unterminated string`);
    return text.slice(1, -1).replace(/''/g, "'");
  }
  if (text.startsWith("[")) {
    if (!text.endsWith("]")) throw new Error(`YAML line ${no}: multi-line flow lists are unsupported`);
    const items = text.slice(1, -1).match(/"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,\s][^,]*/g) ?? [];
    return items.map((i) => scalar(i.trim(), no));
  }
  if (text === "{}") return {};
  if (/^[{&*!]/.test(text) && !text.startsWith("*")) throw new Error(`YAML line ${no}: flow maps, anchors and tags are unsupported`);
  if (text === "null" || text === "~") return null;
  if (text === "true" || text === "false") return text === "true";
  if (/^-?(0|[1-9]\d*)(\.\d+)?$/.test(text)) return Number(text);
  return text;
}
