// jadx çıktısı için küçük Java ana hat ayrıştırıcısı (metot + alan bildirimleri).
// Yorum ve dizge içerikleri önce boşlukla maskelenir (satır/sütun korunur), sonra
// süslü parantez kapsamları izlenir: sınıf gövdesindeki `...;` / `... {` başlıkları
// metot ya da alandır. Gövdesiz (native/abstract/arayüz) bildirimler `;` ile biter.

export type JavaMethod = {
  name: string;
  signature: string;
  line: number;
  bodyStart: number | null; // gövdeyi açan satır (1 tabanlı)
  bodyEnd: number | null;
  body: { no: number; metin: string }[];
  className: string;
  note?: string;
};
export type JavaField = { line: number; text: string; className: string };

// Yorum, dizge ve karakter sabitlerinin içini boşluğa çevirir; uzunluk ve satırlar aynı kalır.
export function maskJava(src: string): string {
  const out = src.split("");
  const blank = (from: number, to: number) => {
    for (let i = from; i < to && i < out.length; i++) if (out[i] !== "\n" && out[i] !== "\r") out[i] = " ";
  };
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "/" && n === "/") {
      const end = src.indexOf("\n", i);
      const stop = end < 0 ? src.length : end;
      blank(i, stop);
      i = stop;
    } else if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end < 0 ? src.length : end + 2;
      blank(i, stop);
      i = stop;
    } else if (c === '"' && src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      const stop = end < 0 ? src.length : end;
      blank(i + 3, stop);
      i = stop + 3;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      blank(i + 1, j);
      i = j + 1;
    } else {
      i++;
    }
  }
  return out.join("");
}

const TYPE_DECL = /(?:^|\s)(?:class|interface|enum|record|@interface)\s+([A-Za-z_$][\w$]*)/;
const ANON_CLASS = /\bnew\s+[\w$.]+(?:\s*<[^{};]*>)?\s*\([^{}]*\)\s*$/;
const METHOD_HEADER = /^(?:(?:public|private|protected|static|final|native|synchronized|abstract|default|strictfp)\s+)*(?:<[^()]*>\s+)?(?:([\w$.]+(?:\s*<[^()]*>)?(?:\s*\[\s*\])*)\s+)?([A-Za-z_$][\w$]*)\s*\(([\s\S]*)\)(?:\s*\[\s*\])*\s*(?:throws\s+[\w$.,\s<>]+)?(?:\s+default\s+[\s\S]+)?$/;
const NOT_A_NAME = new Set(["if", "for", "while", "switch", "catch", "synchronized", "new", "return", "else", "do", "try"]);
const ANNOTATION = /@(?!interface\b)[\w$.]+(?:\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))?/g;

type Scope = { kind: "class" | "block"; name: string; paren: number };

export function outlineJava(src: string): { methods: JavaMethod[]; fields: JavaField[] } {
  const masked = maskJava(src);
  const lines = src.split("\n");
  const lineStarts: number[] = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === "\n") lineStarts.push(i + 1);
  const lineOf = (pos: number): number => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((lineStarts[mid] as number) <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };

  const methods: JavaMethod[] = [];
  const fields: JavaField[] = [];
  const stack: Scope[] = [{ kind: "block", name: "", paren: 0 }];
  const openMethods: { depth: number; method: JavaMethod; openPos: number }[] = [];
  let headerStart = 0;

  const header = (end: number): { text: string; start: number } => {
    let start = headerStart;
    while (start < end && /\s/.test(masked[start] as string)) start++;
    return { text: masked.slice(start, end).trim(), start };
  };

  // Başlık bir metot bildirimi mi? Ad + imza + ad konumu döner.
  const asMethod = (start: number, end: number, className: string): { name: string; signature: string; namePos: number } | null => {
    const noAnno = masked.slice(start, end).replace(ANNOTATION, (a) => " ".repeat(a.length));
    const text = noAnno.trim();
    const paren = text.indexOf("(");
    if (paren < 0 || text.slice(0, paren).includes("=")) return null;
    const m = METHOD_HEADER.exec(text);
    if (!m) return null;
    const returnType = m[1];
    const name = m[2] as string;
    if (NOT_A_NAME.has(name)) return null;
    // Dönüş tipi olmayan bildirim yalnız kurucudur (enum sabiti / çağrı değil).
    const simple = className.split(".").pop() ?? className;
    if (!returnType && name !== simple) return null;
    const lead = noAnno.length - noAnno.trimStart().length;
    const signature = src.slice(start + lead, end).trim().replace(/\s+/g, " ");
    return { name, signature, namePos: start + lead + Math.max(0, text.slice(0, paren).lastIndexOf(name)) };
  };

  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    const scope = stack[stack.length - 1] as Scope;
    if (c === "(") scope.paren++;
    else if (c === ")") scope.paren--;
    else if (c === ";" && scope.paren <= 0) {
      if (scope.kind === "class") {
        const h = header(i);
        const m = asMethod(h.start, i, scope.name);
        if (m) {
          methods.push({ name: m.name, signature: m.signature, line: lineOf(m.namePos), bodyStart: null, bodyEnd: null, body: [], className: scope.name, note: "gövde yok (soyut/yerel metod)" });
        } else if (h.text && !/^(?:import|package)\b/.test(h.text)) {
          const bare = h.text.replace(ANNOTATION, "").trim();
          if (/^(?:[\w$.<>\[\],?&\s]+?)\s+[\w$]+\s*(?:\[\s*\]\s*)*(?:=[\s\S]*)?$/.test(bare)) {
            fields.push({ line: lineOf(h.start), text: src.slice(h.start, i + 1).trim().replace(/\s+/g, " ").slice(0, 400), className: scope.name });
          }
        }
      }
      headerStart = i + 1;
    } else if (c === "{") {
      const h = header(i);
      const bare = h.text.replace(ANNOTATION, " ").trim();
      let next: Scope = { kind: "block", name: scope.name, paren: 0 };
      const type = TYPE_DECL.exec(bare);
      if (type && (!bare.includes("(") || /\brecord\b/.test(bare))) {
        const name = type[1] as string;
        next = { kind: "class", name: scope.name ? `${scope.name}.${name}` : name, paren: 0 };
      } else if (ANON_CLASS.test(bare)) {
        next = { kind: "class", name: `${scope.name}.$anon${lineOf(i)}`, paren: 0 };
      } else if (scope.kind === "class" && scope.paren <= 0) {
        const m = asMethod(h.start, i, scope.name);
        if (m) {
          const method: JavaMethod = { name: m.name, signature: m.signature, line: lineOf(m.namePos), bodyStart: lineOf(i), bodyEnd: null, body: [], className: scope.name };
          methods.push(method);
          openMethods.push({ depth: stack.length, method, openPos: i });
        }
      }
      stack.push(next);
      headerStart = i + 1;
    } else if (c === "}") {
      if (stack.length > 1) stack.pop();
      const open = openMethods[openMethods.length - 1];
      if (open && open.depth === stack.length) {
        openMethods.pop();
        const first = lineOf(open.openPos);
        const last = lineOf(i);
        open.method.bodyEnd = last;
        if (first === last) {
          const inner = src.slice(open.openPos + 1, i).trim();
          open.method.body = inner ? [{ no: first, metin: inner }] : [];
        } else {
          for (let n = first + 1; n < last; n++) {
            const metin = (lines[n - 1] ?? "").trim();
            if (metin) open.method.body.push({ no: n, metin });
          }
        }
      }
      headerStart = i + 1;
    }
  }
  return { methods, fields };
}
