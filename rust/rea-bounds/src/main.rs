//! rea-bounds stdio köprüsü (JSON satırları). Harici bağımlılık YOK.
//!
//! Girdi (satır başına bir komut; yol boşluk içeremez):
//!   RVA <path> <rva_ondalık>
//!   CSTR <path> <ofset_ondalık>
//!   LIMIT <dizin_boyutu_ondalık>
//!   IMP <path>
//! Çıktı: her komut için tek JSON satırı. Bu ikili, TS çalışma zamanının
//! yerine geçmez; yalnızca tests/pe-bounds.test.mjs içindeki parity oracle'dır
//! (REA_BOUNDS_BIN ile açıkça seçilir).
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use rea_bounds::{cstr, import_descriptor_limit, import_names, parse_header, rva_to_offset};

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&json_string(s));
    }
    out.push(']');
    out
}

fn error_json(op: &str, msg: &str) -> String {
    format!("{{\"op\":{},\"error\":{}}}", json_string(op), json_string(msg))
}

fn handle(line: &str) -> String {
    let mut parca = line.splitn(2, char::is_whitespace);
    let op = parca.next().unwrap_or("").trim().to_ascii_uppercase();
    let arg = parca.next().unwrap_or("").trim();
    match op.as_str() {
        "LIMIT" => match arg.parse::<u32>() {
            Ok(v) => format!("{{\"op\":\"limit\",\"value\":{}}}", import_descriptor_limit(v)),
            Err(_) => error_json("limit", "boyut okunamadı"),
        },
        "RVA" | "CSTR" => {
            let Some((path, sayi)) = arg.rsplit_once(char::is_whitespace) else {
                return error_json(&op.to_ascii_lowercase(), "path + sayı gerekli");
            };
            let Ok(sayi) = sayi.trim().parse::<u64>() else {
                return error_json(&op.to_ascii_lowercase(), "sayı okunamadı");
            };
            let bytes = match std::fs::read(path.trim()) {
                Ok(v) => v,
                Err(e) => return error_json(&op.to_ascii_lowercase(), &e.to_string()),
            };
            if op == "RVA" {
                let off = parse_header(&bytes)
                    .map(|h| rva_to_offset(bytes.len(), &h.sections, sayi))
                    .unwrap_or(None)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-1".to_string());
                format!("{{\"op\":\"rva\",\"rva\":{}}}", off)
            } else {
                let value = cstr(&bytes, sayi).map(|v| json_string(&v)).unwrap_or_else(|| "null".to_string());
                format!("{{\"op\":\"cstr\",\"value\":{}}}", value)
            }
        }
        "IMP" => {
            let bytes = match std::fs::read(arg.trim()) {
                Ok(v) => v,
                Err(e) => return error_json("imp", &e.to_string()),
            };
            match parse_header(&bytes) {
                Some(h) => {
                    let r = import_names(&bytes, &h);
                    format!(
                        "{{\"op\":\"imp\",\"dlls\":{},\"functions\":{},\"sayi\":{}}}",
                        json_list(&r.dlls), json_list(&r.functions), r.sayi,
                    )
                }
                None => error_json("imp", "PE başlığı çözülemedi"),
            }
        }
        _ => error_json(&op, "bilinmeyen komut"),
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for satir in stdin.lock().lines() {
        let satir = satir?;
        if satir.trim().is_empty() { continue; }
        writeln!(out, "{}", handle(&satir))?;
    }
    out.flush()
}
