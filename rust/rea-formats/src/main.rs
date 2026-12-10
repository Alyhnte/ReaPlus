//! rea-formats stdio Köprüsü: JSON satırları, bağımlılık YOK.
//! Girdi: DEB <path> | XAR <path> | XARTOC <path> <toc_file>
//! Çıktı: {"op":"deb"|"xar","details":{...}} ya da {"op":...,"error":"..."}
//! Bu ikili TS çalışma zamanının yerine geçmez; yalnızca parity oracle'dır.
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use rea_formats::{deb, pkg};

fn json_string(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < ' ' => { let _ = write!(o, "\\u{:04x}", c as u32); }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json_opt(v: &Option<String>) -> String {
    v.as_deref().map(json_string).unwrap_or_else(|| "null".to_string())
}

fn json_str_list(v: &Option<Vec<String>>) -> String {
    match v {
        None => "null".to_string(),
        Some(xs) => {
            let mut o = String::from("[");
            for (i, s) in xs.iter().enumerate() {
                if i > 0 { o.push(','); }
                o.push_str(&json_string(s));
            }
            o.push(']');
            o
        }
    }
}

fn deb_details(d: &deb::DebInfo) -> String {
    let mut o = String::new();
    let _ = write!(o, "{{\"magic\":{},\"members\":[", json_string(&d.magic));
    for (i, m) in d.members.iter().enumerate() {
        if i > 0 { o.push(','); }
        let _ = write!(
            o,
            "{{\"name\":{},\"size\":{},\"offset\":{},\"data_offset\":{}}}",
            json_string(&m.name), m.size, m.offset, m.data_offset,
        );
    }
    let _ = write!(
        o,
        "],\"debian_binary\":{},\"control\":{},\"data\":{},\"control_files\":{},\"note\":{}}}",
        json_opt(&d.debian_binary), json_opt(&d.control), json_opt(&d.data),
        json_str_list(&d.control_files), json_opt(&d.note),
    );
    o
}

fn pkg_details(p: &pkg::PkgInfo) -> String {
    let mut o = String::new();
    let _ = write!(
        o,
        "{{\"magic\":{},\"header_size\":{},\"version\":{},\"compressed_length\":{},\"uncompressed_length\":{},\"checksum_algorithm\":{},\"toc_offset\":{},\"toc_length\":{},\"members\":[",
        json_string(&p.magic), p.header_size, p.version, p.compressed_length,
        p.uncompressed_length, p.checksum_algorithm, p.toc_offset, p.toc_length,
    );
    for (i, m) in p.members.iter().enumerate() {
        if i > 0 { o.push(','); }
        let _ = write!(
            o,
            "{{\"name\":{},\"kind\":{},\"length\":{}}}",
            json_string(&m.name), json_opt(&m.kind),
            m.length.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string()),
        );
    }
    let _ = write!(o, "],\"toc_status\":{}}}", json_string(&p.toc_status));
    o
}

fn hata(op: &str, msg: &str) -> String {
    format!("{{\"op\":{},\"error\":{}}}", json_string(op), json_string(msg))
}

fn handle(satir: &str) -> String {
    let mut p = satir.splitn(2, char::is_whitespace);
    let op = p.next().unwrap_or("").trim().to_ascii_uppercase();
    let arg = p.next().unwrap_or("").trim();
    match op.as_str() {
        "DEB" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("deb", &e.to_string()) };
            match deb::parse_deb(&b) {
                Ok(d) => format!("{{\"op\":\"deb\",\"details\":{}}}", deb_details(&d)),
                Err(e) => hata("deb", &e),
            }
        }
        "XAR" | "XARTOC" => {
            let mut parca = arg.splitn(2, char::is_whitespace);
            let yol = parca.next().unwrap_or("");
            let toc_yolu = parca.next().map(str::trim);
            let b = match std::fs::read(yol) { Ok(v) => v, Err(e) => return hata("xar", &e.to_string()) };
            let toc = match toc_yolu {
                Some(p) => match std::fs::read(p) { Ok(v) => Some(v), Err(e) => return hata("xar", &e.to_string()) },
                None => None,
            };
            match pkg::parse_pkg(&b, toc.as_deref()) {
                Ok(info) => format!("{{\"op\":\"xar\",\"details\":{}}}", pkg_details(&info)),
                Err(e) => hata("xar", &e),
            }
        }
        _ => hata(&op, "bilinmeyen komut"),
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
