//! rea-formats stdio Köprüsü: JSON satırları, bağımlılık YOK.
//! Girdi: DEB <path> | XAR <path> | XARTOC <path> <toc_file>
//! Çıktı: {"op":"deb"|"xar","details":{...}} ya da {"op":...,"error":"..."}
//! Bu ikili TS çalışma zamanının yerine geçmez; yalnızca parity oracle'dır.
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use rea_formats::{deb, fwimage, headers, oci, pcap, pkg, uefi, vsix};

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

fn vsix_details(v: &vsix::VsixInfo) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "{{\"identity\":{{\"id\":{},\"version\":{},\"publisher\":{}}},\"entries\":[",
        json_opt(&v.identity_id), json_opt(&v.identity_version), json_opt(&v.identity_publisher),
    );
    for (i, e) in v.entries.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&json_string(e));
    }
    s.push_str("],\"native_members\":[");
    for (i, e) in v.native_members.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&json_string(e));
    }
    s.push_str("]}");
    s
}

fn oci_details(o: &oci::OciInfo) -> String {
    let mut s = String::new();
    let _ = write!(s, "{{\"layout_version\":{},\"manifests\":[", json_opt(&o.layout_version));
    for (i, m) in o.manifests.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(
            s,
            "{{\"media_type\":{},\"digest\":{},\"size\":{},\"verified\":{}}}",
            json_opt(&m.media_type),
            json_string(&m.digest),
            m.size.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string()),
            m.verified,
        );
    }
    s.push_str("]}");
    s
}

fn uefi_details(u: &uefi::UefiInfo) -> String {
    let mut s = String::new();
    s.push_str("{\"volumes\":[");
    for (i, v) in u.volumes.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(s, "{{\"signature\":\"_FVH\",\"offset\":{},\"header_length\":{},\"fv_length\":{}}}", v.offset, v.header_length, v.fv_length);
    }
    s.push_str("],\"files\":[");
    for (i, f) in u.files.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(s, "{{\"name\":{},\"type\":{},\"size\":{},\"offset\":{}}}", json_string(&f.name), f.file_type, f.size, f.offset);
    }
    s.push_str("]}");
    s
}

fn nvram_details(n: &uefi::NvramInfo) -> String {
    let mut s = String::new();
    let _ = write!(s, "{{\"signature\":\"VARS\",\"size\":{},\"format\":{},\"state\":{},\"variables\":[", n.size, n.format, n.state);
    for (i, v) in n.variables.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(s, "{{\"name\":{},\"data_size\":{},\"attributes\":{}}}", json_string(&v.name), v.data_size, v.attributes);
    }
    let _ = write!(s, "],\"truncated\":{}}}", n.truncated);
    s
}

fn opt_num(v: &Option<u32>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "null".to_string())
}

fn gpu_details(g: &headers::GpuInfo) -> String {
    format!(
        "{{\"format\":{},\"width\":{},\"height\":{},\"version\":{},\"declared_length\":{},\"header_size\":{}}}",
        json_string(&g.format), opt_num(&g.width), opt_num(&g.height),
        opt_num(&g.version), opt_num(&g.declared_length), opt_num(&g.header_size),
    )
}

fn beam_details(bm: &headers::BeamInfo) -> String {
    let mut s = String::new();
    let _ = write!(s, "{{\"form_size\":{},\"chunks\":[", bm.form_size);
    for (i, c) in bm.chunks.iter().enumerate() {
        if i > 0 { s.push(','); }
        let _ = write!(s, "{{\"id\":{},\"size\":{}}}", json_string(&c.id), c.size);
    }
    let _ = write!(s, "],\"truncated\":{}}}", bm.truncated);
    s
}

fn pyc_details(p: &headers::PycInfo) -> String {
    format!(
        "{{\"magic\":{},\"flags\":{},\"timestamp\":{},\"hash_hex\":{},\"version_hint\":{}}}",
        p.magic, p.flags, opt_num(&p.timestamp),
        json_opt(&p.hash_hex), json_opt(&p.version_hint),
    )
}

fn opt_sayi<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "null".to_string())
}

fn pcap_details(p: &pcap::PcapInfo) -> String {
    let magic = if p.header.nanoseconds { "a1b23c4d" } else { "a1b2c3d4" };
    let mut o = format!(
        "{{\"header\":{{\"magic\":{},\"endian\":{},\"nanoseconds\":{},\"version_major\":{},\"version_minor\":{},\"snaplen\":{},\"linktype\":{}}},\"packets\":[",
        json_string(magic), json_string(&p.header.endian), p.header.nanoseconds,
        p.header.version_major, p.header.version_minor, p.header.snaplen, p.header.linktype,
    );
    for (i, q) in p.packets.iter().enumerate() {
        if i > 0 { o.push(','); }
        let _ = write!(
            o,
            "{{\"index\":{},\"ts_sec\":{},\"ts_frac\":{},\"caplen\":{},\"origlen\":{},\"offset\":{},\"family\":{},\"src_ip\":{},\"dst_ip\":{},\"protocol\":{},\"src_port\":{},\"dst_port\":{},\"seq\":{},\"bytes_limited\":{}}}",
            q.index, q.ts_sec, q.ts_frac, q.caplen, q.origlen, q.offset,
            json_opt(&q.family), json_opt(&q.src_ip), json_opt(&q.dst_ip),
            opt_sayi(q.protocol), opt_sayi(q.src_port), opt_sayi(q.dst_port), opt_sayi(q.seq), q.bytes_limited,
        );
    }
    let _ = write!(
        o,
        "],\"total_packets\":{},\"total_bytes\":{},\"truncated\":{{\"packets\":{},\"bytes\":{},\"scan\":{}}}}}",
        p.total_packets, p.total_bytes, p.truncated.packets, p.truncated.bytes, p.truncated.scan,
    );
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
        "PCAP" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("pcap", &e.to_string()) };
            match pcap::parse_pcap(&b, pcap::PcapLimits::default()) {
                Ok(info) => format!("{{\"op\":\"pcap\",\"details\":{}}}", pcap_details(&info)),
                Err(e) => hata("pcap", &e),
            }
        }
        "VSIX" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("vsix", &e.to_string()) };
            match vsix::parse_vsix(&b) {
                Ok(v) => format!("{{\"op\":\"vsix\",\"details\":{}}}", vsix_details(&v)),
                Err(e) => hata("vsix", &e),
            }
        }
        "OCI" => {
            match oci::parse_oci_dir(std::path::Path::new(arg)) {
                Ok(o) => format!("{{\"op\":\"oci\",\"details\":{}}}", oci_details(&o)),
                Err(e) => hata("oci", &e),
            }
        }
        "UEFI" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("uefi", &e.to_string()) };
            match uefi::parse_uefi(&b) {
                Ok(u) => format!("{{\"op\":\"uefi\",\"details\":{}}}", uefi_details(&u)),
                Err(e) => hata("uefi", &e),
            }
        }
        "NVAR" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("nvar", &e.to_string()) };
            match uefi::parse_vars(&b) {
                Ok(n) => format!("{{\"op\":\"nvar\",\"details\":{}}}", nvram_details(&n)),
                Err(e) => hata("nvar", &e),
            }
        }
        "GPU" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("gpu", &e.to_string()) };
            match headers::parse_gpu(&b) {
                Ok(g) => format!("{{\"op\":\"gpu\",\"details\":{}}}", gpu_details(&g)),
                Err(e) => hata("gpu", &e),
            }
        }
        "BEAM" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("beam", &e.to_string()) };
            match headers::parse_beam(&b) {
                Ok(v) => format!("{{\"op\":\"beam\",\"details\":{}}}", beam_details(&v)),
                Err(e) => hata("beam", &e),
            }
        }
        "PYC" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("pyc", &e.to_string()) };
            match headers::parse_pyc(&b) {
                Ok(p) => format!("{{\"op\":\"pyc\",\"details\":{}}}", pyc_details(&p)),
                Err(e) => hata("pyc", &e),
            }
        }
        "V8" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("v8", &e.to_string()) };
            if b.len() < 8 {
                hata("v8", "dosya cok kisa")
            } else {
                format!("{{\"op\":\"v8\",\"details\":{{\"size\":{},\"magic_hex\":{},\"recognized\":false,\"coverage\":\"unknown\"}}}}", b.len(), json_string(&headers::v8_magic_hex(&b)))
            }
        }
        "ROM" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("rom", &e.to_string()) };
            match fwimage::parse_rom(&b) {
                Ok(r) => {
                    let mut s = String::new();
                    let _ = write!(s, "{{\"format\":{},\"values\":{{", json_string(&r.format));
                    for (i, (k, v)) in r.values.iter().enumerate() {
                        if i > 0 { s.push(','); }
                        let _ = write!(s, "{}:{}", json_string(k), json_string(v));
                    }
                    s.push_str("}}");
                    format!("{{\"op\":\"rom\",\"details\":{}}}", s)
                }
                Err(e) => hata("rom", &e),
            }
        }
        "AUDIT" => {
            let text = match std::fs::read(arg) { Ok(v) => String::from_utf8_lossy(&v).to_string(), Err(e) => return hata("audit", &e.to_string()) };
            match fwimage::parse_audit(&text) {
                Ok(a) => {
                    let mut s = String::new();
                    let _ = write!(s, "{{\"record_count\":{},\"types\":[", a.record_count);
                    for (i, t) in a.types.iter().enumerate() {
                        if i > 0 { s.push(','); }
                        s.push_str(&json_string(t));
                    }
                    let _ = write!(s, "],\"first_timestamp\":{},\"last_timestamp\":{},\"coverage\":\"auditd-text\"}}",
                        a.first_timestamp.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
                        a.last_timestamp.map(|v| v.to_string()).unwrap_or_else(|| "null".into()));
                    format!("{{\"op\":\"audit\",\"details\":{}}}", s)
                }
                Err(e) => hata("audit", &e),
            }
        }
        "DTB" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("dtb", &e.to_string()) };
            match fwimage::parse_dtb(&b) {
                Ok(d) => format!("{{\"op\":\"dtb\",\"details\":{{\"total_size\":{},\"version\":{},\"nodes\":{},\"truncated\":{}}}}}", d.total_size, d.version, { let mut s = String::from("["); for (i, n) in d.nodes.iter().enumerate() { if i > 0 { s.push(','); } s.push_str(&json_string(n)); } s.push(']'); s }, d.truncated),
                Err(e) => hata("dtb", &e),
            }
        }
        "FWIMG" => {
            let b = match std::fs::read(arg) { Ok(v) => v, Err(e) => return hata("fwimg", &e.to_string()) };
            match fwimage::parse_fwimage(&b) {
                Ok(f) => format!("{{\"op\":\"fwimg\",\"details\":{{\"format\":{},\"version\":{},\"total_count\":{}}}}}", json_string(&f.format), f.version.map(|v| v.to_string()).unwrap_or_else(|| "null".into()), f.total_count.map(|v| v.to_string()).unwrap_or_else(|| "null".into())),
                Err(e) => hata("fwimg", &e),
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
