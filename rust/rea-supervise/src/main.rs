//! rea-supervise stdio köprüsü (JSON satırları). Harici bağımlılık YOK.
//! Girdi (satır başına bir komut):
//!   PLAN <platform> <detached:0|1>
//!   TAG <timeout:0|1> <output_limit:0|1> <signal:0|1>
//!   FAIL <owner> <cause>
//! Çıktı: her komut için tek JSON satırı. Ikili çalışma zamanının yerine
//! geçmez; yalnızca tests/process-outcome-tags.test.mjs içindeki parity
//! oracle'dır (REA_SUPERVISE_BIN ile açıkça seçilir).
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use rea_supervise::{cleanup_plan, outcome_tag, CleanupOwner};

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

fn bayrak(v: &str) -> Option<bool> {
    match v {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn sahip(v: &str) -> Option<CleanupOwner> {
    match v {
        "taskkill" => Some(CleanupOwner::Taskkill),
        "group" => Some(CleanupOwner::Group),
        "direct" => Some(CleanupOwner::Direct),
        _ => None,
    }
}

fn error_json(op: &str, msg: &str) -> String {
    format!("{{\"op\":{},\"error\":{}}}", json_string(op), json_string(msg))
}

fn handle(line: &str) -> String {
    let parça: Vec<&str> = line.split_whitespace().collect();
    match parça.first().copied().unwrap_or("").to_ascii_uppercase().as_str() {
        "PLAN" => {
            if parça.len() != 3 {
                return error_json("plan", "platform + detached gerekli");
            }
            let Some(detached) = bayrak(parça[2]) else {
                return error_json("plan", "detached 0|1 olmalı");
            };
            format!("{{\"op\":\"plan\",\"sahip\":{}}}", json_string(cleanup_plan(parça[1], detached).as_str()))
        }
        "TAG" => {
            if parça.len() != 4 {
                return error_json("tag", "3 bayrak gerekli");
            }
            let (Some(a), Some(b), Some(c)) = (bayrak(parça[1]), bayrak(parça[2]), bayrak(parça[3])) else {
                return error_json("tag", "bayraklar 0|1 olmalı");
            };
            let neden = outcome_tag(a, b, c)
                .map(|v| json_string(v.as_str()))
                .unwrap_or_else(|| "null".to_string());
            format!("{{\"op\":\"tag\",\"neden\":{neden}}}")
        }
        "FAIL" => {
            if parça.len() < 3 {
                return error_json("fail", "owner + cause gerekli");
            }
            let Some(owner) = sahip(parça[1]) else {
                return error_json("fail", "bilinmeyen owner");
            };
            let cause = parça[2..].join(" ");
            format!(
                "{{\"op\":\"fail\",\"sahip\":{},\"cause\":{},\"completed\":false}}",
                json_string(owner.as_str()), json_string(&cause),
            )
        }
        _ => error_json("", "bilinmeyen komut"),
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
