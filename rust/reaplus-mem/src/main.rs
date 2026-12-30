//! reaplus-mem <command>: one JSON request on stdin, one JSON reply on stdout.
use std::io::{Read, Write};

mod dump;
mod live;
mod procs;
mod proto;
mod pty;
mod scan;
mod write;

use proto::{Fail, Reply, MAX_OUTPUT};
use serde_json::Value;

fn dispatch(cmd: &str, req: &Value) -> Reply {
    match cmd {
        "regions" | "modules" | "read" => live::run(cmd, req),
        "dump-info" | "dump-scan" => dump::run(cmd, req),
        "scan" | "pointers" => scan::run(cmd, req),
        "write" => write::run(req),
        "processes" | "resolve" | "scan-diff" | "dump-create" => procs::run(cmd, req),
        "pty-run" => pty::run(req),
        other => Err(Fail::bad(format!("unknown command: {other}"))),
    }
}

fn request() -> Result<Value, Fail> {
    let mut text = String::new();
    std::io::stdin()
        .take(MAX_OUTPUT as u64)
        .read_to_string(&mut text)
        .map_err(|e| Fail::bad(format!("cannot read request: {e}")))?;
    if text.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str(&text).map_err(|e| Fail::bad(format!("request is not JSON: {e}")))
}

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    let reply = request().and_then(|req| dispatch(&cmd, &req));
    let (mut text, mut code) = match reply {
        Ok(mut v) => {
            v["ok"] = Value::Bool(true);
            (v.to_string(), 0)
        }
        Err(e) => (e.to_json().to_string(), 1),
    };
    if text.len() > MAX_OUTPUT {
        text = Fail::bad("reply exceeds 1 MiB; narrow the request").to_json().to_string();
        code = 1;
    }
    let _ = writeln!(std::io::stdout(), "{text}");
    std::process::exit(code);
}
