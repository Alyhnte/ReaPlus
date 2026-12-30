//! Runs the real binary against small hand-built MDMP files.
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str, bytes: &[u8]) -> Temp {
        let path = std::env::temp_dir().join(format!("reaplus-mem-{}-{name}.dmp", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn call(cmd: &str, req: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_reaplus-mem"))
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(req.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    // A panic exits with 101 and prints no JSON.
    assert!(matches!(out.status.code(), Some(0 | 1)), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn info(file: &Temp) -> Value {
    call("dump-info", json!({ "path": file.0 }))
}

fn scan(file: &Temp, pattern: &str) -> Value {
    call("dump-scan", json!({ "path": file.0, "pattern": pattern }))
}

fn p16(b: &mut Vec<u8>, v: u16) {
    b.extend(v.to_le_bytes());
}
fn p32(b: &mut Vec<u8>, v: u32) {
    b.extend(v.to_le_bytes());
}
fn p64(b: &mut Vec<u8>, v: u64) {
    b.extend(v.to_le_bytes());
}

/// Header and directory first, then each stream's data.
fn assemble(streams: Vec<(u32, Box<dyn Fn(u32) -> Vec<u8>>)>) -> Vec<u8> {
    let mut rva = 32 + 12 * streams.len() as u32;
    let mut dir = Vec::new();
    let mut body = Vec::new();
    for (kind, make) in &streams {
        let data = make(rva);
        p32(&mut dir, *kind);
        p32(&mut dir, data.len() as u32);
        p32(&mut dir, rva);
        rva += data.len() as u32;
        body.extend(data);
    }
    let mut out = b"MDMP".to_vec();
    p32(&mut out, 0xa793);
    p32(&mut out, streams.len() as u32);
    p32(&mut out, 32);
    out.resize(32, 0);
    out.extend(dir);
    out.extend(body);
    out
}

type Ranges = Vec<(u64, Vec<u8>)>;

/// Memory64List: the data follows the descriptor table. The reported stream
/// size covers only the table, like real dumps, so it goes last.
fn full_dump(ranges: Ranges) -> Vec<u8> {
    let table = 16 + 16 * ranges.len();
    let data: Vec<u8> = ranges.iter().flat_map(|(_, d)| d.clone()).collect();
    let mut out = assemble(vec![(
        9,
        Box::new(move |rva| {
            let mut b = Vec::new();
            p64(&mut b, ranges.len() as u64);
            p64(&mut b, u64::from(rva) + table as u64);
            for (start, d) in &ranges {
                p64(&mut b, *start);
                p64(&mut b, d.len() as u64);
            }
            b
        }),
    )]);
    out.extend(data);
    out
}

/// SystemInfo, threads, one module and a MemoryList.
fn small_dump(ranges: Ranges) -> Vec<u8> {
    assemble(vec![
        (
            7,
            Box::new(|_| {
                let mut b = Vec::new();
                p16(&mut b, 9);
                b.resize(56, 0);
                b
            }),
        ),
        (
            3,
            Box::new(|_| {
                let mut b = Vec::new();
                p32(&mut b, 2);
                b.resize(4 + 2 * 48, 0);
                b
            }),
        ),
        (
            4,
            Box::new(|rva| {
                let name: Vec<u16> = r"C:\Windows\System32\demo.exe".encode_utf16().collect();
                let mut b = Vec::new();
                p32(&mut b, 1);
                p64(&mut b, 0x7ff6_0000_0000);
                p32(&mut b, 0x5000);
                p32(&mut b, 0);
                p32(&mut b, 0);
                p32(&mut b, rva + 4 + 108);
                b.resize(4 + 108, 0);
                p32(&mut b, 2 * name.len() as u32);
                name.iter().for_each(|&c| p16(&mut b, c));
                b
            }),
        ),
        (
            5,
            Box::new(move |rva| {
                let mut b = Vec::new();
                p32(&mut b, ranges.len() as u32);
                let mut at = rva + 4 + 16 * ranges.len() as u32;
                for (start, d) in &ranges {
                    p64(&mut b, *start);
                    p32(&mut b, d.len() as u32);
                    p32(&mut b, at);
                    at += d.len() as u32;
                }
                ranges.iter().for_each(|(_, d)| b.extend(d));
                b
            }),
        ),
    ])
}

#[test]
fn reports_info() {
    let file = Temp::new("info", &small_dump(vec![(0x1000, vec![1; 16]), (0x9000, vec![2; 8])]));
    let v = info(&file);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["modules"], json!([{ "name": "demo.exe", "base": "0x7ff600000000", "size": 0x5000 }]));
    assert_eq!((&v["threads"], &v["regions"], &v["bytes"]), (&json!(2), &json!(2), &json!(24)));
    assert_eq!(v["arch"], "x64");
}

#[test]
fn scans_both_list_kinds_across_adjacent_ranges() {
    // Listed out of order; 0x1000..0x1004 touches 0x1004.., 0x2000 does not.
    let ranges = || vec![(0x1004, vec![0xbe, 0xef, 0, 0]), (0x1000, vec![0, 0, 0xde, 0xad]), (0x2000, vec![0xde, 0xad])];
    for (name, bytes) in [("list", small_dump(ranges())), ("list64", full_dump(ranges()))] {
        let file = Temp::new(name, &bytes);
        let v = scan(&file, "de ?? be ef");
        assert_eq!(v["matches"], json!(["0x1002"]), "{v}");
        assert_eq!(v["truncated"], false);
        assert_eq!(scan(&file, "?? ad")["matches"], json!(["0x1002", "0x2000"]));
        // No match may bridge the gap before 0x2000.
        assert_eq!(scan(&file, "00 de")["matches"], json!(["0x1001"]));
    }
}

#[test]
fn finds_matches_across_read_chunks_once() {
    // Longer than the 256 KiB read chunk, with a hit straddling its edge.
    let mut data = vec![0u8; 600 * 1024];
    let edge = 256 * 1024;
    data[edge - 2..edge + 2].copy_from_slice(&[1, 2, 3, 4]);
    data[600 * 1024 - 4..].copy_from_slice(&[1, 2, 3, 4]);
    let file = Temp::new("chunks", &full_dump(vec![(0x10000, data)]));
    let v = scan(&file, "01 02 03 04");
    assert_eq!(v["matches"], json!(["0x4fffe", "0xa5ffc"]), "{v}");
}

#[test]
fn honours_the_limit() {
    let file = Temp::new("limit", &full_dump(vec![(0x1000, vec![7; 200])]));
    let v = scan(&file, "07");
    assert_eq!(v["matches"].as_array().unwrap().len(), 100);
    assert_eq!(v["truncated"], true);
    let req = |limit: u64| json!({ "path": file.0, "pattern": "07", "limit": limit });
    let exact = call("dump-scan", req(200));
    assert_eq!((exact["matches"].as_array().unwrap().len(), &exact["truncated"]), (200, &json!(false)));
    assert_eq!(call("dump-scan", req(10_001))["code"], "invalid_argument");
}

#[test]
fn rejects_bad_requests() {
    let file = Temp::new("notdump", b"this is not a minidump, just some text");
    for v in [
        info(&file),
        call("dump-info", json!({})),
        call("dump-info", json!({ "path": "no-such-file.dmp" })),
        call("dump-info", json!({ "path": std::env::temp_dir() })),
        scan(&file, "??"),
    ] {
        assert_eq!((&v["ok"], &v["code"]), (&json!(false), &json!("invalid_argument")), "{v}");
    }
}

#[test]
fn every_truncation_fails_cleanly() {
    for bytes in [small_dump(vec![(0x1000, vec![1; 16])]), full_dump(vec![(0x1000, vec![1; 16])])] {
        for len in 0..bytes.len() {
            let file = Temp::new("cut", &bytes[..len]);
            assert_eq!(info(&file)["ok"], false, "length {len}");
        }
    }
}

#[test]
fn hostile_values_do_not_panic() {
    // Overwrite every 4- and 8-byte window with extreme values.
    for bytes in [small_dump(vec![(0x1000, vec![1; 8])]), full_dump(vec![(0x1000, vec![1; 8])])] {
        for width in [4, 8] {
            for at in (0..=bytes.len() - width).step_by(4) {
                let mut bad = bytes.clone();
                bad[at..at + width].fill(0xff);
                let file = Temp::new("hostile", &bad);
                // `call` itself asserts that the process did not crash.
                info(&file);
                scan(&file, "01 01");
            }
        }
    }
}
