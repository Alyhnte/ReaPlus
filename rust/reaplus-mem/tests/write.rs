//! Writes only into a child process that this test starts and stops.
#![cfg(windows)]
use std::io::Write;
use std::process::{Command, Stdio};

fn call(cmd: &str, req: &str) -> serde_json::Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_reaplus-mem"))
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(req.as_bytes()).unwrap();
    serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap()
}

#[test]
fn writes_and_reads_back_in_own_child() {
    let mut target = Command::new("cmd.exe").args(["/d", "/q", "/k"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = target.id();
    let regions = call("regions", &format!(r#"{{"pid":{pid}}}"#));
    let region = regions["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["protect"] == "rw-" && r["type"] == "private" && r.get("guard").is_none())
        .expect("a writable region")
        .clone();
    let address = region["base"].as_str().unwrap().to_string();
    let read = |n: u32| call("read", &format!(r#"{{"pid":{pid},"address":"{address}","length":{n}}}"#));
    let before = read(4)["hex"].as_str().unwrap().to_string();
    let written = call("write", &format!(r#"{{"pid":{pid},"address":"{address}","hex":"deadbeef","onay":true}}"#));
    let after = read(4)["hex"].as_str().unwrap().to_string();
    let denied = call("write", &format!(r#"{{"pid":{pid},"address":"{address}","hex":"00"}}"#));
    target.kill().unwrap();
    target.wait().unwrap();
    assert_eq!(written["ok"], true, "{written}");
    assert_eq!(written["old"], before.as_str());
    assert_eq!(after, "deadbeef");
    assert_eq!(denied["ok"], false);
}
