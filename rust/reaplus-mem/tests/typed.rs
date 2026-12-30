//! Typed value scan, module filter, refine and strings on a child this test starts.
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
fn finds_values_in_a_module_refines_and_extracts_strings() {
    let mut target = Command::new("cmd.exe").args(["/d", "/q", "/k"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = target.id();
    let found = call("scan", &format!(r#"{{"pid":{pid},"module":"cmd.exe","value":"This program cannot be run","type":"utf8"}}"#));
    let first = found["matches"][0].as_str().unwrap_or_default().to_string();
    let kept = call("scan", &format!(r#"{{"pid":{pid},"value":"This","type":"utf8","addresses":["{first}","0x1"]}}"#));
    let dropped = call("scan", &format!(r#"{{"pid":{pid},"value":"That","type":"utf8","addresses":["{first}"]}}"#));
    let text = call("read", &format!(r#"{{"pid":{pid},"address":"{first}","length":64,"as":"strings"}}"#));
    let missing = call("scan", &format!(r#"{{"pid":{pid},"module":"nope.dll","value":1,"type":"i32"}}"#));
    target.kill().unwrap();
    target.wait().unwrap();
    assert_eq!(found["ok"], true, "{found}");
    assert_eq!(kept["matches"], serde_json::json!([first]), "{kept}");
    assert_eq!(dropped["matches"], serde_json::json!([]));
    assert!(text["strings"][0]["text"].as_str().unwrap().starts_with("This program cannot be run"), "{text}");
    assert_eq!(missing["code"], "not_found");
}
