//! Runs the built reaplus-mem against child processes started (and killed) by these tests.
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn reaplus_mem(cmd: &str, req: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_reaplus-mem"))
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(req.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.stdout.len() <= 1024 * 1024 + 1, "reply over 1 MiB");
    serde_json::from_slice(&out.stdout).unwrap()
}

#[cfg(not(windows))]
#[test]
fn live_commands_are_unsupported_off_windows() {
    for cmd in ["regions", "modules", "read"] {
        let reply = reaplus_mem(cmd, json!({ "pid": 1, "address": "0x1000", "length": 1 }));
        assert_eq!(reply["code"], "capability_unsupported", "{cmd}: {reply}");
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::process::Child;
    use windows_sys::Win32::System::Memory::*;

    const SIGNATURE: &[u8] = b"REA-MEM-LIVE-SIGNATURE";
    const PAGE: usize = 0x1000;

    struct Target(Child);

    impl Drop for Target {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Body of the child process: a no-op in a normal test run. It lays out
    /// [rw page ending in the signature][guard page][no-access page] and waits for stdin to close.
    #[test]
    fn helper_child() {
        if std::env::var_os("REA_MEM_TEST_CHILD").is_none() {
            return;
        }
        // SAFETY: fresh three-page allocation; all writes stay inside the first page.
        let base = unsafe {
            let base = VirtualAlloc(std::ptr::null(), 3 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE).cast::<u8>();
            assert!(!base.is_null());
            std::ptr::copy_nonoverlapping(SIGNATURE.as_ptr(), base.add(PAGE - SIGNATURE.len()), SIGNATURE.len());
            let mut old = 0;
            assert_ne!(VirtualProtect(base.add(PAGE).cast(), PAGE, PAGE_READWRITE | PAGE_GUARD, &mut old), 0);
            assert_ne!(VirtualProtect(base.add(2 * PAGE).cast(), PAGE, PAGE_NOACCESS, &mut old), 0);
            base
        };
        println!("\nREA-CHILD {}", base as usize);
        std::io::stdout().flush().unwrap();
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    }

    fn spawn_helper() -> (Target, u64) {
        let mut target = Target(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "windows::helper_child", "--nocapture"])
                .env("REA_MEM_TEST_CHILD", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let base = BufReader::new(target.0.stdout.take().unwrap())
            .lines()
            .map(|l| l.unwrap())
            .find_map(|l| l.strip_prefix("REA-CHILD ").map(|n| n.parse().unwrap()))
            .expect("child did not report its buffer");
        (target, base)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn at(a: u64) -> String {
        format!("0x{a:x}")
    }

    fn region_at(reply: &Value, base: u64) -> &Value {
        reply["regions"].as_array().unwrap().iter().find(|r| r["base"] == at(base)).expect("region missing")
    }

    #[test]
    fn reads_signature_and_reports_regions_and_modules() {
        let (target, base) = spawn_helper();
        let pid = target.0.id();
        let signature = base + (PAGE - SIGNATURE.len()) as u64;

        let reply = reaplus_mem("read", json!({ "pid": pid, "address": at(signature), "length": SIGNATURE.len() }));
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["address"], at(signature));
        assert_eq!(reply["hex"], hex(SIGNATURE));
        assert_eq!(reply["length"], SIGNATURE.len());

        // Running into the guard page gives a short read with the real length.
        let reply = reaplus_mem("read", json!({ "pid": pid, "address": at(signature), "length": 65536 }));
        assert_eq!(reply["length"], SIGNATURE.len(), "{reply}");
        assert_eq!(reply["hex"], hex(SIGNATURE));

        for unreadable in [base + PAGE as u64, base + 2 * PAGE as u64, 0] {
            let reply = reaplus_mem("read", json!({ "pid": pid, "address": at(unreadable), "length": 16 }));
            assert_eq!(reply["code"], "read_failed", "{reply}");
        }

        let reply = reaplus_mem("regions", json!({ "pid": pid }));
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["truncated"], false);
        assert_eq!(region_at(&reply, base)["protect"], "rw-");
        assert_eq!(region_at(&reply, base)["type"], "private");
        assert_eq!(region_at(&reply, base)["size"], PAGE);
        // Still guarded after the reads above.
        assert_eq!(region_at(&reply, base + PAGE as u64)["guard"], true);
        assert_eq!(region_at(&reply, base + 2 * PAGE as u64)["protect"], "---");

        let reply = reaplus_mem("modules", json!({ "pid": pid }));
        assert_eq!(reply["ok"], true, "{reply}");
        let exe = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase();
        let module = reply["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"].as_str().unwrap().to_lowercase() == exe)
            .expect("own module missing");
        assert!(module["size"].as_u64().unwrap() > 0);
        assert!(module["path"].as_str().unwrap().to_lowercase().ends_with(&exe));
        let reply = reaplus_mem("read", json!({ "pid": pid, "address": module["base"], "length": 2 }));
        assert_eq!(reply["hex"], "4d5a", "{reply}");
    }

    #[test]
    fn handles_a_32_bit_target() {
        let root = std::env::var("SystemRoot").unwrap();
        let mut target = Target(
            Command::new(format!("{root}\\SysWOW64\\cmd.exe"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        // The banner shows that the loader has finished.
        target.0.stdout.as_mut().unwrap().read_exact(&mut [0u8; 1]).unwrap();
        let pid = target.0.id();

        let reply = reaplus_mem("modules", json!({ "pid": pid }));
        assert_eq!(reply["ok"], true, "{reply}");
        let exe = reply["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["path"].as_str().unwrap().to_lowercase().ends_with("syswow64\\cmd.exe"))
            .expect("32-bit cmd.exe missing");
        assert!(u64::from_str_radix(&exe["base"].as_str().unwrap()[2..], 16).unwrap() < 1 << 32);

        let reply = reaplus_mem("read", json!({ "pid": pid, "address": exe["base"], "length": 2 }));
        assert_eq!(reply["hex"], "4d5a", "{reply}");
        let reply = reaplus_mem("regions", json!({ "pid": pid }));
        assert!(reply["regions"].as_array().unwrap().iter().any(|r| r["base"] == exe["base"] && r["type"] == "image"));
    }

    #[test]
    fn rejects_bad_requests() {
        for length in [json!(0), json!(65537), Value::Null] {
            let reply = reaplus_mem("read", json!({ "pid": std::process::id(), "address": "0x1000", "length": length }));
            assert_eq!(reply["code"], "invalid_argument", "{reply}");
        }
        assert_eq!(reaplus_mem("regions", json!({}))["code"], "invalid_argument");
        // Windows process ids are multiples of four, so this one never exists.
        let reply = reaplus_mem("regions", json!({ "pid": u32::MAX - 2 }));
        assert_eq!(reply["code"], "not_found", "{reply}");
    }
}
