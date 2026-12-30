//! `scan` and `pointers` against child processes started (and killed) by these tests.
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
fn search_commands_are_unsupported_off_windows() {
    for cmd in ["scan", "pointers"] {
        let reply = reaplus_mem(cmd, json!({ "pid": 1, "address": "0x1000", "pattern": "90" }));
        assert_eq!(reply["code"], "capability_unsupported", "{cmd}: {reply}");
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::hint::black_box;
    use std::io::{BufRead, BufReader, Read};
    use std::process::Child;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use windows_sys::Win32::System::Memory::*;

    const PAGE: usize = 0x1000;
    const MIB: usize = 1 << 20;
    const LEN: usize = 16;
    const KEY: u8 = 0x5a;
    // The signature is stored encoded and decoded only into the planted spots,
    // so the child holds no other copy of it.
    const HIDDEN: [u8; LEN] = [0x8d, 0x31, 0xc7, 0x52, 0xe9, 0x14, 0xab, 0x66, 0x02, 0xf8, 0x4d, 0x9e, 0x70, 0x2b, 0xb5, 0x19];

    /// Where the signature goes in the 4 MiB block.
    const SPOTS: [usize; 6] = [
        0,
        MIB - 5,           // crosses a chunk boundary
        2 * MIB - LEN,     // ends where a chunk ends
        2 * MIB,           // starts where a chunk starts
        3 * MIB - 7,       // crosses from the rw- region into the r-- region
        4 * MIB - LEN,     // last bytes before the guard page
    ];

    fn pattern() -> String {
        HIDDEN.iter().map(|b| format!("{:02x}", b ^ KEY)).collect::<Vec<_>>().join(" ")
    }

    /// # Safety
    /// `at` must be writable for LEN bytes.
    unsafe fn plant(at: *mut u8) {
        for (i, b) in HIDDEN.iter().enumerate() {
            unsafe { at.add(i).write_volatile(b ^ black_box(KEY)) };
        }
    }

    fn alloc(len: usize) -> *mut u8 {
        // SAFETY: fresh allocation chosen by the system.
        let p = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        assert!(!p.is_null(), "VirtualAlloc of {len} bytes failed");
        p.cast()
    }

    fn protect(at: *mut u8, len: usize, protection: u32) {
        let mut old = 0;
        // SAFETY: the range lies inside one of this process's own allocations.
        assert_ne!(unsafe { VirtualProtect(at.cast(), len, protection, &mut old) }, 0);
    }

    struct Target(Child);

    impl Drop for Target {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    static ROOT: AtomicUsize = AtomicUsize::new(0);

    fn report_and_wait(values: &[usize]) {
        let text: Vec<String> = values.iter().map(usize::to_string).collect();
        println!("\nREA-CHILD {}", text.join(" "));
        std::io::stdout().flush().unwrap();
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    }

    /// Body of the child process: a no-op in a normal test run.
    #[test]
    fn helper_child() {
        let Ok(mode) = std::env::var("REA_MEM_SCAN_CHILD") else { return };
        if mode == "big" {
            return big_child();
        }
        // [rw- 3 MiB][r-- 1 MiB][guard page]
        let block = alloc(4 * MIB + PAGE);
        // SAFETY: every spot ends inside the first 4 MiB.
        SPOTS.iter().for_each(|&s| unsafe { plant(block.add(s)) });
        // SAFETY: offsets inside the allocation.
        unsafe {
            protect(block.add(3 * MIB), MIB, PAGE_READONLY);
            protect(block.add(4 * MIB), PAGE, PAGE_READWRITE | PAGE_GUARD);
        }

        // ROOT -> a, a+0x30 -> b, b+0x18 -> c, target = c+0x40
        let (a, b, c) = (alloc(PAGE), alloc(PAGE), alloc(PAGE));
        // SAFETY: aligned writes inside the fresh pages.
        unsafe {
            a.add(0x30).cast::<usize>().write_volatile(b as usize);
            b.add(0x18).cast::<usize>().write_volatile(c as usize);
        }
        ROOT.store(a as usize, Ordering::SeqCst);
        report_and_wait(&[block as usize, &ROOT as *const _ as usize, a as usize, b as usize, c as usize + 0x40]);
    }

    /// 1 GiB of written memory with a signature every 128 MiB, and one static pointer chain.
    fn big_child() {
        let len = 1024 * MIB;
        let block = alloc(len);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..len / 8 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // SAFETY: i * 8 is inside the block.
            unsafe { block.cast::<u64>().add(i).write(x) };
        }
        for i in 0..8 {
            // SAFETY: inside the block.
            unsafe { plant(block.add(i * 128 * MIB + 64 * MIB - 3)) };
        }
        ROOT.store(block as usize + 512 * MIB, Ordering::SeqCst);
        report_and_wait(&[block as usize, &ROOT as *const _ as usize, block as usize + 512 * MIB + 0x100]);
    }

    fn spawn_helper(mode: &str) -> (Target, Vec<u64>) {
        let mut target = Target(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "windows::helper_child", "--nocapture"])
                .env("REA_MEM_SCAN_CHILD", mode)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let values = BufReader::new(target.0.stdout.take().unwrap())
            .lines()
            .map(|l| l.unwrap())
            .find_map(|l| l.strip_prefix("REA-CHILD ").map(|v| v.split(' ').map(|n| n.parse().unwrap()).collect()))
            .expect("child did not report its addresses");
        (target, values)
    }

    fn at(a: u64) -> String {
        format!("0x{a:x}")
    }

    fn parse(v: &Value) -> u64 {
        u64::from_str_radix(&v.as_str().unwrap()[2..], 16).unwrap()
    }

    fn matches(reply: &Value) -> Vec<u64> {
        assert_eq!(reply["ok"], true, "{reply}");
        reply["matches"].as_array().unwrap().iter().map(parse).collect()
    }

    #[test]
    fn finds_every_planted_signature_once() {
        let (target, values) = spawn_helper("small");
        let (pid, block) = (target.0.id(), values[0]);
        let planted: Vec<u64> = SPOTS.iter().map(|&s| block + s as u64).collect();
        let scan = |extra: Value| {
            let mut req = json!({ "pid": pid, "pattern": pattern() });
            req.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            reaplus_mem("scan", req)
        };

        let reply = scan(json!({}));
        assert_eq!(matches(&reply), planted);
        assert_eq!(reply["truncated"], false);
        assert!(reply["scanned_bytes"].as_u64().unwrap() >= 4 * MIB as u64);
        assert!(reply["skipped_bytes"].as_u64().unwrap() >= PAGE as u64, "guard page: {reply}");

        // Wildcards, including a leading one.
        let mut wild: Vec<String> = pattern().split(' ').map(String::from).collect();
        wild[0] = "??".into();
        wild[7] = "?".into();
        assert_eq!(matches(&scan(json!({ "pattern": wild.join(" ") }))), planted);

        assert_eq!(matches(&scan(json!({ "protect": "r" }))), planted);
        // Without the r-- region, the match crossing into it is gone too.
        assert_eq!(matches(&scan(json!({ "protect": "rw" }))), planted[..4]);
        assert_eq!(matches(&scan(json!({ "protect": "x" }))), Vec::<u64>::new());

        let reply = scan(json!({ "limit": 2 }));
        assert_eq!(matches(&reply), planted[..2]);
        assert_eq!(reply["truncated"], true);
        assert_eq!(scan(json!({ "limit": 6 }))["truncated"], false);

        // The guard page was not touched.
        let regions = reaplus_mem("regions", json!({ "pid": pid }));
        let guard = at(block + 4 * MIB as u64);
        assert!(regions["regions"].as_array().unwrap().iter().any(|r| r["base"] == guard && r["guard"] == true));
    }

    #[test]
    fn follows_a_pointer_chain_from_a_static_base() {
        let (target, values) = spawn_helper("small");
        let pid = target.0.id();
        let [root, a, b, goal] = [values[1], values[2], values[3], values[4]];

        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(goal), "max_offset": 0x100 }));
        assert_eq!(reply["ok"], true, "{reply}");
        let chains = reply["chains"].as_array().unwrap();
        let chain = chains.iter().find(|c| c["address"] == at(root)).expect("static chain missing");
        assert_eq!(chain["offsets"], json!([0x30, 0x18, 0x40]), "{chain}");
        let exe = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase();
        assert_eq!(chain["base"]["module"].as_str().unwrap().to_lowercase(), exe);
        let modules = reaplus_mem("modules", json!({ "pid": pid }));
        let module = modules["modules"].as_array().unwrap().iter().find(|m| m["name"] == chain["base"]["module"]).unwrap();
        assert_eq!(parse(&module["base"]) + chain["base"]["offset"].as_u64().unwrap(), root);
        // Static chains are listed before the others.
        let first_loose = chains.iter().position(|c| c["base"].is_null()).unwrap_or(chains.len());
        assert!(chains[first_loose..].iter().all(|c| c["base"].is_null()));

        // One level only reaches the heap slot in b, which has no static base.
        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(goal), "depth": 1, "max_offset": 0x40 }));
        let chains = reply["chains"].as_array().unwrap();
        let chain = chains.iter().find(|c| c["address"] == at(b + 0x18)).expect("direct pointer missing");
        assert_eq!(chain["base"], Value::Null);
        assert_eq!(chain["offsets"], json!([0x40]));
        assert!(!chains.iter().any(|c| c["address"] == at(a + 0x30) || c["address"] == at(root)));

        // An offset limit below the planted one finds nothing through that slot.
        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(goal), "max_offset": 0x3f }));
        assert!(!reply["chains"].as_array().unwrap().iter().any(|c| c["address"] == at(root)), "{reply}");

        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(goal), "limit": 1, "max_offset": 0x100 }));
        assert_eq!(reply["chains"].as_array().unwrap().len(), 1, "{reply}");
        assert!(!reply["chains"][0]["base"].is_null());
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
        let modules = reaplus_mem("modules", json!({ "pid": pid }));
        let exe = modules["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["path"].as_str().unwrap().to_lowercase().ends_with("syswow64\\cmd.exe"))
            .expect("32-bit cmd.exe missing");
        let base = parse(&exe["base"]);

        let reply = reaplus_mem("scan", json!({ "pid": pid, "pattern": "4d 5a", "limit": 10000 }));
        assert!(matches(&reply).contains(&base), "{reply}");

        // The loader keeps 4-byte pointers to the image base.
        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(base), "depth": 1, "max_offset": 0 }));
        let chains = reply["chains"].as_array().unwrap();
        assert!(!chains.is_empty(), "{reply}");
        for chain in chains.iter().take(5) {
            let value = reaplus_mem("read", json!({ "pid": pid, "address": chain["address"], "length": 4 }));
            let hex = value["hex"].as_str().unwrap();
            assert_eq!(u64::from(u32::from_str_radix(hex, 16).unwrap().swap_bytes()), base, "{chain}");
        }
    }

    #[test]
    fn rejects_bad_requests() {
        let pid = std::process::id();
        for req in [
            json!({ "pid": pid }),
            json!({ "pid": pid, "pattern": "??" }),
            json!({ "pid": pid, "pattern": "90", "protect": "rz" }),
            json!({ "pid": pid, "pattern": "90", "limit": 10001 }),
        ] {
            assert_eq!(reaplus_mem("scan", req.clone())["code"], "invalid_argument", "{req}");
        }
        for (key, value) in [("depth", 0), ("depth", 6), ("max_offset", 0x10001)] {
            let mut req = json!({ "pid": pid, "address": "0x1000" });
            req[key] = json!(value);
            assert_eq!(reaplus_mem("pointers", req)["code"], "invalid_argument", "{key}={value}");
        }
        let reply = reaplus_mem("scan", json!({ "pid": u32::MAX - 2, "pattern": "90" }));
        assert_eq!(reply["code"], "not_found", "{reply}");
    }

    /// Timing on a 1 GiB target:
    /// cargo test --release --test scan -- --ignored --nocapture
    #[test]
    #[ignore = "commits 1 GiB of memory"]
    fn measures_a_one_gib_target() {
        let (target, values) = spawn_helper("big");
        let (pid, block, root, goal) = (target.0.id(), values[0], values[1], values[2]);

        let start = Instant::now();
        let reply = reaplus_mem("scan", json!({ "pid": pid, "pattern": pattern() }));
        let took = start.elapsed();
        let planted: Vec<u64> = (0..8).map(|i| block + (i * 128 * MIB + 64 * MIB - 3) as u64).collect();
        assert_eq!(matches(&reply), planted);
        println!("scan: {took:?}, scanned {} bytes", reply["scanned_bytes"]);

        let start = Instant::now();
        let reply = reaplus_mem("pointers", json!({ "pid": pid, "address": at(goal) }));
        println!("pointers depth 3: {:?}", start.elapsed());
        assert!(reply["chains"].as_array().unwrap().iter().any(|c| c["address"] == at(root)), "{reply}");
    }
}
