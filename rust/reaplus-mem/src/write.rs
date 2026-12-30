//! `write`: change bytes in another process. Requires `onay: true`, refuses
//! system processes, never changes page protection.
use crate::proto::{addr, from_hex, parse_addr, pid_field, str_field, to_hex, Fail, Reply};
use serde_json::{json, Value};

const MAX_WRITE: usize = 4096;

/// Processes whose memory must not be edited.
const PROTECTED: &[&str] = &[
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "msmpeng.exe",
];

pub fn is_protected(name: &str) -> bool {
    PROTECTED.iter().any(|p| p.eq_ignore_ascii_case(name))
}

pub fn run(req: &Value) -> Reply {
    if req.get("onay") != Some(&Value::Bool(true)) {
        return Err(Fail::bad("write needs onay: true"));
    }
    let pid = pid_field(req)?;
    if pid <= 4 || pid == std::process::id() {
        return Err(Fail { code: "access_denied", reason: "refusing to write into a system process or into reaplus-mem".into() });
    }
    let address = parse_addr(str_field(req, "address")?)?;
    let bytes = from_hex(str_field(req, "hex")?)?;
    if bytes.is_empty() || bytes.len() > MAX_WRITE {
        return Err(Fail::bad(format!("hex must hold 1..={MAX_WRITE} bytes")));
    }
    write_bytes(pid, address, &bytes)
}

#[cfg(windows)]
fn write_bytes(pid: u32, address: u64, bytes: &[u8]) -> Reply {
    use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};

    let process = crate::live::Process::open(pid, true)?;
    // An unreadable module list means we cannot tell what this process is: refuse.
    let name = process.modules()?.first().map(|m| m.name.clone()).unwrap_or_default();
    if name.is_empty() || is_protected(&name) {
        return Err(Fail { code: "access_denied", reason: format!("refusing to write into protected process: {name}") });
    }
    let mut old = vec![0u8; bytes.len()];
    if process.read(address, &mut old)? != bytes.len() {
        return Err(Fail { code: "read_failed", reason: "target range is not fully readable".into() });
    }
    let mut written = 0usize;
    // SAFETY: the handle is live while `process` is, and `bytes` outlives the call.
    let ok = unsafe {
        WriteProcessMemory(process.raw_handle(), address as usize as *const _, bytes.as_ptr().cast(), bytes.len(), &mut written)
    };
    if ok == 0 || written != bytes.len() {
        return Err(Fail { code: "os_error", reason: format!("write failed after {written} bytes (page not writable?)") });
    }
    // SAFETY: same handle; only flushes the CPU instruction cache for the range.
    unsafe { FlushInstructionCache(process.raw_handle(), address as usize as *const _, bytes.len()) };
    Ok(json!({ "address": addr(address), "old": to_hex(&old), "new": to_hex(bytes) }))
}

#[cfg(not(windows))]
fn write_bytes(_pid: u32, _address: u64, _bytes: &[u8]) -> Reply {
    let _ = (addr, to_hex as fn(&[u8]) -> String, is_protected as fn(&str) -> bool, json!(null));
    Err(Fail::unsupported("write is Windows only"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_without_approval_and_for_system_targets() {
        let base = json!({ "pid": 4, "address": "0x1000", "hex": "90" });
        assert_eq!(run(&base).unwrap_err().code, "invalid_argument");
        let mut approved = base.clone();
        approved["onay"] = Value::Bool(true);
        assert_eq!(run(&approved).unwrap_err().code, "access_denied");
        assert!(is_protected("LSASS.EXE"));
        assert!(!is_protected("notepad.exe"));
    }
}
