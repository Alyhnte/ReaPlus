//! `processes`, `resolve`, `scan-diff` and `dump-create`.
use crate::live::{Module, Process};
use crate::proto::{self, Fail, Reply};
use serde_json::{json, Value};

const MAX_ENTRIES: usize = 10_000;
const MAX_DIFF_REPLY: u64 = 5_000;

pub fn run(cmd: &str, req: &Value) -> Reply {
    match cmd {
        "processes" => processes(req),
        "resolve" => resolve(req),
        "scan-diff" => scan_diff(req),
        "dump-create" => dump_create(req),
        other => Err(Fail::bad(format!("unknown command: {other}"))),
    }
}

fn processes(req: &Value) -> Reply {
    let limit = proto::u64_field(req, "limit", 200, 2_000)?.max(1) as usize;
    let filter = req.get("name").and_then(Value::as_str).unwrap_or("").to_lowercase();
    let mut all = os::list()?;
    all.retain(|p| p.name.to_lowercase().contains(&filter));
    all.sort_by_key(|p| p.pid);
    let total = all.len();
    let list: Vec<Value> = all
        .into_iter()
        .take(limit)
        .map(|p| {
            // Protected and other users' processes refuse the query: path and arch stay null.
            let (path, arch) = os::details(p.pid);
            json!({ "pid": p.pid, "parent_pid": p.parent, "name": p.name, "threads": p.threads, "path": path, "arch": arch })
        })
        .collect();
    Ok(json!({ "processes": list, "total": total, "truncated": total > limit }))
}

fn read_exact(process: &Process, address: u64, buf: &mut [u8]) -> Result<(), Fail> {
    if process.read(address, buf)? == buf.len() {
        Ok(())
    } else {
        Err(Fail { code: "read_failed", reason: format!("memory at 0x{address:x} is only partly readable") })
    }
}

fn read_u32(process: &Process, address: u64) -> Result<u32, Fail> {
    let mut b = [0u8; 4];
    read_exact(process, address, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_pointer(process: &Process, address: u64) -> Result<u64, Fail> {
    let mut b = [0u8; 8];
    let width = if process.is_64bit() { 8 } else { 4 };
    read_exact(process, address, &mut b[..width])?;
    Ok(u64::from_le_bytes(b))
}

/// Address of a named export, read from the module's PE headers in the target.
fn export_address(process: &Process, module: &Module, wanted: &str) -> Result<u64, Fail> {
    let base = module.base;
    let missing = || Fail { code: "not_found", reason: format!("{} has no export named {wanted}", module.name) };
    let pe = base + u64::from(read_u32(process, base + 0x3c)?);
    let optional = pe + 24;
    let mut magic = [0u8; 2];
    read_exact(process, optional, &mut magic)?;
    let directory = optional + if u16::from_le_bytes(magic) == 0x20b { 112 } else { 96 };
    let start = u64::from(read_u32(process, directory)?);
    let size = u64::from(read_u32(process, directory + 4)?);
    if start == 0 {
        return Err(missing());
    }
    let table = base + start;
    let names = u64::from(read_u32(process, table + 24)?);
    let functions = base + u64::from(read_u32(process, table + 28)?);
    let name_table = base + u64::from(read_u32(process, table + 32)?);
    let ordinals = base + u64::from(read_u32(process, table + 36)?);
    for i in 0..names.min(100_000) {
        let name_at = base + u64::from(read_u32(process, name_table + i * 4)?);
        let mut buf = vec![0u8; wanted.len() + 1];
        if process.read(name_at, &mut buf).unwrap_or(0) == buf.len() && buf[wanted.len()] == 0 && &buf[..wanted.len()] == wanted.as_bytes() {
            let mut ordinal = [0u8; 2];
            read_exact(process, ordinals + i * 2, &mut ordinal)?;
            let rva = u64::from(read_u32(process, functions + u64::from(u16::from_le_bytes(ordinal)) * 4)?);
            if rva >= start && rva < start + size {
                return Err(Fail::unsupported(format!("{wanted} is forwarded to another module")));
            }
            return Ok(base + rva);
        }
    }
    Err(missing())
}

/// base (address, or module + offset / export), then for each offset:
/// address = pointer stored at address, plus the offset.
fn resolve(req: &Value) -> Reply {
    let process = Process::open(proto::pid_field(req)?, false)?;
    let module_name = req.get("module").and_then(Value::as_str);
    let export = req.get("export").and_then(Value::as_str);
    let mut module_json = Value::Null;
    let mut address = match (req.get("address").and_then(Value::as_str), module_name) {
        (Some(a), None) if export.is_none() => proto::parse_addr(a)?,
        (None, Some(name)) => {
            let modules = process.modules()?;
            let module = modules
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| Fail { code: "not_found", reason: format!("module not loaded: {name}") })?;
            module_json = json!({ "name": module.name, "base": proto::addr(module.base), "size": module.size });
            match export {
                Some(symbol) => export_address(&process, module, symbol)?,
                None => module.base.wrapping_add(proto::u64_field(req, "offset", 0, u64::from(u32::MAX))?),
            }
        }
        _ => return Err(Fail::bad("give either address, or module with offset or export")),
    };
    let offsets = match req.get("offsets") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .filter(|a| a.len() <= 16)
            .and_then(|a| a.iter().map(Value::as_i64).collect::<Option<Vec<_>>>())
            .ok_or_else(|| Fail::bad("offsets must be a list of at most 16 integers"))?,
    };
    let mut steps = vec![proto::addr(address)];
    for offset in offsets {
        address = read_pointer(&process, address)?.wrapping_add_signed(offset);
        steps.push(proto::addr(address));
    }
    Ok(json!({ "address": proto::addr(address), "module": module_json, "steps": steps }))
}

fn width_of(kind: &str) -> Result<usize, Fail> {
    match kind {
        "i32" | "u32" | "f32" => Ok(4),
        "i64" | "u64" | "f64" => Ok(8),
        _ => Err(Fail::bad("type must be one of i32 u32 i64 u64 f32 f64")),
    }
}

#[derive(Clone, Copy)]
enum Number {
    Int(i128),
    Float(f64),
}

fn decode(bytes: &[u8], kind: &str) -> Number {
    let mut b = [0u8; 8];
    b[..bytes.len()].copy_from_slice(bytes);
    let raw = u64::from_le_bytes(b);
    match kind {
        "i32" => Number::Int(i128::from(raw as u32 as i32)),
        "u32" => Number::Int(i128::from(raw as u32)),
        "i64" => Number::Int(i128::from(raw as i64)),
        "u64" => Number::Int(i128::from(raw)),
        "f32" => Number::Float(f64::from(f32::from_bits(raw as u32))),
        _ => Number::Float(f64::from_bits(raw)),
    }
}

fn text(number: Number) -> String {
    match number {
        Number::Int(v) => v.to_string(),
        Number::Float(v) => v.to_string(),
    }
}

fn parse(value: &str, kind: &str) -> Result<Number, Fail> {
    let bytes = proto::encode(&Value::from(value), kind)?;
    Ok(decode(&bytes, kind))
}

fn keeps(mode: &str, before: Number, now: Number, tolerance: f64) -> bool {
    let order = match (before, now) {
        (Number::Int(a), Number::Int(b)) => b.cmp(&a),
        (Number::Float(a), Number::Float(b)) => {
            if (b - a).abs() <= tolerance || (a.is_nan() && b.is_nan()) {
                std::cmp::Ordering::Equal
            } else if b > a {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Less
            }
        }
        _ => return false,
    };
    match mode {
        "changed" => order.is_ne(),
        "unchanged" => order.is_eq(),
        "increased" => order.is_gt(),
        _ => order.is_lt(),
    }
}

/// Without `previous`: the current values of `addresses`, or of every aligned
/// slot in address..address+length. With `previous`: those that changed the
/// asked way, with their new values. No state is kept between calls.
fn scan_diff(req: &Value) -> Reply {
    let kind = proto::str_field(req, "type")?;
    let width = width_of(kind)?;
    let tolerance = req.get("tolerance").and_then(Value::as_f64).unwrap_or(0.0).abs();
    let process = Process::open(proto::pid_field(req)?, false)?;
    let limit = proto::u64_field(req, "limit", 1_000, MAX_DIFF_REPLY)?.max(1) as usize;

    let mut wanted: Vec<(u64, Option<Number>)> = Vec::new();
    let mut mode = "snapshot";
    if let Some(previous) = req.get("previous") {
        mode = proto::str_field(req, "mode")?;
        if !["changed", "unchanged", "increased", "decreased"].contains(&mode) {
            return Err(Fail::bad("mode must be changed, unchanged, increased or decreased"));
        }
        let list = previous
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= MAX_ENTRIES)
            .ok_or_else(|| Fail::bad("previous must be a list of 1..=10000 entries"))?;
        for entry in list {
            let address = proto::parse_addr(str_of(entry, "address")?)?;
            wanted.push((address, Some(parse(str_of(entry, "value")?, kind)?)));
        }
    } else if let Some(list) = req.get("addresses") {
        let list = list
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= MAX_ENTRIES)
            .ok_or_else(|| Fail::bad("addresses must be a list of 1..=10000 entries"))?;
        for entry in list {
            let address = proto::parse_addr(entry.as_str().ok_or_else(|| Fail::bad("addresses must be strings"))?)?;
            wanted.push((address, None));
        }
    } else {
        let start = proto::parse_addr(proto::str_field(req, "address")?)?;
        let length = proto::u64_field(req, "length", 0, (MAX_ENTRIES * 8) as u64)?;
        if length < width as u64 {
            return Err(Fail::bad("give previous, addresses, or address with length"));
        }
        for i in 0..(length / width as u64).min(MAX_ENTRIES as u64) {
            wanted.push((start + i * width as u64, None));
        }
    }

    let mut entries = Vec::new();
    let (mut unreadable, mut truncated) = (0u64, false);
    for (address, before) in wanted {
        let mut buf = [0u8; 8];
        if process.read(address, &mut buf[..width]).unwrap_or(0) != width {
            unreadable += 1;
            continue;
        }
        let now = decode(&buf[..width], kind);
        if before.is_some_and(|b| !keeps(mode, b, now, tolerance)) {
            continue;
        }
        if entries.len() == limit {
            truncated = true;
            break;
        }
        let mut entry = json!({ "address": proto::addr(address), "value": text(now) });
        if let Some(b) = before {
            entry["previous"] = Value::from(text(b));
        }
        entries.push(entry);
    }
    Ok(json!({ "mode": mode, "type": kind, "entries": entries, "unreadable": unreadable, "truncated": truncated }))
}

fn str_of<'a>(entry: &'a Value, key: &str) -> Result<&'a str, Fail> {
    entry.get(key).and_then(Value::as_str).ok_or_else(|| Fail::bad(format!("every entry needs a string {key}")))
}

/// Writes a minidump of a process. Same refusals as `write`.
fn dump_create(req: &Value) -> Reply {
    if req.get("onay") != Some(&Value::Bool(true)) {
        return Err(Fail::bad("dump-create needs onay: true"));
    }
    let pid = proto::pid_field(req)?;
    if pid <= 4 || pid == std::process::id() {
        return Err(Fail { code: "access_denied", reason: "refusing to dump a system process or reaplus-mem".into() });
    }
    let path = proto::str_field(req, "path")?;
    let full = req.get("full").and_then(Value::as_bool).unwrap_or(true);
    let overwrite = req.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
    let name = Process::open(pid, false)?.modules()?.first().map(|m| m.name.clone()).unwrap_or_default();
    if name.is_empty() || crate::write::is_protected(&name) {
        return Err(Fail { code: "access_denied", reason: format!("refusing to dump protected process: {name}") });
    }
    let bytes = os::dump(pid, path, full, overwrite)?;
    Ok(json!({ "path": path, "pid": pid, "name": name, "bytes": bytes, "full": full }))
}

struct Entry {
    pid: u32,
    parent: u32,
    name: String,
    threads: u32,
}

#[cfg(windows)]
mod os {
    use super::Entry;
    use crate::proto::Fail;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        MiniDumpWithFullMemory, MiniDumpWithFullMemoryInfo, MiniDumpWithHandleData, MiniDumpWithThreadInfo,
        MiniDumpWithUnloadedModules, MiniDumpWriteDump,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;

    fn failed(what: &str) -> Fail {
        // SAFETY: no preconditions.
        let code = unsafe { GetLastError() };
        Fail {
            code: if code == 5 { "access_denied" } else { "os_error" },
            reason: format!("{what} failed: {}", std::io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn wide(s: &[u16]) -> String {
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        String::from_utf16_lossy(&s[..end])
    }

    pub fn list() -> Result<Vec<Entry>, Fail> {
        // SAFETY: plain call; the result is checked.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(failed("process snapshot"));
        }
        // SAFETY: PROCESSENTRY32W is plain data, valid when zeroed.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: snapshot is open and entry has dwSize set.
        let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
        while more != 0 {
            out.push(Entry {
                pid: entry.th32ProcessID,
                parent: entry.th32ParentProcessID,
                name: wide(&entry.szExeFile),
                threads: entry.cntThreads,
            });
            // SAFETY: as above.
            more = unsafe { Process32NextW(snapshot, &mut entry) };
        }
        // SAFETY: closed exactly once.
        unsafe { CloseHandle(snapshot) };
        Ok(out)
    }

    pub fn details(pid: u32) -> (Option<String>, Option<&'static str>) {
        // SAFETY: a null result is checked.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return (None, None);
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: buf is writable for len characters.
        let path = (unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0)
            .then(|| String::from_utf16_lossy(&buf[..len as usize]));
        let mut wow = 0;
        // SAFETY: valid handle and out pointer.
        let arch = (unsafe { IsWow64Process(handle, &mut wow) } != 0).then_some(if wow != 0 { "x86" } else { "x64" });
        // SAFETY: closed exactly once.
        unsafe { CloseHandle(handle) };
        (path, arch)
    }

    pub fn dump(pid: u32, path: &str, full: bool, overwrite: bool) -> Result<u64, Fail> {
        let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE;
        // SAFETY: a null result is checked.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(failed("OpenProcess"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        let file = options.open(path).map_err(|e| Fail::bad(format!("cannot create {path}: {e}")));
        let result = file.and_then(|file| {
            let mut kind = MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules | MiniDumpWithFullMemoryInfo | MiniDumpWithHandleData;
            if full {
                kind |= MiniDumpWithFullMemory;
            }
            // SAFETY: both handles are open; the optional stream pointers are null.
            let ok = unsafe {
                MiniDumpWriteDump(
                    handle,
                    pid,
                    file.as_raw_handle(),
                    kind,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                let fail = failed("MiniDumpWriteDump");
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(fail);
            }
            file.metadata().map(|m| m.len()).map_err(|e| Fail::bad(format!("cannot stat dump: {e}")))
        });
        // SAFETY: closed exactly once.
        unsafe { CloseHandle(handle) };
        result
    }
}

#[cfg(not(windows))]
mod os {
    use super::Entry;
    use crate::proto::Fail;

    pub fn list() -> Result<Vec<Entry>, Fail> {
        Err(Fail::unsupported("process listing is Windows only"))
    }
    pub fn details(_pid: u32) -> (Option<String>, Option<&'static str>) {
        (None, None)
    }
    pub fn dump(_pid: u32, _path: &str, _full: bool, _overwrite: bool) -> Result<u64, Fail> {
        Err(Fail::unsupported("minidumps are Windows only"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_values() {
        let n = |v| parse(v, "i32").unwrap();
        assert!(keeps("increased", n("1"), n("2"), 0.0));
        assert!(keeps("decreased", n("1"), n("-2"), 0.0));
        assert!(keeps("unchanged", n("7"), n("7"), 0.0));
        let f = |v| parse(v, "f32").unwrap();
        assert!(keeps("unchanged", f("1.5"), f("1.5001"), 0.01));
        assert!(keeps("changed", f("1.5"), f("1.6"), 0.01));
    }

    #[test]
    fn refuses_dump_without_approval() {
        let req = json!({ "pid": 4, "path": "x.dmp" });
        assert_eq!(dump_create(&req).unwrap_err().code, "invalid_argument");
        let mut approved = req.clone();
        approved["onay"] = Value::Bool(true);
        assert_eq!(dump_create(&approved).unwrap_err().code, "access_denied");
    }

    #[cfg(windows)]
    #[test]
    fn lists_itself_and_resolves_an_export() {
        let me = std::process::id();
        let listed = processes(&json!({ "limit": 2000 })).unwrap();
        assert!(listed["processes"].as_array().unwrap().iter().any(|p| p["pid"] == me));
        let found = resolve(&json!({ "pid": me, "module": "kernel32.dll", "export": "GetTickCount" })).unwrap();
        assert!(found["address"].as_str().unwrap().starts_with("0x"));
    }
}
