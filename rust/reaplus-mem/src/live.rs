//! Live process reading: `regions`, `modules`, `read`. Windows only.
use crate::proto::{self, Fail, Reply};
use serde_json::{json, Value};

const MAX_READ: u64 = 64 * 1024;
/// Room left in a 1 MiB reply for the fields around a list.
const LIST_BUDGET: usize = proto::MAX_OUTPUT - 1024;

/// One committed region of the target's address space.
#[derive(Debug, Clone)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    /// "r--", "rw-", "r-x", "rwx", "--x" or "---". Copy-on-write counts as writable.
    pub protect: &'static str,
    /// Guard page: touching it raises an exception in the target, so it is never read.
    pub guard: bool,
    /// "image", "mapped" or "private".
    pub kind: &'static str,
}

impl Region {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn readable(&self) -> bool {
        !self.guard && self.protect != "---"
    }
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub path: String,
}

pub use os::Process;

pub fn run(cmd: &str, req: &Value) -> Reply {
    let pid = proto::pid_field(req)?;
    match cmd {
        "regions" => {
            let regions = Process::open(pid, false)?.regions()?;
            let (list, truncated) = capped(regions.iter().map(|r| {
                let mut v = json!({ "base": proto::addr(r.base), "size": r.size, "protect": r.protect, "type": r.kind });
                if r.guard {
                    v["guard"] = Value::Bool(true);
                }
                v
            }));
            Ok(json!({ "regions": list, "truncated": truncated }))
        }
        "modules" => {
            let modules = Process::open(pid, false)?.modules()?;
            let (list, truncated) = capped(
                modules.iter().map(|m| json!({ "name": m.name, "base": proto::addr(m.base), "size": m.size, "path": m.path })),
            );
            Ok(json!({ "modules": list, "truncated": truncated }))
        }
        "read" => {
            let address = proto::parse_addr(proto::str_field(req, "address")?)?;
            let length = proto::u64_field(req, "length", 0, MAX_READ)?;
            if length == 0 {
                return Err(Fail::bad(format!("length must be an integer in 1..={MAX_READ}")));
            }
            let mut buf = vec![0u8; length as usize];
            let n = Process::open(pid, false)?.read(address, &mut buf)?;
            if req.get("as").and_then(Value::as_str) == Some("strings") {
                let min_len = proto::u64_field(req, "min_len", 4, 256)?.max(2) as usize;
                let (list, truncated) = capped(proto::strings(&buf[..n], min_len, 10_000).into_iter().map(|(at, encoding, text)| {
                    json!({ "address": proto::addr(address + at as u64), "encoding": encoding, "text": text })
                }));
                return Ok(json!({ "address": proto::addr(address), "strings": list, "truncated": truncated, "length": n }));
            }
            Ok(json!({ "address": proto::addr(address), "hex": proto::to_hex(&buf[..n]), "length": n }))
        }
        other => Err(Fail::bad(format!("unknown command: {other}"))),
    }
}

/// Keeps entries while the serialized list still fits in one reply.
fn capped(items: impl Iterator<Item = Value>) -> (Vec<Value>, bool) {
    let mut used = 0;
    let mut out = Vec::new();
    for item in items {
        used += item.to_string().len() + 1;
        if used > LIST_BUDGET {
            return (out, true);
        }
        out.push(item);
    }
    (out, false)
}

#[cfg(windows)]
mod os {
    use super::{Module, Region};
    use crate::proto::Fail;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Memory::*;
    use windows_sys::Win32::System::Threading::*;

    const PAGE: u64 = 0x1000;

    /// An open target process. The handle is closed on drop.
    pub struct Process {
        handle: HANDLE,
        pid: u32,
        is_64bit: bool,
    }

    // SAFETY: a process handle may be used from any thread; Process has no other shared state.
    unsafe impl Send for Process {}
    unsafe impl Sync for Process {}

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenProcess and is closed only here.
            unsafe { CloseHandle(self.handle) };
        }
    }

    fn os_fail(what: &str, err: u32) -> Fail {
        let code = match err {
            ERROR_ACCESS_DENIED => "access_denied",
            _ => "os_error",
        };
        Fail { code, reason: format!("{what} failed: {}", std::io::Error::from_raw_os_error(err as i32)) }
    }

    fn last_error() -> u32 {
        // SAFETY: no preconditions.
        unsafe { GetLastError() }
    }

    fn gone(pid: u32) -> Fail {
        Fail { code: "not_found", reason: format!("no running process with pid {pid}") }
    }

    fn wow64(handle: HANDLE) -> Result<bool, Fail> {
        let mut flag = 0;
        // SAFETY: handle is a process handle and flag is a valid out pointer.
        if unsafe { IsWow64Process(handle, &mut flag) } == 0 {
            return Err(os_fail("IsWow64Process", last_error()));
        }
        Ok(flag != 0)
    }

    fn wide(s: &[u16]) -> String {
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        String::from_utf16_lossy(&s[..end])
    }

    fn protection(p: u32) -> &'static str {
        match p & 0xff {
            PAGE_READONLY => "r--",
            PAGE_READWRITE | PAGE_WRITECOPY => "rw-",
            PAGE_EXECUTE => "--x",
            PAGE_EXECUTE_READ => "r-x",
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => "rwx",
            _ => "---",
        }
    }

    impl Process {
        /// `write` additionally asks for the rights WriteProcessMemory and VirtualProtectEx need.
        pub fn open(pid: u32, write: bool) -> Result<Self, Fail> {
            let mut access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
            if write {
                access |= PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
            }
            // SAFETY: plain call; a null result is checked.
            let handle = unsafe { OpenProcess(access, 0, pid) };
            if handle.is_null() {
                return Err(match last_error() {
                    ERROR_INVALID_PARAMETER => gone(pid),
                    e => os_fail("OpenProcess", e),
                });
            }
            let mut process = Process { handle, pid, is_64bit: false };
            let mut exit = 0;
            // SAFETY: handle is open and exit is a valid out pointer.
            if unsafe { GetExitCodeProcess(handle, &mut exit) } != 0 && exit != STILL_ACTIVE as u32 {
                return Err(gone(pid));
            }
            // A 64-bit OS runs 32-bit targets under WOW64. SAFETY: pseudo handle, always valid.
            let os_64bit = cfg!(target_pointer_width = "64") || wow64(unsafe { GetCurrentProcess() })?;
            process.is_64bit = os_64bit && !wow64(handle)?;
            Ok(process)
        }

        #[allow(dead_code)] // for the scan and write commands
        pub fn is_64bit(&self) -> bool {
            self.is_64bit
        }

        /// Borrowed handle for calls this type does not wrap. Do not close it.
        #[allow(dead_code)] // for the write command
        pub fn raw_handle(&self) -> HANDLE {
            self.handle
        }

        /// The region (of any state) that contains `address`; None past the end of user space.
        fn query(&self, address: u64) -> Option<MEMORY_BASIC_INFORMATION> {
            let address = usize::try_from(address).ok()?;
            // SAFETY: MEMORY_BASIC_INFORMATION is plain data, valid when zeroed.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
            // SAFETY: info is a writable buffer of the size passed; address is only inspected.
            let got = unsafe { VirtualQueryEx(self.handle, address as *const c_void, &mut info, size) };
            (got != 0).then_some(info)
        }

        fn region(info: &MEMORY_BASIC_INFORMATION) -> Region {
            Region {
                base: info.BaseAddress as usize as u64,
                size: info.RegionSize as u64,
                protect: protection(info.Protect),
                guard: info.Protect & PAGE_GUARD != 0,
                kind: match info.Type {
                    MEM_IMAGE => "image",
                    MEM_MAPPED => "mapped",
                    _ => "private",
                },
            }
        }

        /// All committed regions in address order. Free and reserved ranges hold no data and are left out.
        pub fn regions(&self) -> Result<Vec<Region>, Fail> {
            let mut out = Vec::new();
            let mut address = 0u64;
            while let Some(info) = self.query(address) {
                if info.State == MEM_COMMIT {
                    out.push(Self::region(&info));
                }
                let next = (info.BaseAddress as usize as u64).saturating_add(info.RegionSize as u64);
                if next <= address {
                    break;
                }
                address = next;
            }
            if out.is_empty() {
                return Err(os_fail("VirtualQueryEx", last_error()));
            }
            Ok(out)
        }

        /// How many of `len` bytes from `address` are committed, accessible and not guarded.
        fn readable_len(&self, address: u64, len: u64) -> u64 {
            let want = address.saturating_add(len);
            let mut at = address;
            while at < want {
                let Some(info) = self.query(at) else { break };
                if info.State != MEM_COMMIT || !Self::region(&info).readable() {
                    break;
                }
                let next = (info.BaseAddress as usize as u64).saturating_add(info.RegionSize as u64);
                if next <= at {
                    break;
                }
                at = next;
            }
            at.min(want) - address
        }

        fn copy(&self, address: u64, buf: &mut [u8]) -> (bool, usize) {
            let mut done = 0;
            // SAFETY: buf is writable for buf.len() bytes; the remote address is validated by the kernel.
            let ok = unsafe {
                ReadProcessMemory(
                    self.handle,
                    address as usize as *const c_void,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut done,
                )
            };
            (ok != 0, done)
        }

        /// Reads from `address` and returns how many leading bytes of `buf` were filled. The count is
        /// short when the range runs into unreadable memory; reading nothing at all is an error.
        /// Guard and no-access pages are not touched.
        pub fn read(&self, address: u64, buf: &mut [u8]) -> Result<usize, Fail> {
            if buf.is_empty() {
                return Ok(0);
            }
            if usize::try_from(address).is_err() {
                return Err(Fail::unsupported("this 32-bit build cannot address memory above 4 GiB"));
            }
            let len = self.readable_len(address, buf.len() as u64) as usize;
            let unreadable = || Fail {
                code: "read_failed",
                reason: format!("memory at 0x{address:x} is not readable (free, reserved, no-access or guard page)"),
            };
            if len == 0 {
                return Err(unreadable());
            }
            if let (true, done) = self.copy(address, &mut buf[..len]) {
                return Ok(done);
            }
            // The target changed its mapping meanwhile: keep the pages that still read.
            let mut done = 0;
            while done < len {
                let at = address + done as u64;
                let step = ((PAGE - at % PAGE) as usize).min(len - done);
                let (ok, got) = self.copy(at, &mut buf[done..done + step]);
                done += if ok { step } else { got };
                if !ok {
                    break;
                }
            }
            if done == 0 {
                return Err(unreadable());
            }
            Ok(done)
        }

        /// Loaded modules. For a 32-bit target this includes the 64-bit WOW64 layer's modules.
        pub fn modules(&self) -> Result<Vec<Module>, Fail> {
            let mut tries = 0;
            let snapshot = loop {
                // SAFETY: plain call; the result is checked.
                let s = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid) };
                if s != INVALID_HANDLE_VALUE {
                    break s;
                }
                let err = last_error();
                tries += 1;
                // ERROR_BAD_LENGTH: the module list changed during the snapshot; documented as retryable.
                if err != ERROR_BAD_LENGTH || tries >= 50 {
                    return Err(os_fail("module snapshot", err));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            };
            // SAFETY: MODULEENTRY32W is plain data, valid when zeroed.
            let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            let mut out = Vec::new();
            // SAFETY: snapshot is open and entry has dwSize set.
            let mut more = unsafe { Module32FirstW(snapshot, &mut entry) };
            while more != 0 {
                out.push(Module {
                    name: wide(&entry.szModule),
                    base: entry.modBaseAddr as usize as u64,
                    size: u64::from(entry.modBaseSize),
                    path: wide(&entry.szExePath),
                });
                // SAFETY: as above.
                more = unsafe { Module32NextW(snapshot, &mut entry) };
            }
            let err = last_error();
            // SAFETY: snapshot is closed exactly once.
            unsafe { CloseHandle(snapshot) };
            if err != ERROR_NO_MORE_FILES {
                return Err(os_fail("module enumeration", err));
            }
            Ok(out)
        }
    }
}

#[cfg(not(windows))]
mod os {
    use super::{Module, Region};
    use crate::proto::Fail;

    /// Never constructed outside Windows; `open` reports capability_unsupported.
    pub struct Process {
        never: std::convert::Infallible,
    }

    impl Process {
        pub fn open(_pid: u32, _write: bool) -> Result<Self, Fail> {
            Err(Fail::unsupported("live process memory is only supported on Windows"))
        }
        #[allow(dead_code)]
        pub fn is_64bit(&self) -> bool {
            match self.never {}
        }
        pub fn regions(&self) -> Result<Vec<Region>, Fail> {
            match self.never {}
        }
        pub fn modules(&self) -> Result<Vec<Module>, Fail> {
            match self.never {}
        }
        pub fn read(&self, _address: u64, _buf: &mut [u8]) -> Result<usize, Fail> {
            match self.never {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_capped_below_one_mib() {
        let item = json!({ "path": "x".repeat(1000) });
        let (list, truncated) = capped(std::iter::repeat(item).take(2000));
        assert!(truncated && !list.is_empty());
        assert!(Value::Array(list).to_string().len() < proto::MAX_OUTPUT);
    }

    #[cfg(windows)]
    #[test]
    fn detects_bitness_of_own_children() {
        use std::io::Read;
        use std::process::{Command, Stdio};

        let root = std::env::var("SystemRoot").unwrap();
        for (dir, wide) in [("System32", true), ("SysWOW64", false)] {
            // cmd waits on the open stdin pipe; its banner shows that loading has finished.
            let mut child = Command::new(format!("{root}\\{dir}\\cmd.exe"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let _ = child.stdout.as_mut().unwrap().read(&mut [0u8; 1]);
            let bits = Process::open(child.id(), false).map(|p| p.is_64bit());
            let writable = Process::open(child.id(), true).is_ok();
            child.kill().unwrap();
            child.wait().unwrap();
            assert_eq!(bits.map_err(|e| e.reason), Ok(wide), "{dir}");
            assert!(writable);
        }
    }
}
