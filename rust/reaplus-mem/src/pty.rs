//! `pty-run`: run a program under a Windows pseudo console (ConPTY).
use crate::proto::{self, Fail, Reply};
use serde_json::{json, Value};

const MAX_CAPTURE: usize = 128 * 1024;
const MAX_TIMEOUT_MS: u64 = 60_000;

pub fn run(req: &Value) -> Reply {
    let program = proto::str_field(req, "program")?;
    let args: Vec<&str> = match req.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| Fail::bad("args must be a list of strings"))?,
    };
    let timeout = proto::u64_field(req, "timeout_ms", 10_000, MAX_TIMEOUT_MS)?;
    if program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(Fail::bad("program and args may not contain NUL"));
    }
    let outcome = os::run(&command_line(program, &args), timeout as u32)?;
    Ok(json!({
        "exit_code": outcome.exit_code,
        "output": String::from_utf8_lossy(&outcome.output),
        "truncated": outcome.truncated,
        "timed_out": outcome.timed_out,
    }))
}

/// Quoting that CommandLineToArgvW reverses.
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            other => {
                out.push_str(&"\\".repeat(slashes));
                out.push(other);
                slashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

fn command_line(program: &str, args: &[&str]) -> String {
    std::iter::once(program).chain(args.iter().copied()).map(quote).collect::<Vec<_>>().join(" ")
}

pub struct Outcome {
    exit_code: Option<u32>,
    output: Vec<u8>,
    truncated: bool,
    timed_out: bool,
}

#[cfg(windows)]
mod os {
    use super::{Outcome, MAX_CAPTURE};
    use crate::proto::Fail;
    use std::io::Read;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::Console::*;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::*;

    fn failed(what: &str) -> Fail {
        Fail { code: "os_error", reason: format!("{what} failed: {}", std::io::Error::last_os_error()) }
    }

    fn pipe() -> Result<(HANDLE, HANDLE), Fail> {
        let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: both out pointers are valid.
        if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) } == 0 {
            return Err(failed("CreatePipe"));
        }
        Ok((read, write))
    }

    pub fn run(command_line: &str, timeout_ms: u32) -> Result<Outcome, Fail> {
        let (input_read, input_write) = pipe()?;
        let (output_read, output_write) = pipe()?;
        let mut console: HPCON = 0;
        // SAFETY: the pipe handles are open and console is a valid out pointer.
        let made = unsafe { CreatePseudoConsole(COORD { X: 1000, Y: 50 }, input_read, output_write, 0, &mut console) };
        // SAFETY: the console keeps its own duplicates.
        unsafe {
            CloseHandle(input_read);
            CloseHandle(output_write);
        }
        if made != 0 {
            return Err(Fail::unsupported(format!("CreatePseudoConsole failed (0x{made:x}); needs Windows 10 1809 or later")));
        }

        // Drain the output on its own thread, or a full pipe would stall the program.
        // SAFETY: output_read is owned by this File from here on.
        let mut reader = unsafe { std::fs::File::from_raw_handle(output_read) };
        let drain = std::thread::spawn(move || {
            let (mut kept, mut truncated, mut chunk) = (Vec::new(), false, [0u8; 4096]);
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let room = MAX_CAPTURE.saturating_sub(kept.len()).min(n);
                kept.extend_from_slice(&chunk[..room]);
                truncated |= room < n;
            }
            (kept, truncated)
        });

        let result = spawn(command_line, console, timeout_ms);
        // SAFETY: closed once; this ends the output pipe and so the drain thread.
        unsafe {
            ClosePseudoConsole(console);
            CloseHandle(input_write);
        }
        let (output, truncated) = drain.join().unwrap_or_default();
        let (exit_code, timed_out) = result?;
        Ok(Outcome { exit_code, output, truncated, timed_out })
    }

    fn spawn(command_line: &str, console: HPCON, timeout_ms: u32) -> Result<(Option<u32>, bool), Fail> {
        let mut size = 0usize;
        // SAFETY: the first call only reports the needed size.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        let mut storage = vec![0u64; size.div_ceil(8)];
        let list = storage.as_mut_ptr().cast();
        // SAFETY: storage is large enough and aligned.
        if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
            return Err(failed("InitializeProcThreadAttributeList"));
        }
        // SAFETY: for this attribute the value is the console handle itself.
        let set = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console as *const std::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        // SAFETY: plain data, valid when zeroed.
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        // Null standard handles: otherwise the child inherits this program's pipes.
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.lpAttributeList = list;
        // SAFETY: plain data, valid when zeroed.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let mut wide: Vec<u16> = command_line.encode_utf16().chain(Some(0)).collect();
        // SAFETY: wide is a writable NUL-terminated buffer; the other pointers are valid or null.
        let created = set != 0
            && unsafe {
                CreateProcessW(
                    std::ptr::null(),
                    wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    std::ptr::null(),
                    std::ptr::null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            } != 0;
        let error = (!created).then(|| failed("CreateProcess"));
        // SAFETY: the list was initialized above.
        unsafe { DeleteProcThreadAttributeList(list) };
        if let Some(fail) = error {
            return Err(fail);
        }
        // SAFETY: the process handle is open until closed below.
        let timed_out = unsafe { WaitForSingleObject(info.hProcess, timeout_ms) } != WAIT_OBJECT_0;
        let mut code = 0u32;
        // SAFETY: as above.
        unsafe {
            if timed_out {
                TerminateProcess(info.hProcess, 1);
                WaitForSingleObject(info.hProcess, 2_000);
            }
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        }
        // Let the console flush what the program wrote last.
        std::thread::sleep(std::time::Duration::from_millis(100));
        Ok(((!timed_out).then_some(code), timed_out))
    }
}

#[cfg(not(windows))]
mod os {
    use super::Outcome;
    use crate::proto::Fail;

    pub fn run(_command_line: &str, _timeout_ms: u32) -> Result<Outcome, Fail> {
        Err(Fail::unsupported("pty-run uses the Windows pseudo console"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_like_the_c_runtime_expects() {
        assert_eq!(command_line("a.exe", &["x y", "", "q\"q", "c:\\d\\"]), "a.exe \"x y\" \"\" \"q\\\"q\" c:\\d\\");
    }

    #[cfg(windows)]
    #[test]
    fn captures_console_output() {
        let reply = run(&json!({ "program": "cmd.exe", "args": ["/c", "echo pty-works"] })).unwrap();
        assert!(reply["output"].as_str().unwrap().contains("pty-works"), "{reply}");
        assert_eq!(reply["exit_code"], 0);
    }
}
