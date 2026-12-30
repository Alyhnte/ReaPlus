//! Windows minidump (MDMP) reader: `dump-info` and `dump-scan`.
//! The file is untrusted: every offset and size is checked against the file
//! length, and memory contents are read in chunks, never all at once.
use crate::proto::{addr, parse_pattern, str_field, u64_field, Fail, Reply};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const THREAD_LIST: u32 = 3;
const MODULE_LIST: u32 = 4;
const MEMORY_LIST: u32 = 5;
const SYSTEM_INFO: u32 = 7;
const MEMORY64_LIST: u32 = 9;

const MAX_STREAMS: u32 = 4096;
const MAX_MODULES: u64 = 65536;
const MAX_RANGES: u64 = 1 << 20;
const MAX_NAME_BYTES: u64 = 65534;
/// All module names together; a larger reply would be refused anyway.
const MAX_NAME_TOTAL: u64 = 2 * 1024 * 1024;
const CHUNK: u64 = 256 * 1024;

pub fn run(cmd: &str, req: &Value) -> Reply {
    let path = str_field(req, "path")?;
    match cmd {
        "dump-info" => info(&mut Dump::open(path)?),
        "dump-scan" => {
            // Validate the request before touching the file.
            let pattern = parse_pattern(str_field(req, "pattern")?)?;
            let limit = u64_field(req, "limit", 100, 10_000)? as usize;
            scan(&mut Dump::open(path)?, &pattern, limit)
        }
        other => Err(Fail::bad(format!("unknown command: {other}"))),
    }
}

fn corrupt(what: &str) -> Fail {
    Fail::bad(format!("corrupt or truncated minidump: {what}"))
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

#[derive(Clone, Copy)]
struct Stream {
    kind: u32,
    size: u64,
    rva: u64,
}

/// One run of target memory and where its bytes sit in the file.
struct Range {
    start: u64,
    size: u64,
    offset: u64,
}

struct Dump {
    file: File,
    len: u64,
    streams: Vec<Stream>,
}

impl Dump {
    fn open(path: &str) -> Result<Dump, Fail> {
        let cannot = |e: std::io::Error| Fail::bad(format!("cannot open dump: {e}"));
        // Checked before opening: opening a pipe or device could block.
        if !std::fs::metadata(path).map_err(cannot)?.is_file() {
            return Err(Fail::bad("dump path is not a regular file"));
        }
        let file = File::open(path).map_err(cannot)?;
        let len = file.metadata().map_err(cannot)?.len();
        let mut dump = Dump { file, len, streams: Vec::new() };

        let header = dump.bytes(0, 32)?;
        if &header[..4] != b"MDMP" {
            return Err(Fail::bad("not a minidump (no MDMP signature)"));
        }
        let count = le32(&header, 8);
        if count > MAX_STREAMS {
            return Err(corrupt("too many streams"));
        }
        let directory = dump.bytes(u64::from(le32(&header, 12)), u64::from(count) * 12)?;
        dump.streams = directory
            .chunks_exact(12)
            .map(|e| Stream { kind: le32(e, 0), size: u64::from(le32(e, 4)), rva: u64::from(le32(e, 8)) })
            .collect();
        Ok(dump)
    }

    fn check(&self, offset: u64, size: u64) -> Result<(), Fail> {
        match offset.checked_add(size) {
            Some(end) if end <= self.len => Ok(()),
            _ => Err(corrupt("data points past the end of the file")),
        }
    }

    fn fill(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Fail> {
        self.check(offset, out.len() as u64)?;
        self.file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.file.read_exact(out))
            .map_err(|e| Fail::bad(format!("cannot read dump: {e}")))
    }

    /// Only for metadata: callers bound `size` before asking.
    fn bytes(&mut self, offset: u64, size: u64) -> Result<Vec<u8>, Fail> {
        self.check(offset, size)?;
        let mut out = vec![0; size as usize];
        self.fill(offset, &mut out)?;
        Ok(out)
    }

    fn stream(&self, kind: u32) -> Option<Stream> {
        self.streams.iter().find(|s| s.kind == kind).copied()
    }

    /// A stream holding a u32 count followed by `count` fixed-size entries.
    /// Returns the count and the file offset of the first entry.
    fn list(&mut self, s: Stream, entry: u64, max: u64) -> Result<(u64, u64), Fail> {
        if s.size < 4 {
            return Err(corrupt("list stream too short"));
        }
        let count = u64::from(le32(&self.bytes(s.rva, 4)?, 0));
        if count > max || 4 + count * entry > s.size {
            return Err(corrupt("list count does not fit its stream"));
        }
        // Some writers pad the count to 8 bytes.
        let header = if s.size == 8 + count * entry { 8 } else { 4 };
        self.check(s.rva, header + count * entry)?;
        Ok((count, s.rva + header))
    }

    fn arch(&mut self) -> Result<&'static str, Fail> {
        let Some(s) = self.stream(SYSTEM_INFO) else { return Ok("unknown") };
        if s.size < 2 {
            return Err(corrupt("system info too short"));
        }
        Ok(match le16(&self.bytes(s.rva, 2)?, 0) {
            0 => "x86",
            5 => "arm",
            6 => "ia64",
            9 => "x64",
            12 => "arm64",
            _ => "unknown",
        })
    }

    fn threads(&mut self) -> Result<u64, Fail> {
        match self.stream(THREAD_LIST) {
            Some(s) => Ok(self.list(s, 48, MAX_RANGES)?.0),
            None => Ok(0),
        }
    }

    fn modules(&mut self) -> Result<Vec<Value>, Fail> {
        let Some(s) = self.stream(MODULE_LIST) else { return Ok(Vec::new()) };
        let (count, first) = self.list(s, 108, MAX_MODULES)?;
        let mut names = 0;
        let mut out = Vec::new();
        for i in 0..count {
            let m = self.bytes(first + i * 108, 24)?;
            let rva = u64::from(le32(&m, 20));
            let size = u64::from(le32(&self.bytes(rva, 4)?, 0));
            names += size;
            if size > MAX_NAME_BYTES || size % 2 != 0 || names > MAX_NAME_TOTAL {
                return Err(corrupt("bad module name length"));
            }
            let wide: Vec<u16> = self.bytes(rva + 4, size)?.chunks_exact(2).map(|c| le16(c, 0)).collect();
            let path = String::from_utf16_lossy(&wide);
            let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
            out.push(json!({ "name": name, "base": addr(le64(&m, 0)), "size": le32(&m, 8) }));
        }
        Ok(out)
    }

    /// Memory from both list streams, sorted by address and without overlaps.
    fn ranges(&mut self) -> Result<Vec<Range>, Fail> {
        let mut all = Vec::new();
        if let Some(s) = self.stream(MEMORY64_LIST) {
            if s.size < 16 {
                return Err(corrupt("memory list too short"));
            }
            let head = self.bytes(s.rva, 16)?;
            let (count, mut offset) = (le64(&head, 0), le64(&head, 8));
            if count > MAX_RANGES || 16 + count * 16 > s.size {
                return Err(corrupt("memory range count does not fit its stream"));
            }
            for e in self.bytes(s.rva + 16, count * 16)?.chunks_exact(16) {
                let size = le64(e, 8);
                self.check(offset, size)?;
                all.push(Range { start: le64(e, 0), size, offset });
                offset += size;
            }
        }
        if let Some(s) = self.stream(MEMORY_LIST) {
            let (count, first) = self.list(s, 16, MAX_RANGES)?;
            for e in self.bytes(first, count * 16)?.chunks_exact(16) {
                let (size, offset) = (u64::from(le32(e, 8)), u64::from(le32(e, 12)));
                self.check(offset, size)?;
                all.push(Range { start: le64(e, 0), size, offset });
            }
        }
        if all.iter().any(|r| r.start.checked_add(r.size).is_none()) {
            return Err(corrupt("memory range wraps the address space"));
        }
        all.sort_by_key(|r| r.start);
        let mut end = 0;
        all.retain_mut(|r| {
            let cut = end.max(r.start) - r.start;
            if cut >= r.size {
                return false;
            }
            r.start += cut;
            r.offset += cut;
            r.size -= cut;
            end = r.start + r.size;
            true
        });
        Ok(all)
    }
}

fn info(dump: &mut Dump) -> Reply {
    let ranges = dump.ranges()?;
    let bytes = ranges.iter().try_fold(0u64, |sum, r| sum.checked_add(r.size));
    Ok(json!({
        "modules": dump.modules()?,
        "threads": dump.threads()?,
        "regions": ranges.len(),
        "bytes": bytes.ok_or_else(|| corrupt("memory total overflows"))?,
        "arch": dump.arch()?,
    }))
}

fn scan(dump: &mut Dump, pattern: &[Option<u8>], limit: usize) -> Reply {
    // parse_pattern guarantees at least one fixed byte.
    let (skip, lead) = pattern
        .iter()
        .enumerate()
        .find_map(|(i, b)| b.map(|b| (i, b)))
        .ok_or_else(|| Fail::bad("pattern has no fixed byte"))?;
    let keep = pattern.len() - 1;
    let mut matches = Vec::new();
    let mut truncated = false;
    // `buf` starts with the tail of the previous chunk so that matches crossing
    // a chunk or an adjacent range are found exactly once.
    let mut buf: Vec<u8> = Vec::new();
    let mut next = None;

    'ranges: for r in dump.ranges()? {
        if next != Some(r.start) {
            buf.clear();
        }
        next = Some(r.start + r.size);
        let mut done = 0;
        while done < r.size {
            let take = CHUNK.min(r.size - done) as usize;
            let tail = buf.len();
            buf.resize(tail + take, 0);
            dump.fill(r.offset + done, &mut buf[tail..])?;
            // Address of buf[0]; the tail lies just below the new bytes.
            let base = r.start + done - tail as u64;
            done += take as u64;

            let starts = buf.len().saturating_sub(keep);
            let mut at = 0;
            while at < starts {
                let Some(hit) = buf[at + skip..starts + skip].iter().position(|&b| b == lead) else { break };
                at += hit;
                if pattern.iter().zip(&buf[at..]).all(|(p, &b)| p.is_none_or(|p| p == b)) {
                    if matches.len() == limit {
                        truncated = true;
                        break 'ranges;
                    }
                    matches.push(addr(base + at as u64));
                }
                at += 1;
            }
            buf.drain(..starts);
        }
    }
    Ok(json!({ "matches": matches, "truncated": truncated }))
}
