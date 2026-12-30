//! Pattern and pointer-chain search in a live process: `scan` and `pointers`.
//! Memory is read in chunks on a few threads; the target is never loaded whole.
use crate::live::{Module, Process, Region};
use crate::proto::{self, Fail, Reply};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

const CHUNK: u64 = 1 << 20;
const PAGE: u64 = 0x1000;
const MAX_THREADS: usize = 4;
const MAX_LIMIT: u64 = 10_000;
const MAX_DEPTH: u64 = 5;
const MAX_OFFSET: u64 = 0x10000;
/// Nodes one pointer slot may lead to: the nearest ones above its value.
const FANOUT: usize = 4;
/// Per level. Together with MAX_DEPTH these bound the memory `pointers` keeps.
const MAX_STATIC_HITS: usize = 40_000;
const MAX_HEAP_HITS: usize = 200_000;
/// Room left in a 1 MiB reply for the fields around the chain list.
const LIST_BUDGET: usize = proto::MAX_OUTPUT - 1024;
/// Parent of a slot that points straight at the requested address.
const TARGET: u32 = u32::MAX;

pub fn run(cmd: &str, req: &Value) -> Reply {
    let pid = proto::pid_field(req)?;
    let limit = proto::u64_field(req, "limit", 100, MAX_LIMIT)? as usize;
    match cmd {
        "scan" => {
            if req.get("tolerance").is_some_and(|t| !t.is_null()) {
                return near(req, limit);
            }
            let pattern = proto::pattern_of(req)?;
            let protect = protect_filter(req)?;
            let process = Process::open(pid, false)?;
            if let Some(list) = req.get("addresses") {
                return refine(&process, &pattern, list, limit);
            }
            let mut regions = process.regions()?;
            if let Some(name) = req.get("module").and_then(Value::as_str) {
                regions = within_module(&process.modules()?, regions, name)?;
            }
            scan(&process, &regions, &pattern, protect, limit)
        }
        "pointers" => {
            let target = proto::parse_addr(proto::str_field(req, "address")?)?;
            let depth = proto::u64_field(req, "depth", 3, MAX_DEPTH)?;
            if depth == 0 {
                return Err(Fail::bad(format!("depth must be an integer in 1..={MAX_DEPTH}")));
            }
            let max_offset = proto::u64_field(req, "max_offset", 0x1000, MAX_OFFSET)?;
            pointers(&Process::open(pid, false)?, target, depth as u32, max_offset, limit)
        }
        other => Err(Fail::bad(format!("unknown command: {other}"))),
    }
}

/// f32/f64 values within `tolerance` of `value`, at naturally aligned addresses.
fn near(req: &Value, limit: usize) -> Reply {
    let kind = proto::str_field(req, "type")?;
    let width = match kind {
        "f32" => 4,
        "f64" => 8,
        _ => return Err(Fail::bad("tolerance applies to type f32 or f64")),
    };
    let target = match req.get("value") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.parse::<f64>().ok(),
        _ => None,
    }
    .ok_or_else(|| Fail::bad("tolerance needs a numeric value"))?;
    let tolerance = req.get("tolerance").and_then(Value::as_f64).filter(|t| *t >= 0.0).ok_or_else(|| Fail::bad("tolerance must be >= 0"))?;
    let close = move |raw: &[u8]| {
        let v = if raw.len() == 4 {
            f64::from(f32::from_le_bytes(raw.try_into().unwrap()))
        } else {
            f64::from_le_bytes(raw.try_into().unwrap())
        };
        (v - target).abs() <= tolerance
    };
    let protect = protect_filter(req)?;
    let process = Process::open(proto::pid_field(req)?, false)?;

    if let Some(list) = req.get("addresses") {
        let list = list
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= MAX_LIMIT as usize)
            .ok_or_else(|| Fail::bad("addresses must be a list of 1..=10000 entries"))?;
        let mut matches = Vec::new();
        let (mut scanned, mut skipped) = (0u64, 0u64);
        for entry in list {
            let address = proto::parse_addr(entry.as_str().ok_or_else(|| Fail::bad("addresses must be strings"))?)?;
            let mut buf = vec![0u8; width];
            if process.read(address, &mut buf).unwrap_or(0) != width {
                skipped += width as u64;
                continue;
            }
            scanned += width as u64;
            if close(&buf) && matches.len() < limit {
                matches.push(proto::addr(address));
            }
        }
        return Ok(json!({ "matches": matches, "truncated": false, "scanned_bytes": scanned, "skipped_bytes": skipped }));
    }

    let mut regions = process.regions()?;
    if let Some(name) = req.get("module").and_then(Value::as_str) {
        regions = within_module(&process.modules()?, regions, name)?;
    }
    let (runs, unreadable) = runs(&regions, protect);
    let found = AtomicUsize::new(0);
    let matches = Mutex::new(Vec::new());
    let (scanned, skipped) = sweep(
        &process,
        &runs,
        width - 1,
        || found.load(Relaxed) > limit,
        |piece| {
            let first = (width - (piece.address as usize % width)) % width;
            let mut local = Vec::new();
            let mut at = first;
            while at < piece.own && at + width <= piece.data.len() && local.len() <= limit {
                if close(&piece.data[at..at + width]) {
                    local.push(piece.address + at as u64);
                }
                at += width;
            }
            if !local.is_empty() {
                found.fetch_add(local.len(), Relaxed);
                matches.lock().unwrap().append(&mut local);
            }
        },
    );
    let mut matches = matches.into_inner().unwrap();
    matches.sort_unstable();
    let truncated = matches.len() > limit;
    matches.truncate(limit);
    Ok(json!({
        "matches": matches.into_iter().map(proto::addr).collect::<Vec<_>>(),
        "truncated": truncated,
        "scanned_bytes": scanned,
        "skipped_bytes": skipped + unreadable,
    }))
}

/// Keeps only the parts of regions that lie inside the named module.
fn within_module(modules: &[Module], regions: Vec<Region>, name: &str) -> Result<Vec<Region>, Fail> {
    let module = modules
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| Fail { code: "not_found", reason: format!("module not loaded: {name}") })?;
    let end = module.base + module.size;
    Ok(regions
        .into_iter()
        .filter(|r| r.base < end && r.base + r.size > module.base)
        .map(|mut r| {
            let stop = (r.base + r.size).min(end);
            r.base = r.base.max(module.base);
            r.size = stop - r.base;
            r
        })
        .collect())
}

/// Next scan: which of the earlier addresses hold the pattern now.
fn refine(process: &Process, pattern: &[Option<u8>], list: &Value, limit: usize) -> Reply {
    let list = list
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_LIMIT as usize)
        .ok_or_else(|| Fail::bad("addresses must be a list of 1..=10000 entries"))?;
    let mut buf = vec![0u8; pattern.len()];
    let mut matches = Vec::new();
    let (mut scanned, mut skipped, mut truncated) = (0u64, 0u64, false);
    for entry in list {
        let address = proto::parse_addr(entry.as_str().ok_or_else(|| Fail::bad("addresses must be strings"))?)?;
        match process.read(address, &mut buf) {
            Ok(n) if n == pattern.len() => {
                scanned += n as u64;
                if pattern.iter().zip(&buf).all(|(p, &b)| p.is_none_or(|p| p == b)) {
                    if matches.len() == limit {
                        truncated = true;
                        break;
                    }
                    matches.push(proto::addr(address));
                }
            }
            _ => skipped += pattern.len() as u64,
        }
    }
    Ok(json!({ "matches": matches, "truncated": truncated, "scanned_bytes": scanned, "skipped_bytes": skipped }))
}

/// Letters a region's protection must all contain.
fn protect_filter(req: &Value) -> Result<&str, Fail> {
    match req.get("protect") {
        None | Some(Value::Null) => Ok(""),
        Some(v) => v
            .as_str()
            .filter(|s| s.chars().all(|c| "rwx".contains(c)))
            .ok_or_else(|| Fail::bad("protect must be a string of the letters r, w, x")),
    }
}

/// Joins adjacent wanted regions into (start, length) runs. Also returns the
/// bytes of wanted regions that must not be read (guard or no access).
fn runs(regions: &[Region], protect: &str) -> (Vec<(u64, u64)>, u64) {
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut unreadable = 0;
    for r in regions.iter().filter(|r| protect.chars().all(|c| r.protect.contains(c))) {
        if !r.readable() {
            unreadable += r.size;
            continue;
        }
        match out.last_mut() {
            Some((start, len)) if *start + *len == r.base => *len += r.size,
            _ => out.push((r.base, r.size)),
        }
    }
    (out, unreadable)
}

/// Bytes read from the target. Only results starting before `own` belong to
/// this piece; what follows is the overlap with the next chunk.
struct Piece<'a> {
    address: u64,
    data: &'a [u8],
    own: usize,
}

/// Reads all runs chunk by chunk, each chunk extended by `keep` bytes of its
/// run, and hands the readable pieces to `visit`. Chunks are taken in address
/// order and every taken one is finished, so stopping early through `enough`
/// still covers a gapless prefix. Returns (scanned, skipped) bytes.
fn sweep(
    process: &Process,
    runs: &[(u64, u64)],
    keep: usize,
    enough: impl Fn() -> bool + Sync,
    visit: impl Fn(Piece) + Sync,
) -> (u64, u64) {
    // (start, own length, length to read)
    let chunks: Vec<(u64, usize, usize)> = runs
        .iter()
        .flat_map(|&(start, len)| {
            (0..len).step_by(CHUNK as usize).map(move |at| {
                let left = len - at;
                (start + at, left.min(CHUNK) as usize, left.min(CHUNK + keep as u64) as usize)
            })
        })
        .collect();
    let next = AtomicUsize::new(0);
    let scanned = AtomicU64::new(0);
    let skipped = AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(MAX_THREADS).min(chunks.len());

    let work = || {
        let mut buf = vec![0u8; CHUNK as usize + keep];
        while !enough() {
            let Some(&(start, own, len)) = chunks.get(next.fetch_add(1, Relaxed)) else { break };
            let mut at = 0;
            while at < len {
                match process.read(start + at as u64, &mut buf[at..len]) {
                    Ok(n) if n > 0 => {
                        if at < own {
                            scanned.fetch_add(n.min(own - at) as u64, Relaxed);
                            visit(Piece { address: start + at as u64, data: &buf[at..at + n], own: own - at });
                        }
                        at += n;
                    }
                    // The mapping changed under us: step over this page.
                    _ => {
                        let step = (PAGE - (start + at as u64) % PAGE) as usize;
                        let end = len.min(at + step);
                        skipped.fetch_add(end.min(own).saturating_sub(at) as u64, Relaxed);
                        at = end;
                    }
                }
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(work);
        }
    });
    (scanned.into_inner(), skipped.into_inner())
}

/// Position of the first `byte`. Testing whole blocks lets the compiler vectorize.
fn find_byte(hay: &[u8], byte: u8) -> Option<usize> {
    let clear = hay.chunks_exact(64).take_while(|b| !b.iter().fold(false, |found, &x| found | (x == byte))).count() * 64;
    hay[clear..].iter().position(|&x| x == byte).map(|i| clear + i)
}

fn scan(process: &Process, regions: &[Region], pattern: &[Option<u8>], protect: &str, limit: usize) -> Reply {
    // Search for one fixed byte first, preferably one that is rare in memory.
    let fixed = || pattern.iter().enumerate().filter_map(|(i, b)| b.map(|b| (i, b)));
    let (skip, lead) = fixed()
        .find(|&(_, b)| !matches!(b, 0x00 | 0xff | 0xcc))
        .or_else(|| fixed().next())
        .ok_or_else(|| Fail::bad("pattern has no fixed byte"))?;
    let keep = pattern.len() - 1;
    let (runs, unreadable) = runs(regions, protect);
    let found = AtomicUsize::new(0);
    let matches = Mutex::new(Vec::new());

    let (scanned, skipped) = sweep(
        process,
        &runs,
        keep,
        || found.load(Relaxed) > limit,
        |piece| {
            // Match starts that belong here and fit into the data.
            let starts = piece.own.min(piece.data.len().saturating_sub(keep));
            let mut local = Vec::new();
            let mut at = 0;
            // One more than `limit` is enough to know the list is truncated.
            while at < starts && local.len() <= limit {
                let Some(hit) = find_byte(&piece.data[at + skip..starts + skip], lead) else { break };
                at += hit;
                if pattern.iter().zip(&piece.data[at..]).all(|(p, &b)| p.is_none_or(|p| p == b)) {
                    local.push(piece.address + at as u64);
                }
                at += 1;
            }
            if !local.is_empty() {
                found.fetch_add(local.len(), Relaxed);
                matches.lock().unwrap().append(&mut local);
            }
        },
    );

    let mut matches = matches.into_inner().unwrap();
    matches.sort_unstable();
    let truncated = matches.len() > limit;
    matches.truncate(limit);
    Ok(json!({
        "matches": matches.into_iter().map(proto::addr).collect::<Vec<_>>(),
        "truncated": truncated,
        "scanned_bytes": scanned,
        "skipped_bytes": skipped + unreadable,
    }))
}

/// A pointer slot: the value stored at `slot` plus `offset` is the parent's
/// slot, or the requested address when `parent` is TARGET.
#[derive(Clone, Copy)]
struct Node {
    slot: u64,
    offset: u32,
    parent: u32,
}

/// Keeps the hits with the lowest slot addresses, so a capped result does not
/// depend on thread timing.
struct Hits {
    list: Vec<Node>,
    max: usize,
    one_per_slot: bool,
    capped: bool,
}

impl Hits {
    fn new(max: usize, one_per_slot: bool) -> Self {
        Hits { list: Vec::new(), max, one_per_slot, capped: false }
    }

    fn add(&mut self, new: &[Node]) {
        self.list.extend_from_slice(new);
        if self.list.len() > self.max * 2 {
            self.tidy();
        }
    }

    fn tidy(&mut self) {
        self.list.sort_unstable_by_key(|n| (n.slot, n.offset, n.parent));
        if self.one_per_slot {
            self.list.dedup_by_key(|n| n.slot);
        }
        if self.list.len() > self.max {
            self.list.truncate(self.max);
            self.capped = true;
        }
    }
}

fn module_of(modules: &[Module], address: u64) -> Option<&Module> {
    let after = modules.partition_point(|m| m.base <= address);
    modules[..after].last().filter(|m| address - m.base < m.size)
}

/// Walks backwards from the target: each level is one pass over memory that
/// finds the aligned pointers landing at most `max_offset` below the previous
/// level's slots. Slots inside a module are static bases and end their chain.
fn pointers(process: &Process, target: u64, depth: u32, max_offset: u64, limit: usize) -> Reply {
    let width = if process.is_64bit() { 8 } else { 4 };
    let mut modules = process.modules()?;
    modules.sort_by_key(|m| m.base);
    let (runs, _) = runs(&process.regions()?, "");

    let mut nodes: Vec<Node> = Vec::new();
    let mut has_child: Vec<bool> = Vec::new();
    let mut statics: Vec<u32> = Vec::new();
    let mut heap: Vec<u32> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    // (slot, node index), sorted by slot.
    let mut frontier = vec![(target, TARGET)];
    let mut capped = false;

    for _ in 0..depth {
        let low = frontier[0].0.saturating_sub(max_offset);
        let high = frontier[frontier.len() - 1].0;
        let level = Mutex::new((Hits::new(MAX_STATIC_HITS, false), Hits::new(MAX_HEAP_HITS, true)));

        sweep(process, &runs, 0, || false, |piece| {
            let (mut fixed, mut moving) = (Vec::new(), Vec::new());
            for (i, raw) in piece.data.chunks_exact(width).enumerate() {
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(raw);
                let value = u64::from_le_bytes(bytes);
                if value < low || value > high {
                    continue;
                }
                let slot = piece.address + (i * width) as u64;
                if visited.contains(&slot) {
                    continue;
                }
                let first = frontier.partition_point(|f| f.0 < value);
                for &(next, parent) in frontier[first..].iter().take(FANOUT).take_while(|f| f.0 - value <= max_offset) {
                    let node = Node { slot, offset: (next - value) as u32, parent };
                    if module_of(&modules, slot).is_some() {
                        fixed.push(node);
                    } else {
                        moving.push(node);
                    }
                }
            }
            if !fixed.is_empty() || !moving.is_empty() {
                let mut level = level.lock().unwrap();
                level.0.add(&fixed);
                level.1.add(&moving);
            }
        });

        let (mut fixed, mut moving) = level.into_inner().unwrap();
        fixed.tidy();
        moving.tidy();
        capped |= fixed.capped || moving.capped;
        frontier.clear();
        for (node, is_static) in fixed.list.iter().map(|n| (n, true)).chain(moving.list.iter().map(|n| (n, false))) {
            let index = nodes.len() as u32;
            if node.parent != TARGET {
                has_child[node.parent as usize] = true;
            }
            nodes.push(*node);
            has_child.push(false);
            visited.insert(node.slot);
            if is_static {
                statics.push(index);
            } else {
                heap.push(index);
                frontier.push((node.slot, index));
            }
        }
        // Static chains come first, so deeper levels cannot add to a full list.
        if statics.len() > limit {
            capped = true;
            break;
        }
        if frontier.is_empty() {
            break;
        }
    }

    // Static chains first, then those that found no base; shorter ones first.
    let mut ends = statics.into_iter().chain(heap.into_iter().filter(|&i| !has_child[i as usize]));
    let mut chains = Vec::new();
    let mut used = 0;
    let mut truncated = capped;
    for end in ends.by_ref() {
        let slot = nodes[end as usize].slot;
        let mut offsets = Vec::new();
        let mut at = end;
        while at != TARGET {
            offsets.push(nodes[at as usize].offset);
            at = nodes[at as usize].parent;
        }
        let base = module_of(&modules, slot).map(|m| json!({ "module": m.name, "offset": slot - m.base }));
        let chain = json!({ "base": base, "address": proto::addr(slot), "offsets": offsets });
        used += chain.to_string().len() + 1;
        if chains.len() == limit || used > LIST_BUDGET {
            truncated = true;
            break;
        }
        chains.push(chain);
    }
    Ok(json!({ "chains": chains, "truncated": truncated }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(base: u64, size: u64, protect: &'static str, guard: bool) -> Region {
        Region { base, size, protect, guard, kind: "private" }
    }

    #[test]
    fn merges_adjacent_wanted_regions() {
        let regions = [
            region(0x1000, 0x1000, "rw-", false),
            region(0x2000, 0x1000, "r--", false),
            region(0x3000, 0x1000, "rw-", true),
            region(0x4000, 0x1000, "rw-", false),
        ];
        assert_eq!(runs(&regions, ""), (vec![(0x1000, 0x2000), (0x4000, 0x1000)], 0x1000));
        assert_eq!(runs(&regions, "w"), (vec![(0x1000, 0x1000), (0x4000, 0x1000)], 0x1000));
        assert_eq!(runs(&regions, "x"), (vec![], 0));
    }

    #[test]
    fn finds_a_byte_at_any_position() {
        let mut hay = vec![0u8; 200];
        assert_eq!(find_byte(&hay, 7), None);
        for at in [199, 130, 64, 63, 0] {
            hay[at] = 7;
            assert_eq!(find_byte(&hay, 7), Some(at));
        }
    }
}
