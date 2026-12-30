//! Shared request/reply helpers. Addresses travel as "0x.." strings, bytes as hex.
use serde_json::{json, Value};

pub const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Debug)]
pub struct Fail {
    pub code: &'static str,
    pub reason: String,
}

impl Fail {
    pub fn bad(reason: impl Into<String>) -> Self {
        Fail { code: "invalid_argument", reason: reason.into() }
    }
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Fail { code: "capability_unsupported", reason: reason.into() }
    }
    pub fn to_json(&self) -> Value {
        json!({ "ok": false, "code": self.code, "reason": self.reason })
    }
}

pub type Reply = Result<Value, Fail>;

pub fn str_field<'a>(req: &'a Value, key: &str) -> Result<&'a str, Fail> {
    req.get(key).and_then(Value::as_str).ok_or_else(|| Fail::bad(format!("missing string field: {key}")))
}

pub fn u64_field(req: &Value, key: &str, default: u64, max: u64) -> Result<u64, Fail> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= max)
            .ok_or_else(|| Fail::bad(format!("{key} must be an integer in 0..={max}"))),
    }
}

pub fn pid_field(req: &Value) -> Result<u32, Fail> {
    match u64_field(req, "pid", 0, u32::MAX as u64)? {
        0 => Err(Fail::bad("missing pid")),
        n => Ok(n as u32),
    }
}

pub fn parse_addr(s: &str) -> Result<u64, Fail> {
    s.strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .ok_or_else(|| Fail::bad(format!("address must look like 0x1a2b: {s}")))
}

pub fn addr(a: u64) -> String {
    format!("0x{a:x}")
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, Fail> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 2 != 0 || !clean.iter().all(u8::is_ascii_hexdigit) {
        return Err(Fail::bad("bytes must be an even number of hex digits"));
    }
    let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
    Ok(clean.chunks(2).map(|p| digit(p[0]) << 4 | digit(p[1])).collect())
}

/// Byte pattern with wildcards: "48 8B ?? 05". `None` matches any byte.
pub fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, Fail> {
    let out: Vec<Option<u8>> = s
        .split_whitespace()
        .map(|t| match t {
            "??" | "?" => Ok(None),
            t if t.len() == 2 => u8::from_str_radix(t, 16).map(Some).map_err(|_| Fail::bad(format!("bad pattern byte: {t}"))),
            t => Err(Fail::bad(format!("bad pattern byte: {t}"))),
        })
        .collect::<Result<_, _>>()?;
    if out.is_empty() || out.len() > 256 || out.iter().all(Option::is_none) {
        return Err(Fail::bad("pattern needs 1..256 bytes and at least one fixed byte"));
    }
    Ok(out)
}

/// The bytes to search for: either `pattern`, or `value` with `type`.
pub fn pattern_of(req: &Value) -> Result<Vec<Option<u8>>, Fail> {
    let kind = req.get("type").and_then(Value::as_str);
    match (req.get("pattern").and_then(Value::as_str), req.get("value"), kind) {
        (Some(p), None, None) => parse_pattern(p),
        (None, Some(v), Some(kind)) => {
            let bytes = encode(v, kind)?;
            if bytes.is_empty() || bytes.len() > 256 {
                return Err(Fail::bad("value must encode to 1..256 bytes"));
            }
            Ok(bytes.into_iter().map(Some).collect())
        }
        _ => Err(Fail::bad("give either pattern, or value together with type")),
    }
}

/// Little-endian bytes of a typed value. Numbers may also come as strings,
/// which keeps 64-bit integers exact.
pub fn encode(value: &Value, kind: &str) -> Result<Vec<u8>, Fail> {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return Err(Fail::bad("value must be a number or a string")),
    };
    let bad = || Fail::bad(format!("value {text} is not a valid {kind}"));
    Ok(match kind {
        "i32" => text.parse::<i32>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "u32" => text.parse::<u32>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "i64" => text.parse::<i64>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "u64" => text.parse::<u64>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "f32" => text.parse::<f32>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "f64" => text.parse::<f64>().map_err(|_| bad())?.to_le_bytes().to_vec(),
        "utf8" => text.into_bytes(),
        "utf16" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        _ => return Err(Fail::bad("type must be one of i32 u32 i64 u64 f32 f64 utf8 utf16")),
    })
}

/// Printable ASCII runs, stored as single bytes or as UTF-16LE. Returns (offset, encoding, text).
pub fn strings(data: &[u8], min_len: usize, limit: usize) -> Vec<(usize, &'static str, String)> {
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut out = Vec::new();
    for (width, name) in [(1usize, "ascii"), (2, "utf16")] {
        let mut at = 0;
        while at + width <= data.len() && out.len() < limit {
            let mut end = at;
            let mut text = String::new();
            while end + width <= data.len() && printable(data[end]) && (width == 1 || data[end + 1] == 0) {
                text.push(data[end] as char);
                end += width;
            }
            if text.len() >= min_len {
                out.push((at, name, text));
                at = end;
            } else {
                at += 1;
            }
        }
    }
    out.sort_by_key(|s| s.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_values() {
        assert_eq!(parse_addr("0x10").unwrap(), 16);
        assert!(parse_addr("10").is_err());
        assert_eq!(from_hex("de ad").unwrap(), vec![0xde, 0xad]);
        assert!(from_hex("abc").is_err());
        assert_eq!(parse_pattern("48 ?? 05").unwrap(), vec![Some(0x48), None, Some(5)]);
        assert!(parse_pattern("??").is_err());
        let v = serde_json::json!({ "value": 1337, "type": "i32" });
        assert_eq!(pattern_of(&v).unwrap(), vec![Some(0x39), Some(5), Some(0), Some(0)]);
        assert!(pattern_of(&serde_json::json!({ "value": 1 })).is_err());
        assert_eq!(encode(&Value::from("Hi"), "utf16").unwrap(), vec![72, 0, 105, 0]);
        let found = strings(b"\x01abcd\x02w\x00x\x00y\x00z\x00", 4, 10);
        assert_eq!(found, vec![(1, "ascii", "abcd".to_string()), (6, "utf16", "wxyz".to_string())]);
    }
}
