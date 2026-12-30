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
    }
}
