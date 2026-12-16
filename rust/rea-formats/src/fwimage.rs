//! Konsol ROM (iNES/Genesis/GBA), auditd metni, DTB ve firmware
//! (UBI/DTBO/Image4) başlıklarının bağımlılıksız okuyucusu.

pub fn u32be(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Clone, Debug, PartialEq)]
pub struct RomInfo {
    pub format: String,
    pub values: Vec<(String, String)>,
}

fn trim_text(s: &str) -> String {
    s.split('\0').next().unwrap_or("").trim_end().to_string()
}

pub fn parse_rom(b: &[u8]) -> Result<RomInfo, String> {
    if b.len() >= 16 && &b[0..4] == b"NES\x1a" {
        return Ok(RomInfo {
            format: "ines".into(),
            values: vec![
                ("prg_rom_16k".into(), b[4].to_string()),
                ("chr_rom_8k".into(), b[5].to_string()),
            ],
        });
    }
    if b.len() >= 0x160 && &b[0x100..0x104] == b"SEGA" {
        let console = trim_text(&String::from_utf8_lossy(&b[0x100..0x110]));
        let title = trim_text(&String::from_utf8_lossy(&b[0x120..0x150]));
        return Ok(RomInfo {
            format: "genesis".into(),
            values: vec![("console_name".into(), console), ("title_domestic".into(), title)],
        });
    }
    if b.len() >= 0xc0 && b[0xb2] == 0x96 {
        return Ok(RomInfo {
            format: "gba".into(),
            values: vec![
                ("title".into(), trim_text(&String::from_utf8_lossy(&b[0xa0..0xac]))),
                ("game_code".into(), trim_text(&String::from_utf8_lossy(&b[0xac..0xb0]))),
            ],
        });
    }
    Err("taninan konsol ROM basligi yok (iNES/Genesis/GBA)".to_string())
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditInfo {
    pub record_count: usize,
    pub types: Vec<String>,
    pub first_timestamp: Option<f64>,
    pub last_timestamp: Option<f64>,
}

pub fn parse_audit(text: &str) -> Result<AuditInfo, String> {
    let mut types: Vec<String> = Vec::new();
    let mut count = 0usize;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    for line in text.lines() {
        let Some(rest) = line.split("msg=audit(").nth(1) else { continue };
        count += 1;
        if let Some(ts) = rest.split(':').next().and_then(|s| s.parse::<f64>().ok()) {
            if first.is_none() { first = Some(ts); }
            last = Some(ts);
        }
        if let Some(t) = line.split("type=").nth(1) {
            let name: String = t.chars().take_while(|c| c.is_ascii_alphabetic() || *c == '_').collect();
            if !name.is_empty() && !types.contains(&name) {
                types.push(name);
            }
        }
    }
    if count == 0 {
        return Err("auditd kaydi bulunamadi".to_string());
    }
    Ok(AuditInfo { record_count: count, types, first_timestamp: first, last_timestamp: last })
}

#[derive(Clone, Debug, PartialEq)]
pub struct DtbInfo {
    pub total_size: usize,
    pub version: usize,
    pub nodes: Vec<String>,
    pub truncated: bool,
}

pub fn parse_dtb(b: &[u8]) -> Result<DtbInfo, String> {
    if b.len() < 40 || u32be(b, 0) != Some(0xd00dfeed) {
        return Err("DTB sihri yok (0xd00dfeed)".to_string());
    }
    let total = u32be(b, 4).unwrap_or(0) as usize;
    let off_struct = u32be(b, 8).unwrap_or(0) as usize;
    let off_strings = u32be(b, 12).unwrap_or(0) as usize;
    let version = u32be(b, 20).unwrap_or(0) as usize;
    let size_strings = u32be(b, 32).unwrap_or(0) as usize;
    let size_struct = u32be(b, 36).unwrap_or(0) as usize;
    if total < 40 || total > b.len() || off_struct + size_struct > total || off_strings + size_strings > total {
        return Err("DTB kesik/bozuk: bildirilen boyutlar dosya disinda".to_string());
    }
    let mut nodes = Vec::new();
    let mut truncated = false;
    let mut p = off_struct;
    let end = off_struct + size_struct;
    while p + 4 <= end {
        let token = u32be(b, p).unwrap_or(9);
        p += 4;
        match token {
            1 => {
                let Some(nul) = b[p..end].iter().position(|&x| x == 0) else { truncated = true; break };
                let name = String::from_utf8_lossy(&b[p..p + nul]).to_string();
                nodes.push(name);
                if nodes.len() > 4096 { truncated = true; break; }
                p += ((nul + 1) + 3) / 4 * 4;
            }
            2 => {}
            3 => {
                if p + 8 > end { truncated = true; break; }
                let len = u32be(b, p).unwrap_or(0) as usize;
                p += 8;
                if p + len > end { truncated = true; break; }
                p += (len + 3) / 4 * 4;
            }
            4 => {}
            9 => break,
            _ => { truncated = true; break; }
        }
    }
    Ok(DtbInfo { total_size: total, version, nodes, truncated })
}

#[derive(Clone, Debug, PartialEq)]
pub struct FwInfo {
    pub format: String,
    pub version: Option<u64>,
    pub total_count: Option<u32>,
}

pub fn parse_fwimage(b: &[u8]) -> Result<FwInfo, String> {
    if b.len() >= 8 && &b[0..4] == b"UBI#" {
        return Ok(FwInfo { format: "ubi-ec".into(), version: Some(b[4] as u64), total_count: None });
    }
    if b.len() >= 8 && &b[0..4] == b"UBI!" {
        return Ok(FwInfo { format: "ubi-vid".into(), version: Some(b[4] as u64), total_count: None });
    }
    if b.len() >= 32 && u32be(b, 0) == Some(0xd7b7ab1e) {
        return Ok(FwInfo { format: "dtbo".into(), version: None, total_count: u32be(b, 16) });
    }
    if b.len() >= 8 && b[0] == 0x30 && String::from_utf8_lossy(&b[..b.len().min(64)]).contains("IMG4") {
        return Ok(FwInfo { format: "image4".into(), version: None, total_count: None });
    }
    Err("taninan firmware imaj basligi yok (UBI/DTBO/Image4)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ines_basligi() {
        let mut b = vec![0u8; 16];
        b[0..4].copy_from_slice(b"NES\x1a");
        b[4] = 2; b[5] = 1;
        let r = parse_rom(&b).expect("rom");
        assert_eq!(r.format, "ines");
        assert_eq!(r.values[0].1, "2");
    }

    #[test]
    fn audit_kayitlari() {
        let t = "node=x msg=audit(1700000000.5:1): type=SYSCALL\nnode=x msg=audit(1700000001.5:2): type=USER_CMD\n";
        let a = parse_audit(t).expect("audit");
        assert_eq!(a.record_count, 2);
        assert_eq!(a.types.len(), 2);
    }

    #[test]
    fn ubi_baskigi() {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(b"UBI#");
        b[4] = 1;
        assert_eq!(parse_fwimage(&b).expect("ubi").format, "ubi-ec");
    }

    #[test]
    fn dtb_non_utf8_node_cursor_stays_aligned() {
        // Node name with invalid UTF-8 byte (0xFF) followed by a valid child node.
        let mut s = Vec::new();
        s.extend_from_slice(&1u32.to_be_bytes()); // FDT_BEGIN_NODE
        s.extend_from_slice(&[b'a', 0xff, 0x00, 0x00]); // 2 bytes + NUL + 1 pad = 4 bytes
        s.extend_from_slice(&1u32.to_be_bytes()); // FDT_BEGIN_NODE child
        s.extend_from_slice(b"ok\0\0"); // 4 bytes
        s.extend_from_slice(&2u32.to_be_bytes()); // FDT_END_NODE
        s.extend_from_slice(&2u32.to_be_bytes()); // FDT_END_NODE
        s.extend_from_slice(&9u32.to_be_bytes()); // FDT_END
        let total = 40 + s.len();
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&0xd00dfeedu32.to_be_bytes());
        b[4..8].copy_from_slice(&(total as u32).to_be_bytes());
        b[8..12].copy_from_slice(&40u32.to_be_bytes());
        b[12..16].copy_from_slice(&(total as u32).to_be_bytes());
        b[20..24].copy_from_slice(&17u32.to_be_bytes());
        b[32..36].copy_from_slice(&0u32.to_be_bytes());
        b[36..40].copy_from_slice(&(s.len() as u32).to_be_bytes());
        b[40..].copy_from_slice(&s);
        let d = parse_dtb(&b).expect("dtb");
        assert_eq!(d.truncated, false);
        assert_eq!(d.nodes.len(), 2);
        assert_eq!(d.nodes[1], "ok");
    }
}
