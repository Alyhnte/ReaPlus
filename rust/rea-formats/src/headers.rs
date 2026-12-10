//! GPU (DDS/KTX2/GLB) başlıkları, BEAM chunk tablosu, CPython pyc başlığı
//! ve V8 code-cache dürüst kapısı. Yalnız bildirilen alanlar okunur.

pub fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn u32be(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuInfo {
    pub format: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub version: Option<u32>,
    pub declared_length: Option<u32>,
    pub header_size: Option<u32>,
}

pub fn parse_gpu(b: &[u8]) -> Result<GpuInfo, String> {
    if b.len() >= 128 && &b[0..4] == b"DDS " {
        return Ok(GpuInfo {
            format: "dds".into(),
            width: u32le(b, 16), height: u32le(b, 12),
            version: None, declared_length: None, header_size: u32le(b, 4),
        });
    }
    const KTX2: [u8; 8] = [0xab, 0x4b, 0x54, 0x58, 0x20, 0x32, 0x30, 0xbb];
    if b.len() >= 28 && b[0..8] == KTX2 {
        return Ok(GpuInfo {
            format: "ktx2".into(),
            width: u32le(b, 20), height: u32le(b, 24),
            version: None, declared_length: None, header_size: Some(12),
        });
    }
    if b.len() >= 12 && &b[0..4] == b"glTF" {
        return Ok(GpuInfo {
            format: "glb".into(),
            width: None, height: None,
            version: u32le(b, 4), declared_length: u32le(b, 8), header_size: Some(12),
        });
    }
    Err("taninan GPU basligi yok (DDS/KTX2/GLB sihri eslesmedi)".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeamChunk {
    pub id: String,
    pub size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeamInfo {
    pub form_size: usize,
    pub chunks: Vec<BeamChunk>,
    pub truncated: bool,
}

pub fn parse_beam(b: &[u8]) -> Result<BeamInfo, String> {
    if b.len() < 12 || &b[0..4] != b"FOR1" || &b[8..12] != b"BEAM" {
        return Err("BEAM FOR1/BEAM imzasi yok".to_string());
    }
    let form_size = u32be(b, 4).unwrap_or(0) as usize;
    let end = (8 + form_size).min(b.len());
    let mut truncated = 8 + form_size > b.len();
    let mut chunks = Vec::new();
    let mut p = 12usize;
    while p + 8 <= end && chunks.len() < 512 {
        let id = String::from_utf8_lossy(&b[p..p + 4]).to_string();
        let size = u32be(b, p + 4).unwrap_or(0) as usize;
        if p + 8 + size > end {
            truncated = true;
            break;
        }
        chunks.push(BeamChunk { id, size });
        p += 8 + size + ((4 - (size % 4)) % 4);
    }
    if p < end {
        truncated = true;
    }
    Ok(BeamInfo { form_size, chunks, truncated })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PycInfo {
    pub magic: u16,
    pub flags: u32,
    pub timestamp: Option<u32>,
    pub hash_hex: Option<String>,
    pub version_hint: Option<String>,
}

pub fn parse_pyc(b: &[u8]) -> Result<PycInfo, String> {
    if b.len() < 16 {
        return Err("pyc basligi kisa".to_string());
    }
    if b[2] != 0x0d || b[3] != 0x0a {
        return Err("pyc sihri dogrulanamadi (CRLF yok)".to_string());
    }
    let magic = u16le(b, 0).unwrap_or(0);
    let flags = u32le(b, 4).unwrap_or(0);
    let hash_based = flags & 1 == 1;
    let version_hint = match magic {
        3425 => Some("3.11".to_string()),
        3495 => Some("3.12".to_string()),
        3531 => Some("3.13".to_string()),
        3394 => Some("3.10".to_string()),
        3360 => Some("3.9".to_string()),
        _ => None,
    };
    Ok(PycInfo {
        magic,
        flags,
        timestamp: if hash_based { None } else { u32le(b, 8) },
        hash_hex: if hash_based { Some(b[8..16].iter().map(|x| format!("{:02x}", x)).collect()) } else { None },
        version_hint,
    })
}

pub fn v8_magic_hex(b: &[u8]) -> String {
    b.iter().take(16).map(|x| format!("{:02x}", x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dds_boyutlari() {
        let mut b = vec![0u8; 128];
        b[0..4].copy_from_slice(b"DDS ");
        b[4..8].copy_from_slice(&124u32.to_le_bytes());
        b[12..16].copy_from_slice(&32u32.to_le_bytes());
        b[16..20].copy_from_slice(&64u32.to_le_bytes());
        let g = parse_gpu(&b).expect("dds");
        assert_eq!(g.width, Some(64));
        assert_eq!(g.height, Some(32));
    }

    #[test]
    fn beam_chunklari() {
        let mut b = Vec::new();
        b.extend_from_slice(b"FOR1");
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(b"BEAM");
        b.extend_from_slice(b"AtU8");
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(b"hi");
        b.extend_from_slice(&[0, 0]);
        let total = (b.len() - 8) as u32;
        b[4..8].copy_from_slice(&total.to_be_bytes());
        let info = parse_beam(&b).expect("beam");
        assert_eq!(info.chunks.len(), 1);
        assert!(!info.truncated);
    }

    #[test]
    fn pyc_basligi() {
        let mut b = vec![0u8; 16];
        b[0..2].copy_from_slice(&3425u16.to_le_bytes());
        b[2] = 0x0d; b[3] = 0x0a;
        b[8..12].copy_from_slice(&1700000000u32.to_le_bytes());
        let p = parse_pyc(&b).expect("pyc");
        assert_eq!(p.timestamp, Some(1700000000));
        assert_eq!(p.version_hint.as_deref(), Some("3.11"));
    }
}
