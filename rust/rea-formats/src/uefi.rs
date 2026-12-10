//! UEFI FV (_FVH) volumeleri + FFS dosyaları ve EDK2 VARS store envanteri.
//! Yalnız başlık/envanter okunur; çıkarma TS sahibindedir.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FvVolume {
    pub offset: usize,
    pub header_length: usize,
    pub fv_length: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsFile {
    pub name: String,
    pub file_type: u8,
    pub size: usize,
    pub offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UefiInfo {
    pub volumes: Vec<FvVolume>,
    pub files: Vec<FfsFile>,
}

fn u16le(b: &[u8], o: usize) -> Result<usize, String> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize).ok_or("kesik alan".to_string())
}
fn u32le(b: &[u8], o: usize) -> Result<usize, String> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize).ok_or("kesik alan".to_string())
}
fn u64le(b: &[u8], o: usize) -> Result<u64, String> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])).ok_or("kesik alan".to_string())
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || from > hay.len() - needle.len() { return None; }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

fn guid_name(raw: &[u8]) -> String {
    let latin: String = raw.iter().map(|&x| x as char).filter(|c| c.is_ascii_graphic() || *c == ' ').collect();
    let latin = latin.trim().to_string();
    if latin.len() >= 4 {
        latin
    } else {
        raw.iter().map(|x| format!("{:02x}", x)).collect()
    }
}

pub fn parse_uefi(b: &[u8]) -> Result<UefiInfo, String> {
    let mut volumes = Vec::new();
    let mut files = Vec::new();
    let mut from = 0usize;
    while from + 56 <= b.len() && volumes.len() < 64 {
        let at = match find(b, b"_FVH", from) { Some(v) => v, None => break };
        if at < 40 { break; }
        let vol_start = at - 40;
        let header_length = u16le(b, at + 8)?;
        let fv_raw = u64le(b, at - 8)?;
        let fv_length = if fv_raw > 0 && fv_raw <= b.len() as u64 { fv_raw as usize } else { b.len() - vol_start };
        if header_length < 56 || vol_start + header_length > b.len() { break; }
        volumes.push(FvVolume { offset: vol_start, header_length, fv_length });
        let end = (vol_start + fv_length).min(b.len());
        let mut p = vol_start + header_length;
        while p + 24 <= end && files.len() < 512 {
            let hdr = &b[p..p + 24];
            if hdr.iter().all(|&x| x == 0xff) { break; }
            let size = hdr[20] as usize | (hdr[21] as usize) << 8 | (hdr[22] as usize) << 16;
            if size < 24 || p + size > end { break; }
            files.push(FfsFile {
                name: guid_name(&hdr[0..16]),
                file_type: hdr[18],
                size,
                offset: p,
            });
            p += (size + 7) / 8 * 8;
        }
        from = at + 4;
    }
    if volumes.is_empty() {
        return Err("UEFI FV imzasi (_FVH) bulunamadi".to_string());
    }
    Ok(UefiInfo { volumes, files })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarEntry {
    pub name: String,
    pub data_size: usize,
    pub attributes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvramInfo {
    pub size: usize,
    pub format: usize,
    pub state: usize,
    pub variables: Vec<VarEntry>,
    pub truncated: bool,
}

pub fn parse_vars(b: &[u8]) -> Result<NvramInfo, String> {
    if b.len() < 48 || &b[0..4] != b"VARS" {
        return Err("EDK2 variable store imzasi (VARS) yok".to_string());
    }
    let size = u32le(b, 4)?;
    let format = u32le(b, 8)?;
    let state = u32le(b, 12)?;
    let mut variables = Vec::new();
    let mut truncated = false;
    let mut p = 48usize;
    while p + 16 <= b.len() && variables.len() < 512 {
        let start_id = u16le(b, p)?;
        let name_size = u32le(b, p + 8)?;
        let data_size = u32le(b, p + 12)?;
        if start_id != 0x55aa || !(2..=4096).contains(&name_size) {
            break;
        }
        let name_end = p + 16 + name_size;
        let data_end = name_end + data_size;
        if data_end > b.len() { truncated = true; break; }
        let units: Vec<u16> = b[p + 16..name_end]
            .chunks_exact(2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .take_while(|&u| u != 0)
            .collect();
        variables.push(VarEntry {
            name: String::from_utf16_lossy(&units),
            data_size,
            attributes: u32le(b, p + 4)?,
        });
        p = data_end;
    }
    Ok(NvramInfo { size, format, state, variables, truncated })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fv(files: &[u8]) -> Vec<u8> {
        let total = 56 + files.len();
        let mut b = vec![0xffu8; total];
        b[32..40].copy_from_slice(&(total as u64).to_le_bytes());
        b[40..44].copy_from_slice(b"_FVH");
        b[48..50].copy_from_slice(&56u16.to_le_bytes());
        b[56..56 + files.len()].copy_from_slice(files);
        b
    }

    fn ffs(name: &str, ty: u8, data: &[u8]) -> Vec<u8> {
        let size = 24 + data.len();
        let mut b = vec![0xffu8; (size + 7) / 8 * 8];
        b[0..name.len()].copy_from_slice(name.as_bytes());
        b[18] = ty;
        b[20] = (size & 0xff) as u8;
        b[21] = ((size >> 8) & 0xff) as u8;
        b[22] = ((size >> 16) & 0xff) as u8;
        b[24..24 + data.len()].copy_from_slice(data);
        b
    }

    #[test]
    fn fv_dosyalari_okunur() {
        let b = fv(&ffs("testfile-guid-01", 0x02, b"hello-uefi"));
        let v = parse_uefi(&b).expect("fv");
        assert_eq!(v.volumes.len(), 1);
        assert_eq!(v.files.len(), 1);
        assert_eq!(v.files[0].file_type, 0x02);
    }

    #[test]
    fn fv_yoksa_hata() {
        assert!(parse_uefi(b"bu bir firmware degil").is_err());
    }

    #[test]
    fn vars_adi_okunur() {
        let mut b = vec![0u8; 48];
        b[0..4].copy_from_slice(b"VARS");
        let name: Vec<u16> = "BootOrder".encode_utf16().collect();
        let mut entry = Vec::new();
        entry.extend_from_slice(&0x55aau16.to_le_bytes());
        entry.push(0x3f); entry.push(0);
        entry.extend_from_slice(&7u32.to_le_bytes());
        entry.extend_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        entry.extend_from_slice(&3u32.to_le_bytes());
        for u in &name { entry.extend_from_slice(&u.to_le_bytes()); }
        entry.extend_from_slice(&[1, 2, 3]);
        b.extend_from_slice(&entry);
        let total = b.len() as u32;
        b[4..8].copy_from_slice(&total.to_le_bytes());
        let v = parse_vars(&b).expect("vars");
        assert_eq!(v.variables[0].name, "BootOrder");
    }
}
