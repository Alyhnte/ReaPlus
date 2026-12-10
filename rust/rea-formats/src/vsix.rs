//! VSIX = ZIP + extension.vsixmanifest. Yalniz central dizin ve manifest
//! kimligi okunur; icerik calistirilmaz. Manifest verisi stored (0) veya
//! deflate (8) olabilir; oracle deflate'i cozmez (TS sahibi cozuyor), bu
//! durumda hata doner — parity fixture'lari stored kullanir.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VsixInfo {
    pub identity_id: Option<String>,
    pub identity_version: Option<String>,
    pub identity_publisher: Option<String>,
    pub entries: Vec<String>,
    pub native_members: Vec<String>,
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed: usize,
    offset: usize,
}

fn u16le(b: &[u8], o: usize) -> Result<usize, String> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        .ok_or_else(|| "kesik zip alani".to_string())
}
fn u32le(b: &[u8], o: usize) -> Result<usize, String> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
        .ok_or_else(|| "kesik zip alani".to_string())
}

fn zip_entries(b: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if b.len() < 22 || &b[0..4] != b"PK\x03\x04" {
        return Err("zip imzasi yok".to_string());
    }
    let scan0 = b.len().saturating_sub(65557);
    let mut eocd: Option<usize> = None;
    let mut i = b.len() - 22;
    loop {
        if u32le(b, i)? == 0x06054b50 { eocd = Some(i); break; }
        if i == scan0 { break; }
        i -= 1;
    }
    let eocd = eocd.ok_or("zip EOCD bulunamadi")?;
    let count = u16le(b, eocd + 10)?;
    let cd_size = u32le(b, eocd + 12)?;
    let cd_offset = u32le(b, eocd + 16)?;
    if cd_offset + cd_size > b.len() {
        return Err("zip central dizin dosya disinda".to_string());
    }
    let mut out = Vec::new();
    let mut p = cd_offset;
    for _ in 0..count {
        if p + 46 > b.len() || u32le(b, p)? != 0x02014b50 {
            return Err("bozuk zip central basligi".to_string());
        }
        let method = u16le(b, p + 10)? as u16;
        let compressed = u32le(b, p + 20)?;
        let name_len = u16le(b, p + 28)?;
        let extra_len = u16le(b, p + 30)?;
        let comment_len = u16le(b, p + 32)?;
        let offset = u32le(b, p + 42)?;
        let name_end = p + 46 + name_len;
        if name_end > b.len() { return Err("kesik zip uye adi".to_string()); }
        let name = String::from_utf8_lossy(&b[p + 46..name_end]).to_string();
        out.push(ZipEntry { name, method, compressed, offset });
        p = name_end + extra_len + comment_len;
    }
    Ok(out)
}

fn entry_data<'a>(b: &'a [u8], e: &ZipEntry) -> Result<&'a [u8], String> {
    if e.offset + 30 > b.len() || u32le(b, e.offset)? != 0x04034b50 {
        return Err("bozuk zip yerel baslik".to_string());
    }
    let name_len = u16le(b, e.offset + 26)?;
    let extra_len = u16le(b, e.offset + 28)?;
    let start = e.offset + 30 + name_len + extra_len;
    let end = start + e.compressed;
    if end > b.len() { return Err("kesik zip uye verisi".to_string()); }
    if e.method != 0 {
        return Err(format!("deflate manifest oracle'da cozulemez (yontem {})", e.method));
    }
    Ok(&b[start..end])
}

fn attr(block: &str, ad: &str) -> Option<String> {
    let needle = format!("{}=\"", ad);
    let i = block.find(&needle)? + needle.len();
    let son = block[i..].find('"')? + i;
    Some(block[i..son].to_string())
}

fn strip_prefix(xml: &str) -> String {
    // <vs:Identity ...> -> <Identity ...>, </vs:Identity> -> </Identity>
    let mut out = String::with_capacity(xml.len());
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' { j += 1; }
            let start = j;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-' | b'.')) { j += 1; }
            if j < bytes.len() && bytes[j] == b':' {
                out.push('<');
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' { out.push('/'); }
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
        let _ = i;
    }
    out
}

pub fn parse_vsix(b: &[u8]) -> Result<VsixInfo, String> {
    let entries = zip_entries(b)?;
    let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let man = entries
        .iter()
        .find(|e| e.name.to_lowercase().ends_with("extension.vsixmanifest"))
        .ok_or("extension.vsixmanifest yok")?;
    let xml = String::from_utf8_lossy(entry_data(b, man)?).to_string();
    let xml = strip_prefix(&xml);
    let idblock = xml
        .split("<Identity")
        .nth(1)
        .and_then(|rest| rest.split('>').next())
        .unwrap_or("");
    let native_members = names
        .iter()
        .filter(|n| {
            let l = n.to_lowercase();
            [".dll", ".so", ".dylib", ".node", ".exe"].iter().any(|x| l.ends_with(x))
        })
        .cloned()
        .collect();
    Ok(VsixInfo {
        identity_id: attr(idblock, "Id"),
        identity_version: attr(idblock, "Version"),
        identity_publisher: attr(idblock, "Publisher"),
        entries: names,
        native_members,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut centrals: Vec<Vec<u8>> = Vec::new();
        for (name, data) in entries {
            let offset = out.len();
            out.extend_from_slice(&0x04034b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            let mut c = Vec::new();
            c.extend_from_slice(&0x02014b50u32.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes());
            c.extend_from_slice(&0x800u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u32.to_le_bytes());
            c.extend_from_slice(&(data.len() as u32).to_le_bytes());
            c.extend_from_slice(&(data.len() as u32).to_le_bytes());
            c.extend_from_slice(&(name.len() as u16).to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u32.to_le_bytes());
            c.extend_from_slice(&(offset as u32).to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            centrals.push(c);
        }
        let cd_start = out.len();
        for c in &centrals { out.extend_from_slice(c); }
        let cd_len: usize = centrals.iter().map(|c| c.len()).sum();
        out.extend_from_slice(&0x06054b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd_len as u32).to_le_bytes());
        out.extend_from_slice(&(cd_start as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn manifest_identity_okunur() {
        let xml = br#"<PackageManifest><Metadata><Identity Id="acme.demo" Version="1.2.3" Publisher="Acme" /></Metadata></PackageManifest>"#;
        let b = zip(&[("extension.vsixmanifest", xml), ("bin/native.dll", b"MZ")]);
        let v = parse_vsix(&b).expect("vsix");
        assert_eq!(v.identity_id.as_deref(), Some("acme.demo"));
        assert_eq!(v.identity_version.as_deref(), Some("1.2.3"));
        assert_eq!(v.native_members, vec!["bin/native.dll".to_string()]);
    }

    #[test]
    fn manifest_yoksa_hata() {
        let b = zip(&[("readme.txt", b"hi")]);
        assert!(parse_vsix(&b).is_err());
    }
}
