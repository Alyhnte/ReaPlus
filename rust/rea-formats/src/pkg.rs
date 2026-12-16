//! macOS flat package = xar arşivi. Başlık + TOC XML envanteri (zlib açma
//! çağıran TS tarafında yapılır; Rust ham TOC baytlarını okur).

pub const XAR_MAGIC: &[u8] = b"xar!";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XarHeader {
    pub header_size: u16,
    pub version: u16,
    pub compressed_length: u64,
    pub uncompressed_length: u64,
    pub checksum_algorithm: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgMember {
    pub name: String,
    pub kind: Option<String>,
    pub length: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgInfo {
    pub magic: String,
    pub header_size: u16,
    pub version: u16,
    pub compressed_length: u64,
    pub uncompressed_length: u64,
    pub checksum_algorithm: u32,
    pub toc_offset: usize,
    pub toc_length: usize,
    pub members: Vec<PkgMember>,
    pub toc_status: String,
}

fn be_u16(b: &[u8], o: usize) -> u16 { u16::from_be_bytes([b[o], b[o + 1]]) }
fn be_u32(b: &[u8], o: usize) -> u32 { u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn be_u64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

pub fn parse_header(bytes: &[u8]) -> Result<(XarHeader, usize), String> {
    if bytes.len() < 28 || &bytes[..4] != XAR_MAGIC { return Err("xar imzası yok".to_string()); }
    let header_size = be_u16(bytes, 4) as usize;
    if header_size < 28 || header_size > bytes.len() { return Err("kesik/bozuk xar başlığı".to_string()); }
    let version = be_u16(bytes, 6);
    if version != 1 { return Err(format!("desteklenmeyen xar sürümü: {}", version)); }
    let compressed_length = be_u64(bytes, 8);
    let uncompressed_length = be_u64(bytes, 16);
    let checksum_algorithm = be_u32(bytes, 24);
    let toc_len = usize::try_from(compressed_length).map_err(|_| "xar TOC boyutu taşması".to_string())?;
    if header_size.checked_add(toc_len).map_or(true, |son| son > bytes.len()) {
        return Err("kesik xar TOC".to_string());
    }
    Ok((XarHeader { header_size: header_size as u16, version, compressed_length, uncompressed_length, checksum_algorithm }, header_size))
}

fn etiket(blok: &[u8], ad: &str) -> Option<String> {
    let acilis = format!("<{}>", ad);
    let kapanis = format!("</{}>", ad);
    let bas = blok.windows(acilis.len()).position(|w| w == acilis.as_bytes())? + acilis.len();
    let kuyruk = &blok[bas..];
    let son = kuyruk.windows(kapanis.len()).position(|w| w == kapanis.as_bytes())?;
    Some(String::from_utf8_lossy(&kuyruk[..son]).to_string())
}

fn xml_coz(s: String) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&apos;", "'").replace("&amp;", "&").trim().to_string()
}

pub fn parse_toc(xml: &[u8]) -> Result<Vec<PkgMember>, String> {
    let ham = String::from_utf8_lossy(xml);
    let mut out: Vec<Option<PkgMember>> = Vec::new();
    let mut yigin: Vec<(usize, Option<usize>, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos < ham.len() {
        let next_open = ham[pos..].find("<file").map(|v| pos + v);
        let next_close = ham[pos..].find("</file>").map(|v| pos + v);
        match (next_open, next_close) {
            (Some(o), Some(c)) if o < c => {
                let ac = ham[o..].find('>').ok_or_else(|| "bozuk xar TOC dosya etiketi".to_string())? + o + 1;
                if let Some(parent) = yigin.last_mut() {
                    if parent.1.is_none() { parent.1 = Some(o); }
                }
                let idx = out.len();
                out.push(None);
                yigin.push((ac, None, idx));
                pos = ac;
            }
            (_, Some(c)) => {
                if let Some((ac, first_child, idx)) = yigin.pop() {
                    let kendi_son = first_child.unwrap_or(c);
                    let blok = &ham[ac..kendi_son];
                    let ad = etiket(blok.as_bytes(), "name").map(xml_coz).unwrap_or_default();
                    if !ad.is_empty() {
                        let kind = etiket(blok.as_bytes(), "type").map(xml_coz);
                        let length = etiket(blok.as_bytes(), "length").and_then(|v| xml_coz(v).parse::<u64>().ok());
                        out[idx] = Some(PkgMember { name: ad, kind, length });
                    }
                }
                pos = c + "</file>".len();
            }
            (Some(o), None) => {
                let _ = o;
                return Err("kesik xar TOC dosya etiketi".to_string());
            }
            (None, None) => break,
        }
    }
    if !yigin.is_empty() {
        return Err("kesik xar TOC dosya etiketi".to_string());
    }
    Ok(out.into_iter().flatten().collect())
}

pub fn parse_pkg(bytes: &[u8], toc_uncompressed: Option<&[u8]>) -> Result<PkgInfo, String> {
    let (h, toc_offset) = parse_header(bytes)?;
    if let Some(xml) = toc_uncompressed {
        let beklenen = usize::try_from(h.uncompressed_length).map_err(|_| "xar TOC boyutu taşması".to_string())?;
        if xml.len() != beklenen { return Err("xar TOC boyutu uyumsuz".to_string()); }
    }
    let (members, toc_status) = match toc_uncompressed {
        Some(xml) => (parse_toc(xml)?, "decoded".to_string()),
        None => (Vec::new(), "compressed_toc_not_decoded".to_string()),
    };
    Ok(PkgInfo {
        magic: String::from_utf8_lossy(XAR_MAGIC).to_string(),
        header_size: h.header_size,
        version: h.version,
        compressed_length: h.compressed_length,
        uncompressed_length: h.uncompressed_length,
        checksum_algorithm: h.checksum_algorithm,
        toc_offset,
        toc_length: usize::try_from(h.compressed_length).unwrap_or(0),
        members,
        toc_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xar_baslik(xml_len: usize) -> Vec<u8> {
        let mut b = vec![0u8; 28];
        b[0..4].copy_from_slice(XAR_MAGIC);
        b[4..6].copy_from_slice(&28u16.to_be_bytes());
        b[6..8].copy_from_slice(&1u16.to_be_bytes());
        b[8..16].copy_from_slice(&(xml_len as u64).to_be_bytes());
        b[16..24].copy_from_slice(&(xml_len as u64).to_be_bytes());
        b[24..28].copy_from_slice(&0u32.to_be_bytes());
        b
    }

    fn toc_xml() -> Vec<u8> {
        br#"<?xml version="1.0"?><xar><toc><checksum style="none"></checksum><file id="1"><name>Payload</name><type>file</type><length>12</length></file><file id="2"><name>Scripts</name><type>directory</type></file><file id="3"><name>PackageInfo</name><type>file</type><length>34</length></file></toc></xar>"#.to_vec()
    }

    #[test]
    fn gecerli_xar_basligi_ve_toc_envanteri() {
        let xml = toc_xml();
        let mut b = xar_baslik(xml.len());
        b.extend_from_slice(&xml);
        let (h, off) = parse_header(&b).expect("başlık okunmalı");
        assert_eq!(h.header_size, 28);
        assert_eq!(h.version, 1);
        assert_eq!(h.checksum_algorithm, 0);
        assert_eq!(off, 28);
        let r = parse_pkg(&b, Some(&xml)).expect("pkg okunmalı");
        assert_eq!(r.magic, "xar!");
        assert_eq!(r.toc_offset, 28);
        assert_eq!(r.toc_length, xml.len());
        assert_eq!(r.members.len(), 3);
        assert_eq!(r.members[0].name, "Payload");
        assert_eq!(r.members[0].kind.as_deref(), Some("file"));
        assert_eq!(r.members[0].length, Some(12));
        assert_eq!(r.members[1].name, "Scripts");
        assert_eq!(r.members[2].name, "PackageInfo");
    }

    #[test]
    fn xml_varliklari_cozulur() {
        let xml = br#"<xar><toc><file><name>A &amp; B</name><type>file</type></file></toc></xar>"#;
        let m = parse_toc(xml).expect("toc okunmalı");
        assert_eq!(m[0].name, "A & B");
    }

    #[test]
    fn toc_boyutu_uyumsuzsa_err_doner() {
        let xml = toc_xml();
        let mut b = xar_baslik(xml.len() + 1);
        b.extend_from_slice(&xml);
        assert!(parse_pkg(&b, Some(&xml)).is_err());
    }

    #[test]
    fn kesik_ve_yanlis_magic_err_doner() {
        let xml = toc_xml();
        let b = xar_baslik(xml.len());
        assert!(parse_header(&b[..10]).is_err());
        let mut yanlis = b.clone();
        yanlis[0] = b'X';
        assert!(parse_header(&yanlis).is_err());
        assert!(parse_header(&[]).is_err());
    }

    #[test]
    fn ic_ice_file_ogeleri_kaybolmaz() {
        let xml = br#"<xar><toc><file id="1"><name>App.pkg</name><type>directory</type><file id="2"><name>Payload</name><type>file</type><length>99</length></file><file id="3"><name>Bom</name><type>file</type><length>12</length></file></file></toc></xar>"#;
        let m = parse_toc(xml).expect("nested toc okunmalı");
        let names: Vec<&str> = m.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["App.pkg", "Payload", "Bom"]);
        assert_eq!(m[1].length, Some(99));
        assert_eq!(m[2].length, Some(12));
    }
}
