//! OCI image layout: oci-layout + index.json + blobs/sha256/<hex>.
//! Digest dogrulama bagimsiz SHA-256 ile yapilir.

use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciManifest {
    pub media_type: Option<String>,
    pub digest: String,
    pub size: Option<usize>,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciInfo {
    pub layout_version: Option<String>,
    pub manifests: Vec<OciManifest>,
}

const MAX_OCI_BLOB_BYTES: u64 = 64 * 1024 * 1024;

fn find_key_colon(text: &str, field: &str) -> Option<usize> {
    let key = format!("\"{}\"", field);
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(&key) {
        let after_key = from + rel + key.len();
        let rest = &text[after_key..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let consumed = rest.len() - after_colon.len();
            return Some(after_key + consumed);
        }
        from = after_key;
    }
    None
}

fn json_string_field(text: &str, field: &str) -> Option<String> {
    let after_colon = find_key_colon(text, field)?;
    let rest = text[after_colon..].trim_start();
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn field_after(text: &str, from: usize, field: &str) -> Option<String> {
    json_string_field(&text[from..], field)
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{:08x}", v)).collect()
}

fn number_in(text: &str, field: &str) -> Option<usize> {
    let after_colon = find_key_colon(text, field)?;
    let rest = text[after_colon..].trim_start();
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

pub fn parse_oci_dir(dir: &Path) -> Result<OciInfo, String> {
    let layout_path = dir.join("oci-layout");
    if !layout_path.exists() {
        return Err("oci-layout yok".to_string());
    }
    let layout_text = std::fs::read_to_string(&layout_path)
        .map_err(|e| format!("oci-layout okunamadi: {}", e))?;
    let layout_version = json_string_field(&layout_text, "imageLayoutVersion");
    let index_path = dir.join("index.json");
    let index_text = std::fs::read_to_string(&index_path)
        .map_err(|e| format!("index.json okunamadi: {}", e))?;
    let mut manifests = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = index_text[cursor..].find("\"digest\"") {
        let at = cursor + rel;
        let digest = field_after(&index_text, at, "digest").unwrap_or_default();
        // ayni nesne sinirlari ({ .. }) icinde mediaType ve size ara (sonraki nesneden calma yok)
        let start = index_text[..at].rfind('{').map(|v| v + 1).unwrap_or(0);
        let end = index_text[at..].find('}').map(|v| at + v).unwrap_or(index_text.len());
        let obj = &index_text[start..end];
        let media_type = json_string_field(obj, "mediaType");
        let size = number_in(obj, "size");
        let mut verified = false;
        if let Some(hex) = digest.strip_prefix("sha256:") {
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                let blob = dir.join("blobs").join("sha256").join(hex);
                if let Ok(meta) = std::fs::metadata(&blob) {
                    if meta.is_file() && meta.len() <= MAX_OCI_BLOB_BYTES {
                        if let Ok(bytes) = std::fs::read(&blob) {
                            verified = sha256_hex(&bytes) == hex && size.map_or(true, |s| s == bytes.len());
                        }
                    }
                }
            }
        }
        manifests.push(OciManifest { media_type, digest, size, verified });
        cursor = at + "\"digest\"".len();
    }
    Ok(OciInfo { layout_version, manifests })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_bos() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn sha256_abc() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn pretty_printed_oci_layout_ve_index_cozulur() {
        let dir = std::env::temp_dir().join(format!("rea-oci-pretty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blob_dir = dir.join("blobs").join("sha256");
        std::fs::create_dir_all(&blob_dir).unwrap();
        let data = b"hello-oci";
        let hex = sha256_hex(data);
        std::fs::write(blob_dir.join(&hex), data).unwrap();
        std::fs::write(dir.join("oci-layout"), "{\n  \"imageLayoutVersion\": \"1.0.0\"\n}\n").unwrap();
        std::fs::write(
            dir.join("index.json"),
            format!(
                "{{\n  \"manifests\": [\n    {{\n      \"digest\": \"sha256:{}\",\n      \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n      \"size\": {}\n    }},\n    {{\n      \"digest\": \"sha256:{}\"\n    }}\n  ]\n}}\n",
                hex, data.len(), "0".repeat(64)
            ),
        ).unwrap();
        let info = parse_oci_dir(&dir).expect("pretty OCI çözülmeli");
        assert_eq!(info.layout_version.as_deref(), Some("1.0.0"));
        assert_eq!(info.manifests.len(), 2);
        assert_eq!(info.manifests[0].media_type.as_deref(), Some("application/vnd.oci.image.manifest.v1+json"));
        assert_eq!(info.manifests[0].size, Some(data.len()));
        assert!(info.manifests[0].verified);
        assert_eq!(info.manifests[1].size, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
