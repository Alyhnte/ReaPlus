//! Debian .deb = ar arşivi + debian-binary + control.tar* + data.tar*.
//! Yalnız başlık/envanter okunur; dosya içeriği çalıştırılmaz.

pub const AR_MAGIC: &[u8] = b"!<arch>\n";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArMember {
    pub name: String,
    pub size: usize,
    pub offset: usize,
    pub data_offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebInfo {
    pub magic: String,
    pub members: Vec<ArMember>,
    pub debian_binary: Option<String>,
    pub control: Option<String>,
    pub data: Option<String>,
    pub control_files: Option<Vec<String>>,
    pub note: Option<String>,
}

fn cstr(b: &[u8]) -> String {
    let son = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..son]).to_string()
}

fn ondalik(b: &[u8]) -> Result<usize, String> {
    let s = cstr(b).trim().to_string();
    s.parse::<usize>().map_err(|_| format!("geçersiz ar boyut alanı: {:?}", s))
}

fn sekizlik(b: &[u8]) -> Result<usize, String> {
    let s = cstr(b).trim().trim_matches('\0').to_string();
    usize::from_str_radix(&s, 8).map_err(|_| format!("geçersiz tar boyut alanı: {:?}", s))
}

/// Düz (sıkıştırılmamış) tar üye adları; GNU longname destekli.
pub fn tar_names(data: &[u8]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut uzun_ad: Option<String> = None;
    while off + 512 <= data.len() {
        let h = &data[off..off + 512];
        if h.iter().all(|&x| x == 0) { break; } // iki sıfır bloğu = son
        let ad = cstr(&h[0..100]);
        let prefix = cstr(&h[345..500]);
        let tam = if prefix.is_empty() { ad } else { format!("{}/{}", prefix, ad) };
        let boyut = sekizlik(&h[124..136])?;
        let tip = h[156];
        let bas = off + 512;
        let son = bas.checked_add(boyut).ok_or_else(|| "tar boyut taşması".to_string())?;
        if son > data.len() { return Err("kesik tar girdisi".to_string()); }
        if tip == b'L' {
            uzun_ad = Some(cstr(&data[bas..son]));
        } else {
            let ad = uzun_ad.take().unwrap_or(tam);
            if !ad.is_empty() { out.push(ad); }
        }
        off = son + ((512 - boyut % 512) % 512);
    }
    Ok(out)
}

/// ar + control.tar envanteri. Bozuk/kesik girdide Err(detail).
pub fn parse_deb(bytes: &[u8]) -> Result<DebInfo, String> {
    if bytes.len() < AR_MAGIC.len() || &bytes[..AR_MAGIC.len()] != AR_MAGIC {
        return Err("deb ar imzası yok".to_string());
    }
    let mut members: Vec<ArMember> = Vec::new();
    let mut uzun_adlar: Vec<u8> = Vec::new();
    let mut off = AR_MAGIC.len();
    while off < bytes.len() {
        if off + 60 > bytes.len() { return Err("kesik ar üye başlığı".to_string()); }
        let h = &bytes[off..off + 60];
        if &h[58..60] != b"`\n" { return Err("bozuk ar üye sonlandırıcısı".to_string()); }
        let boyut = ondalik(&h[48..58])?;
        let ham_ad = cstr(&h[0..16]);
        let temiz_ham = ham_ad.trim_end();
        let veri_bas = off + 60;
        let veri_son = veri_bas.checked_add(boyut).ok_or_else(|| "ar boyut taşması".to_string())?;
        if veri_son > bytes.len() { return Err("kesik ar üye verisi".to_string()); }
        let veri = &bytes[veri_bas..veri_son];
        let mut ad = temiz_ham.trim_end_matches('/').to_string();
        let mut veri_ofset = veri_bas;
        let mut veri_boyut = boyut;
        if temiz_ham == "//" {
            uzun_adlar = veri.to_vec();
        } else if let Some(ix) = temiz_ham.strip_prefix('/').and_then(|s| s.parse::<usize>().ok()) {
            if ix >= uzun_adlar.len() { return Err("ar uzun ad ofseti dışında".to_string()); }
            let kuyruk = &uzun_adlar[ix..];
            let son = kuyruk.iter().position(|&x| x == b'\n' || x == b'/' || x == 0).unwrap_or(kuyruk.len());
            ad = String::from_utf8_lossy(&kuyruk[..son]).trim_end_matches('/').to_string();
        } else if let Some(n) = temiz_ham.strip_prefix("#1/").and_then(|s| s.parse::<usize>().ok()) {
            if n > veri.len() { return Err("kesik BSD uzun adı".to_string()); }
            ad = String::from_utf8_lossy(&veri[..n]).trim_end_matches('\0').to_string();
            veri_ofset = veri_bas + n;
            veri_boyut = boyut - n;
        }
        if !ad.is_empty() {
            members.push(ArMember { name: ad, size: veri_boyut, offset: off, data_offset: veri_ofset });
        }
        off = veri_son + (boyut % 2);
    }
    let debian_binary = members.iter().find(|m| m.name == "debian-binary")
        .map(|m| cstr(&bytes[m.data_offset..m.data_offset + m.size]));
    let control = members.iter().find(|m| m.name.starts_with("control.tar"))
        .map(|m| m.name.clone());
    let data = members.iter().find(|m| m.name.starts_with("data.tar"))
        .map(|m| m.name.clone());
    let mut control_files = None;
    let mut note = None;
    if let Some(ad) = &control {
        if let Some(m) = members.iter().find(|m| &m.name == ad) {
            if ad.ends_with(".tar") {
                control_files = Some(tar_names(&bytes[m.data_offset..m.data_offset + m.size])?);
            } else {
                note = Some("control arşivi sıkıştırılmış; üye adları çözülmedi".to_string());
            }
        }
    }
    Ok(DebInfo {
        magic: String::from_utf8_lossy(AR_MAGIC).to_string(),
        members, debian_binary, control, data, control_files, note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alan(deger: &str, genislik: usize) -> Vec<u8> {
        let mut v = vec![b' '; genislik];
        let b = deger.as_bytes();
        let n = b.len().min(genislik);
        v[..n].copy_from_slice(&b[..n]);
        v
    }

    fn ar_uye(ad: &str, veri: &[u8]) -> Vec<u8> {
        let mut h = Vec::with_capacity(60);
        h.extend(alan(ad, 16));
        h.extend(alan("0", 12));
        h.extend(alan("0", 6));
        h.extend(alan("0", 6));
        h.extend(alan("100644", 8));
        h.extend(alan(&veri.len().to_string(), 10));
        h.extend_from_slice(b"`\n");
        assert_eq!(h.len(), 60);
        let mut out = h;
        out.extend_from_slice(veri);
        if veri.len() % 2 == 1 { out.push(0); }
        out
    }

    fn tar_girdi(ad: &str, veri: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        let b = ad.as_bytes();
        h[..b.len().min(100)].copy_from_slice(&b[..b.len().min(100)]);
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let boyut = format!("{:011o}\0", veri.len());
        h[124..136].copy_from_slice(boyut.as_bytes());
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let mut out = h;
        out.extend_from_slice(veri);
        let pad = (512 - veri.len() % 512) % 512;
        out.extend(std::iter::repeat(0u8).take(pad));
        out
    }

    fn iyi_deb() -> Vec<u8> {
        let control = [tar_girdi("./control", b"Package: ornek\nVersion: 1.0\n"), tar_girdi("./preinst", b"#!/bin/sh\n")].concat();
        let data = tar_girdi("./usr/bin/ornek", b"binary");
        let mut b = AR_MAGIC.to_vec();
        b.extend(ar_uye("debian-binary", b"2.0\n"));
        b.extend(ar_uye("control.tar", &control));
        b.extend(ar_uye("data.tar", &data));
        b
    }

    #[test]
    fn gecerli_deb_ar_uye_ve_kontrol_tar_inventerini_verir() {
        let r = parse_deb(&iyi_deb()).expect("geçerli deb okunmalı");
        assert_eq!(r.magic, "!<arch>\n");
        assert_eq!(r.debian_binary.as_deref(), Some("2.0\n"));
        assert_eq!(r.control.as_deref(), Some("control.tar"));
        assert_eq!(r.data.as_deref(), Some("data.tar"));
        assert_eq!(r.members.len(), 3);
        assert_eq!(r.members[0].name, "debian-binary");
        assert_eq!(r.members[0].size, 4);
        assert_eq!(r.members[0].offset, 8);
        assert_eq!(r.control_files, Some(vec!["./control".to_string(), "./preinst".to_string()]));
    }

    #[test]
    fn kesik_deb_err_doner() {
        let b = iyi_deb();
        assert!(parse_deb(&b[..20]).is_err());
        assert!(parse_deb(b"bu bir deb degil").is_err());
        assert!(parse_deb(&[]).is_err());
    }

    #[test]
    fn bosluk_dolgulu_gnu_ve_bsd_ar_uzun_adlari_cozulur() {
        let mut b = AR_MAGIC.to_vec();
        b.extend(ar_uye("//", b"very-long-control.tar/\n"));
        b.extend(ar_uye("/0", b""));
        b.extend(ar_uye("#1/16", b"debian-binary\0\0\02.0\n"));
        let r = parse_deb(&b).expect("space-padded ar uzun adları çözülmeli");
        assert!(r.members.iter().any(|m| m.name == "very-long-control.tar"));
        assert_eq!(r.debian_binary.as_deref(), Some("2.0\n"));
    }
}
