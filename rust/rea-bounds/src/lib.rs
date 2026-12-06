//! rea-bounds — bağımlılıksız, sınırlı PE bayt okuma ilkelleri.
//!
//! Bu crate, `src/rea-domains/winpe/PeReader.ts` içindeki sınır mantığının
//! yürütülebilir şartnamesidir (P-01/P-02/P-03). TS çalışma zamanı sahibidir;
//! birebir aynı algoritmayı uygular ve `tests/pe-bounds.test.mjs` bu crate'in
//! stdio köprüsüyle eşleşmesini doğrular.

/// NUL aramasının üst sınırı (bayt). Bu pencerede NUL yoksa sonuç "bilinmiyor".
pub const CSTR_MAX: usize = 512;
/// IMAGE_IMPORT_DESCRIPTOR boyutu.
pub const DESCRIPTOR_SIZE: usize = 20;
/// Yürüyüşte okunacak azami descriptor sayısı.
pub const DESCRIPTOR_CAP: usize = 64;
/// Toplanacak azami fonksiyon sayısı.
pub const FUNCTION_CAP: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub machine: u16,
    pub nsec: u16,
    pub is64: bool,
    pub imp_rva: u32,
    pub imp_size: u32,
    pub sections: Vec<Section>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportResult {
    pub dlls: Vec<String>,
    pub functions: Vec<String>,
    pub sayi: usize,
}

/// MZ -> e_lfanew -> PE sig -> COFF -> gerçek SizeOfOptionalHeader.
pub fn parse_header(bytes: &[u8]) -> Option<Header> {
    if bytes.len() < 64 || bytes[0] != b'M' || bytes[1] != b'Z' { return None; }
    let e = le32(bytes, 0x3c) as usize;
    if e + 6 > bytes.len() || &bytes[e..e + 4] != b"PE\0\0" { return None; }
    let coff = e + 4;
    if coff + 20 > bytes.len() { return None; }
    let machine = le16(bytes, coff);
    let nsec = le16(bytes, coff + 2);
    let size_opt = le16(bytes, coff + 16) as usize;
    let opt = coff + 20;
    if size_opt == 0 || opt + size_opt > bytes.len() { return None; }
    let magic = le16(bytes, opt);
    if magic != 0x10b && magic != 0x20b { return None; }
    let is64 = magic == 0x20b;
    let imp_o = if is64 { 120 } else { 104 };
    let imp_rva = if size_opt >= imp_o + 8 { le32(bytes, opt + imp_o) } else { 0 };
    let imp_size = if size_opt >= imp_o + 8 { le32(bytes, opt + imp_o + 4) } else { 0 };
    let sec_off = opt + size_opt;
    if sec_off + nsec as usize * 40 > bytes.len() { return None; }
    let mut sections = Vec::with_capacity(nsec as usize);
    for i in 0..nsec as usize {
        let o = sec_off + i * 40;
        sections.push(Section {
            virtual_size: le32(bytes, o + 8),
            virtual_address: le32(bytes, o + 12),
            raw_size: le32(bytes, o + 16),
            raw_ptr: le32(bytes, o + 20),
        });
    }
    Some(Header { machine, nsec, is64, imp_rva, imp_size, sections })
}

/// RVA -> dosya ofseti. Yalnızca bölümün *ham* baytları içinde ve dosya
/// uzunluğu içinde kalan adresler çözülür; sanal sıfır kuyruğu okunmaz.
pub fn rva_to_offset(file_len: usize, sections: &[Section], rva: u64) -> Option<usize> {
    for s in sections {
        let va = s.virtual_address as u64;
        if rva < va { continue; }
        let delta = rva - va;
        let span = s.virtual_size.max(s.raw_size) as u64;
        if delta >= span || delta >= s.raw_size as u64 { continue; }
        let off = s.raw_ptr as u64 + delta;
        if off >= file_len as u64 { continue; }
        return Some(off as usize);
    }
    None
}

/// Pencere içinde NUL sonlu ASCII. NUL yoksa veya ofset geçersizse None.
pub fn cstr(bytes: &[u8], off: u64) -> Option<String> {
    if off >= bytes.len() as u64 { return None; }
    let start = off as usize;
    let end = (start + CSTR_MAX).min(bytes.len());
    let slice = &bytes[start..end];
    let nul = slice.iter().position(|&x| x == 0)?;
    Some(slice[..nul].iter().map(|&x| x as char).collect())
}

/// Bildirilen dizin boyutu yürüyüşü sınırlar; 20'den küçükse tek descriptor.
pub fn import_descriptor_limit(declared_size: u32) -> usize {
    ((declared_size / DESCRIPTOR_SIZE as u32) as usize).clamp(1, DESCRIPTOR_CAP)
}

/// Sınırlı import yürüyüşü: DLL adları ve fonksiyon adları.
pub fn import_names(bytes: &[u8], h: &Header) -> ImportResult {
    let mut dlls: Vec<String> = Vec::new();
    let mut functions: Vec<String> = Vec::new();
    let adim: u64 = if h.is64 { 8 } else { 4 };
    let limit = import_descriptor_limit(h.imp_size);
    for k in 0..limit {
        if functions.len() >= FUNCTION_CAP { break; }
        let d_rva = h.imp_rva as u64 + k as u64 * DESCRIPTOR_SIZE as u64;
        let Some(ro) = rva_to_offset(bytes.len(), &h.sections, d_rva) else { break; };
        if ro + DESCRIPTOR_SIZE > bytes.len() { break; }
        let ilt = le32(bytes, ro) as u64;
        let name_rva = le32(bytes, ro + 12);
        let ft = le32(bytes, ro + 16) as u64;
        if ilt == 0 && name_rva == 0 && ft == 0 { break; }
        if name_rva == 0 { continue; }
        let Some(ao) = rva_to_offset(bytes.len(), &h.sections, name_rva as u64) else { continue; };
        let dll = cstr(bytes, ao as u64).unwrap_or_default();
        if dll.is_empty() { continue; }
        if !dlls.contains(&dll) { dlls.push(dll.clone()); }
        let thunk = if ilt != 0 { ilt } else { ft };
        for j in 0..512 {
            if functions.len() >= FUNCTION_CAP { break; }
            let Some(to) = rva_to_offset(bytes.len(), &h.sections, thunk + j * adim) else { break; };
            if to + adim as usize > bytes.len() { break; }
            let v: u64 = if adim == 8 { le64(bytes, to) } else { le32(bytes, to) as u64 };
            if v == 0 { break; }
            if (v >> (if adim == 8 { 63 } else { 31 })) & 1 == 1 {
                functions.push(format!("{}#ordinal_{}", dll, v & 0xffff));
                continue;
            }
            let Some(ho) = rva_to_offset(bytes.len(), &h.sections, v & 0xffffffff) else { continue; };
            let fn_name = cstr(bytes, ho as u64 + 2).unwrap_or_default();
            if !fn_name.is_empty() { functions.push(format!("{}!{}", dll, fn_name)); }
        }
    }
    let sayi = functions.len().min(FUNCTION_CAP);
    functions.truncate(FUNCTION_CAP);
    ImportResult { dlls, functions, sayi }
}

fn le16(b: &[u8], o: usize) -> u16 {
    if o + 2 > b.len() { return 0; }
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    if o + 4 > b.len() { return 0; }
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn le64(b: &[u8], o: usize) -> u64 {
    if o + 8 > b.len() { return 0; }
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn str_at(b: &mut [u8], o: usize, s: &str) {
        b[o..o + s.len()].copy_from_slice(s.as_bytes());
        b[o + s.len()] = 0;
    }

    /// Deterministik PE32+: 2 bölüm, 2 descriptor + null, decoy ikinci bölümde.
    /// Düzen TS testindeki `makePe()` ile birebir aynıdır (stdio parity için).
    fn fixture(size: u32, imp_rva: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x800];
        b[0] = b'M'; b[1] = b'Z';
        put32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b, 0x84, 0x8664);       // machine
        put16(&mut b, 0x86, 2);            // nsec
        put16(&mut b, 0x84 + 16, 240);     // SizeOfOptionalHeader
        let opt = 0x98;
        put16(&mut b, opt, 0x20b);         // PE32+
        put32(&mut b, opt + 120, imp_rva);
        put32(&mut b, opt + 124, size);
        let sec = opt + 240;               // 0x188
        for (i, (va, rp)) in [(0x1000u32, 0x200u32), (0x2000, 0x400)].iter().enumerate() {
            let o = sec + i * 40;
            b[o..o + 6].copy_from_slice(if i == 0 { b".text\0" } else { b".rdata" });
            put32(&mut b, o + 8, 0x1000);  // VirtualSize
            put32(&mut b, o + 12, *va);
            put32(&mut b, o + 16, 0x200);  // SizeOfRawData
            put32(&mut b, o + 20, *rp);
        }
        // Descriptor #1 @0x200 -> "a.dll" @RVA 0x2100, thunk @RVA 0x1040.
        put32(&mut b, 0x200, 0x1040);
        put32(&mut b, 0x200 + 12, 0x2100);
        put32(&mut b, 0x200 + 16, 0x1040);
        // Descriptor #2 @0x214 -> "b.dll" @RVA 0x2110.
        put32(&mut b, 0x214 + 12, 0x2110);
        // 0x228: null descriptor (bırakıldı, tüm baytlar 0).
        // Thunk #1: hint/name @RVA 0x1060, sonlandırıcı 0.
        put64(&mut b, 0x240, 0x1060);
        put64(&mut b, 0x248, 0);
        put16(&mut b, 0x260, 0);            // hint
        str_at(&mut b, 0x262, "ExitProcess");
        // İkinci bölümdeki dizeler + decoy descriptor.
        str_at(&mut b, 0x500, "a.dll");
        str_at(&mut b, 0x510, "b.dll");
        put32(&mut b, 0x400 + 12, 0x2050);  // decoy -> "evil.dll" @0x450
        str_at(&mut b, 0x450, "evil.dll");
        b
    }

    fn fixture_header() -> Header {
        Header {
            machine: 0x8664, nsec: 2, is64: true, imp_rva: 0x1000, imp_size: 40,
            sections: vec![
                Section { virtual_size: 0x1000, virtual_address: 0x1000, raw_size: 0x200, raw_ptr: 0x200 },
                Section { virtual_size: 0x1000, virtual_address: 0x2000, raw_size: 0x200, raw_ptr: 0x400 },
            ],
        }
    }

    #[test]
    fn rva_maps_only_within_raw_section_bytes() {
        let h = fixture_header();
        assert_eq!(rva_to_offset(0x800, &h.sections, 0x1013), Some(0x213));
        assert_eq!(rva_to_offset(0x800, &h.sections, 0x1200), None); // sanal kuyruk
        assert_eq!(rva_to_offset(0x800, &h.sections, 0x1fff), None);
        assert_eq!(rva_to_offset(0x800, &h.sections, 0x2050), Some(0x450));
        assert_eq!(rva_to_offset(0x400, &h.sections, 0x2100), None); // dosya sonu
    }

    #[test]
    fn cstr_stops_at_nul_and_is_capped() {
        let mut b = vec![0x41u8; CSTR_MAX + 64];
        b[16] = 0;
        assert_eq!(cstr(&b, 0).as_deref(), Some("A".repeat(16).as_str()));
        assert_eq!(cstr(&b, 1).as_deref(), Some("A".repeat(15).as_str()));
        assert_eq!(cstr(&b, CSTR_MAX as u64), None);   // NUL yok
        assert_eq!(cstr(&b, b.len() as u64), None);    // ofset dışı
        assert_eq!(cstr(&b, 8).as_deref(), Some("A".repeat(8).as_str()));
    }

    #[test]
    fn descriptor_limit_uses_declared_directory_size() {
        assert_eq!(import_descriptor_limit(20), 1);
        assert_eq!(import_descriptor_limit(40), 2);
        assert_eq!(import_descriptor_limit(10), 1);
        assert_eq!(import_descriptor_limit(u32::MAX), DESCRIPTOR_CAP);
    }

    #[test]
    fn declared_size_bounds_descriptor_walk() {
        let b = fixture(20, 0x1000);
        let mut h = fixture_header();
        h.imp_size = 20;
        let r = import_names(&b, &h);
        assert_eq!(r.dlls, vec!["a.dll"]);
        assert_eq!(r.functions, vec!["a.dll!ExitProcess"]);
    }

    #[test]
    fn virtual_tail_rva_is_not_read_as_descriptor() {
        let b = fixture(40, 0x1200); // RVA sanal kuyrukta; 0x400'de decoy var
        let mut h = fixture_header();
        h.imp_rva = 0x1200;
        let r = import_names(&b, &h);
        assert!(r.dlls.is_empty(), "decoy DLL okunmamalı: {:?}", r.dlls);
        assert_eq!(r.sayi, 0);
    }

    #[test]
    fn header_is_parsed_with_real_size_of_optional_header() {
        let b = fixture(40, 0x1000);
        let h = parse_header(&b).expect("başlık çözülmeli");
        assert_eq!(h.machine, 0x8664);
        assert_eq!(h.nsec, 2);
        assert!(h.is64);
        assert_eq!(h.imp_rva, 0x1000);
        assert_eq!(h.imp_size, 40);
        assert_eq!(h.sections.len(), 2);
        assert_eq!(h.sections[1].raw_ptr, 0x400);
        assert!(parse_header(&[0u8; 16]).is_none());
    }

    #[test]
    fn null_less_import_names_are_skipped() {
        let mut b = fixture(40, 0x1000);
        b[0x500..0x800].fill(0x41); // iki ad da NUL'suz
        let h = fixture_header();
        let r = import_names(&b, &h);
        assert!(r.dlls.is_empty(), "devasa DLL adı üretilmemeli: {:?}", r.dlls);
        assert!(r.functions.is_empty());
        assert_eq!(r.sayi, 0);
    }

    #[test]
    fn null_less_name_is_rejected_not_truncated_into_a_huge_string() {
        let mut b = vec![0x41u8; CSTR_MAX + 4096];
        assert_eq!(cstr(&b, 0), None);
        b[CSTR_MAX - 1] = 0; // tam sınırda NUL kabul edilir (511 karakter)
        assert_eq!(cstr(&b, 0).map(|s| s.len()), Some(CSTR_MAX - 1));
    }
}
