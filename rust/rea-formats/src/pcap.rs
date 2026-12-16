//! Klasik pcap global/paket başlıkları için bağımlılıksız, sınırlı envanter.
//! Gerçek yakalama/yürütme YOK; yalnız verilen baytlar okunur.

pub const MAGIC_US_LE: u32 = 0xa1b2c3d4;
// Magic aynı sayıdır; bayt sırası endian'ı belirler.
pub const MAGIC_US_BE: u32 = 0xa1b2c3d4;
pub const MAGIC_NS_LE: u32 = 0xa1b23c4d;
pub const MAGIC_NS_BE: u32 = 0xa1b23c4d;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapHeader {
    pub endian: String,
    pub nanoseconds: bool,
    pub version_major: u16,
    pub version_minor: u16,
    pub snaplen: u32,
    pub linktype: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapPacket {
    pub index: usize,
    pub ts_sec: u32,
    pub ts_frac: u32,
    pub caplen: u32,
    pub origlen: u32,
    pub offset: usize,
    pub family: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub protocol: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub seq: Option<u32>,
    pub bytes_limited: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapInfo {
    pub header: PcapHeader,
    pub packets: Vec<PcapPacket>,
    pub total_packets: usize,
    pub total_bytes: usize,
    pub truncated: PcapTruncated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapTruncated {
    pub packets: bool,
    pub bytes: bool,
    pub scan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcapLimits {
    pub max_packets: usize,
    pub max_captured_bytes_per_packet: usize,
    pub total_scan_cap: usize,
}

impl Default for PcapLimits {
    fn default() -> Self {
        Self { max_packets: 10_000, max_captured_bytes_per_packet: 65535, total_scan_cap: 256 * 1024 * 1024 }
    }
}

fn u16at(b: &[u8], o: usize, le: bool) -> u16 {
    if le { u16::from_le_bytes([b[o], b[o + 1]]) } else { u16::from_be_bytes([b[o], b[o + 1]]) }
}
fn u32at(b: &[u8], o: usize, le: bool) -> u32 {
    let a = [b[o], b[o + 1], b[o + 2], b[o + 3]];
    if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
}

fn ip_str(b: &[u8], o: usize) -> String {
    format!("{}.{}.{}.{}", b[o], b[o + 1], b[o + 2], b[o + 3])
}

fn frame_summary(frame: &[u8], linktype: u32) -> (Option<String>, Option<String>, Option<String>, Option<u8>, Option<u16>, Option<u16>, Option<u32>) {
    let mut off = if linktype == 1 { 14usize } else if linktype == 101 { 0usize } else { return (None, None, None, None, None, None, None) };
    if linktype == 1 {
        if frame.len() < 14 { return (Some("Ethernet".to_string()), None, None, None, None, None, None); }
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == 0x8100 && frame.len() >= 18 {
            ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            off = 18;
        }
        if ethertype != 0x0800 { return (Some("Ethernet".to_string()), None, None, None, None, None, None); }
    }
    if frame.len() < off + 20 { return (Some("IPv4".to_string()), None, None, None, None, None, None); }
    let protocol = frame[off + 9];
    let src = ip_str(frame, off + 12);
    let dst = ip_str(frame, off + 16);
    let ihl = ((frame[off] & 0x0f) as usize) * 4;
    if ihl < 20 || off + ihl > frame.len() {
        return (Some("IPv4".to_string()), Some(src), Some(dst), Some(protocol), None, None, None);
    }
    let t = off + ihl;
    if protocol == 6 && t + 20 <= frame.len() {
        return (
            Some("TCP".to_string()), Some(src), Some(dst), Some(protocol),
            Some(u16::from_be_bytes([frame[t], frame[t + 1]])),
            Some(u16::from_be_bytes([frame[t + 2], frame[t + 3]])),
            Some(u32::from_be_bytes([frame[t + 4], frame[t + 5], frame[t + 6], frame[t + 7]])),
        );
    }
    if protocol == 17 && t + 8 <= frame.len() {
        return (
            Some("UDP".to_string()), Some(src), Some(dst), Some(protocol),
            Some(u16::from_be_bytes([frame[t], frame[t + 1]])),
            Some(u16::from_be_bytes([frame[t + 2], frame[t + 3]])), None,
        );
    }
    (Some("IPv4".to_string()), Some(src), Some(dst), Some(protocol), None, None, None)
}

/// Bounded pcap inventory. Bozuk/kesik girdide Err(detail).
pub fn parse_pcap(bytes: &[u8], limits: PcapLimits) -> Result<PcapInfo, String> {
    if bytes.len() < 24 { return Err("kesik pcap global başlığı".to_string()); }
    let le_magic = u32at(bytes, 0, true);
    let be_magic = u32at(bytes, 0, false);
    let (le, nanoseconds) = if le_magic == MAGIC_US_LE {
        (true, false)
    } else if le_magic == MAGIC_NS_LE {
        (true, true)
    } else if be_magic == MAGIC_US_BE {
        (false, false)
    } else if be_magic == MAGIC_NS_BE {
        (false, true)
    } else {
        return Err("desteklenmeyen pcap büyüsü".to_string());
    };
    let header = PcapHeader {
        endian: if le { "little".to_string() } else { "big".to_string() },
        nanoseconds,
        version_major: u16at(bytes, 4, le),
        version_minor: u16at(bytes, 6, le),
        snaplen: u32at(bytes, 16, le),
        linktype: u32at(bytes, 20, le),
    };
    let mut truncated = PcapTruncated { packets: false, bytes: false, scan: false };
    if bytes.len() > limits.total_scan_cap { truncated.scan = true; }
    let son = bytes.len().min(limits.total_scan_cap);
    let mut off = 24usize;
    let mut total_bytes = 0usize;
    let mut packets = Vec::new();
    let mut limit_stop = false;
    while off + 16 <= son {
        if packets.len() >= limits.max_packets { truncated.packets = true; limit_stop = true; break; }
        let ts_sec = u32at(bytes, off, le);
        let ts_frac = u32at(bytes, off + 4, le);
        let caplen = u32at(bytes, off + 8, le) as usize;
        let origlen = u32at(bytes, off + 12, le);
        let veri_bas = off + 16;
        let veri_son = veri_bas.checked_add(caplen).ok_or_else(|| "pcap uzunluk taşması".to_string())?;
        if veri_son > son { truncated.scan = true; limit_stop = true; break; } // tarama tavanı kesiti
        let sinirli = caplen > limits.max_captured_bytes_per_packet;
        if sinirli { truncated.bytes = true; }
        let okunur_son = veri_bas + caplen.min(limits.max_captured_bytes_per_packet);
        let (family, src_ip, dst_ip, protocol, src_port, dst_port, seq) = frame_summary(&bytes[veri_bas..okunur_son], header.linktype);
        packets.push(PcapPacket {
            index: packets.len(), ts_sec, ts_frac, caplen: caplen as u32, origlen,
            offset: off, family, src_ip, dst_ip, protocol, src_port, dst_port, seq,
            bytes_limited: sinirli,
        });
        total_bytes += caplen;
        off = veri_son;
        if total_bytes >= limits.total_scan_cap { truncated.scan = true; limit_stop = true; break; }
    }
    if packets.len() >= limits.max_packets && off < son {
        truncated.packets = true;
        limit_stop = true;
    }
    // Kalan baytlar limit yüzünden değilse kesik paket başlığıdır: sessiz ok:true yok.
    if off < son && !limit_stop { return Err("kesik pcap paket başlığı".to_string()); }
    let total_packets = packets.len();
    Ok(PcapInfo { header, packets, total_packets, total_bytes, truncated })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_le(v: u32) -> [u8; 4] { v.to_le_bytes() }
    fn u16_le(v: u16) -> [u8; 2] { v.to_le_bytes() }

    fn eth_ip_tcp() -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&40u16.to_be_bytes());
        f[23] = 6; // TCP
        f[26..30].copy_from_slice(&[10, 0, 0, 1]);
        f[30..34].copy_from_slice(&[10, 0, 0, 2]);
        f[34..36].copy_from_slice(&1234u16.to_be_bytes());
        f[36..38].copy_from_slice(&443u16.to_be_bytes());
        f[38..42].copy_from_slice(&7u32.to_be_bytes());
        f[46] = 0x50;
        f
    }

    fn pcap(magic: u32, le: bool, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut gh = vec![0u8; 24];
        let m = if le { u32_le(magic) } else { magic.to_be_bytes() };
        gh[0..4].copy_from_slice(&m);
        if le {
            gh[4..6].copy_from_slice(&u16_le(2));
            gh[6..8].copy_from_slice(&u16_le(4));
            gh[16..20].copy_from_slice(&u32_le(65535));
            gh[20..24].copy_from_slice(&u32_le(1));
        } else {
            gh[4..6].copy_from_slice(&2u16.to_be_bytes());
            gh[6..8].copy_from_slice(&4u16.to_be_bytes());
            gh[16..20].copy_from_slice(&65535u32.to_be_bytes());
            gh[20..24].copy_from_slice(&1u32.to_be_bytes());
        }
        let mut out = gh;
        for (i, frame) in frames.iter().enumerate() {
            let mut ph = vec![0u8; 16];
            let ts = (1700000000u32 + i as u32).to_be_bytes();
            let n = (frame.len() as u32).to_bytes_for(le);
            ph[0..4].copy_from_slice(&ts_for(ts, le));
            ph[8..12].copy_from_slice(&n);
            ph[12..16].copy_from_slice(&n);
            out.extend(ph);
            out.extend(frame);
        }
        out
    }

    trait BytesFor { fn to_bytes_for(self, le: bool) -> [u8; 4]; }
    impl BytesFor for u32 {
        fn to_bytes_for(self, le: bool) -> [u8; 4] { if le { self.to_le_bytes() } else { self.to_be_bytes() } }
    }
    fn ts_for(ts: [u8; 4], le: bool) -> [u8; 4] {
        if le { u32::from_be_bytes(ts).to_le_bytes() } else { ts }
    }

    #[test]
    fn le_micro_pcap_paket_ve_tcp_alanlari() {
        let b = pcap(MAGIC_US_LE, true, &[eth_ip_tcp()]);
        let r = parse_pcap(&b, PcapLimits::default()).expect("pcap okunmalı");
        assert_eq!(r.header.endian, "little");
        assert_eq!(r.header.nanoseconds, false);
        assert_eq!(r.header.linktype, 1);
        assert_eq!(r.packets.len(), 1);
        let p = &r.packets[0];
        assert_eq!(p.ts_sec, 1700000000);
        assert_eq!(p.caplen, 54);
        assert_eq!(p.family.as_deref(), Some("TCP"));
        assert_eq!(p.src_port, Some(1234));
        assert_eq!(p.dst_port, Some(443));
        assert_eq!(p.seq, Some(7));
    }

    #[test]
    fn be_nano_pcap_basligi() {
        let b = pcap(MAGIC_NS_BE, false, &[eth_ip_tcp()]);
        let r = parse_pcap(&b, PcapLimits::default()).expect("pcap okunmalı");
        assert_eq!(r.header.endian, "big");
        assert_eq!(r.header.nanoseconds, true);
        assert_eq!(r.packets[0].ts_sec, 1700000000);
    }

    #[test]
    fn kesik_ve_yanlis_magic_err() {
        assert!(parse_pcap(&[0u8; 10], PcapLimits::default()).is_err());
        let mut b = pcap(MAGIC_US_LE, true, &[eth_ip_tcp()]);
        b.truncate(30);
        assert!(parse_pcap(&b, PcapLimits::default()).is_err());
        b[0] = 0xff;
        assert!(parse_pcap(&b, PcapLimits::default()).is_err());
    }

    #[test]
    fn ihl_bes_alti_tcp_cozmez_ipv4_doner() {
        let mut f = eth_ip_tcp();
        f[14] = 0x40; // IHL = 0 (< 5) -> 0 bytes, must not read IP header as TCP ports
        let b = pcap(MAGIC_US_LE, true, &[f]);
        let r = parse_pcap(&b, PcapLimits::default()).expect("pcap okunmalı");
        assert_eq!(r.packets[0].family.as_deref(), Some("IPv4"));
        assert_eq!(r.packets[0].src_port, None);
    }
}
