//! rea-formats — bağımlılıksız, çevrimdışı paket envanteri ayrıştırıcıları.
//! TypeScript çalışma zamanı sahibidir; bu crate yürütülebilir şartnamedir ve
//! isteğe bağlı JSON-stdio parity oracle sunar (WP-26-A deseni).

pub mod deb;
pub mod fwimage;
pub mod headers;
pub mod oci;
pub mod pcap;
pub mod pkg;
pub mod uefi;
pub mod vsix;
