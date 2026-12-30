// Testler için en küçük geçerli MSF 7.00 PDB: superblock + akış dizini + bilgi akışı (1).
export function sahteMsfPdb(guid, yas, { bozuk = false, guidVar = true } = {}) {
  const BLOK = 4096;
  const b = Buffer.alloc(BLOK * 6, 0);
  b.write(bozuk ? "BOZUK-ICERIK" : "Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0", 0, "latin1");
  if (bozuk) return b;
  b.writeUInt32LE(BLOK, 32);
  b.writeUInt32LE(1, 36);
  b.writeUInt32LE(6, 40);
  b.writeUInt32LE(16, 44); // dizin: akış sayısı + 2 boyut + 1 blok
  b.writeUInt32LE(3, 52); // dizin blok haritası
  b.writeUInt32LE(4, 3 * BLOK);
  const d = 4 * BLOK;
  b.writeUInt32LE(2, d);
  b.writeUInt32LE(0, d + 4);
  b.writeUInt32LE(28, d + 8);
  b.writeUInt32LE(5, d + 12);
  const bilgi = 5 * BLOK;
  b.writeUInt32LE(20000404, bilgi);
  b.writeUInt32LE(yas, bilgi + 8);
  if (guidVar) {
    const g = Buffer.from(guid.replace(/-/g, ""), "hex");
    g.subarray(0, 4).reverse();
    g.subarray(4, 6).reverse();
    g.subarray(6, 8).reverse();
    g.copy(b, bilgi + 12);
  }
  return b;
}
