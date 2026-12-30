// PKCS#7 SignedData (META-INF/*.RSA|DSA|EC) içinden imzacı X.509 sertifikaları.
type Tlv = { tag: number; start: number; body: number; end: number };

// DER/BER tek öğe; belirsiz uzunluk (0x80) iç öğeler gezilerek kapatılır.
function tlv(b: Buffer, p: number, depth = 0): Tlv | null {
  if (p + 2 > b.length || depth > 32) return null;
  const tag = b[p] as number;
  if ((tag & 0x1f) === 0x1f) return null;
  let len = b[p + 1] as number;
  let body = p + 2;
  if (len === 0x80) {
    let q = body;
    while (q + 2 <= b.length && !(b[q] === 0 && b[q + 1] === 0)) {
      const c = tlv(b, q, depth + 1);
      if (!c) return null;
      q = c.end;
    }
    return { tag, start: p, body, end: q + 2 };
  }
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n > 4 || body + n > b.length) return null;
    len = b.readUIntBE(body, n);
    body += n;
  }
  return body + len <= b.length ? { tag, start: p, body, end: body + len } : null;
}

function children(b: Buffer, t: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let p = t.body;
  while (p < t.end && out.length < 64) {
    if (b[p] === 0 && b[p + 1] === 0) break;
    const c = tlv(b, p);
    if (!c) break;
    out.push(c);
    p = c.end;
  }
  return out;
}

// Sertifikaların DER baytları; SignerInfo'nun seri numarasıyla eşleşen önce gelir.
export function pkcs7Certificates(der: Buffer): Buffer[] {
  const top = tlv(der, 0);
  if (!top || top.tag !== 0x30) return [];
  const [oid, content] = children(der, top);
  if (!oid || !content || content.tag !== 0xa0) return [];
  const signedData = children(der, content)[0];
  if (!signedData) return [];
  const parts = children(der, signedData);
  const certSet = parts.find((c) => c.tag === 0xa0);
  if (!certSet) return [];
  const certs = children(der, certSet).filter((c) => c.tag === 0x30);
  const serialOf = (cert: Tlv): string => {
    const tbs = children(der, cert)[0];
    if (!tbs) return "";
    const fields = children(der, tbs);
    const serial = fields[0]?.tag === 0xa0 ? fields[1] : fields[0];
    return serial ? der.subarray(serial.body, serial.end).toString("hex") : "";
  };
  const signerSerials = new Set<string>();
  const signerInfos = parts[parts.length - 1];
  if (signerInfos?.tag === 0x31) {
    for (const si of children(der, signerInfos)) {
      const issuerAndSerial = children(der, si)[1];
      const serial = issuerAndSerial?.tag === 0x30 ? children(der, issuerAndSerial)[1] : undefined;
      if (serial) signerSerials.add(der.subarray(serial.body, serial.end).toString("hex"));
    }
  }
  return certs
    .sort((a, b) => Number(signerSerials.has(serialOf(b))) - Number(signerSerials.has(serialOf(a))))
    .map((c) => der.subarray(c.start, c.end));
}
