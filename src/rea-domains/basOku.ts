// Dosyanin yalniz ilk 'sinir' baytini okur; buyuk dosya bellege toptan alinmaz.
import { closeSync, fstatSync, openSync, readSync } from "node:fs";

export function basOku(yol: string, sinir: number): Buffer {
  const fd = openSync(yol, "r");
  try {
    const boyut = Math.min(fstatSync(fd).size, sinir);
    const tampon = Buffer.alloc(boyut);
    let dolu = 0;
    while (dolu < boyut) {
      const n = readSync(fd, tampon, dolu, boyut - dolu, dolu);
      if (n === 0) break;
      dolu += n;
    }
    return tampon.subarray(0, dolu);
  } finally {
    closeSync(fd);
  }
}
