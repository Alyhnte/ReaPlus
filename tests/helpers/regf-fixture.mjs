// Builds a small regf hive from { keys: {name: node}, values: {name: [type, Buffer]} }.
export const sz = (s) => [1, Buffer.from(`${s}\0`, "utf16le")];
export const dword = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return [4, b]; };
export const bin = (b) => [3, b];

export function buildHive(tree) {
  const bins = Buffer.alloc(65536);
  let next = 32;
  const cell = (data) => {
    const size = (data.length + 4 + 7) & ~7;
    const offset = next;
    bins.writeInt32LE(-size, offset);
    data.copy(bins, offset + 4);
    next += size;
    return offset;
  };
  const offsets = (list) => { const b = Buffer.alloc(list.length * 4); list.forEach((o, i) => b.writeUInt32LE(o, i * 4)); return b; };
  const value = (name, [type, data]) => {
    const vk = Buffer.alloc(20 + name.length);
    vk.write("vk");
    vk.writeUInt16LE(name.length, 2);
    if (data.length <= 4) {
      vk.writeUInt32LE((data.length | 0x80000000) >>> 0, 4);
      data.copy(vk, 8);
    } else {
      vk.writeUInt32LE(data.length, 4);
      vk.writeUInt32LE(cell(data), 8);
    }
    vk.writeUInt32LE(type, 12);
    vk.writeUInt16LE(1, 16);
    vk.write(name, 20, "latin1");
    return cell(vk);
  };
  const key = (name, node) => {
    const children = Object.entries(node.keys ?? {}).map(([n, child]) => key(n, child));
    const values = Object.entries(node.values ?? {}).map(([n, v]) => value(n, v));
    const nk = Buffer.alloc(76 + name.length);
    nk.write("nk");
    nk.writeUInt16LE(0x20, 2);
    nk.writeBigUInt64LE(133000000000000000n, 4);
    nk.writeUInt32LE(children.length, 20);
    if (children.length) {
      const li = Buffer.alloc(4);
      li.write("li");
      li.writeUInt16LE(children.length, 2);
      nk.writeUInt32LE(cell(Buffer.concat([li, offsets(children)])), 28);
    }
    nk.writeUInt32LE(values.length, 36);
    if (values.length) nk.writeUInt32LE(cell(offsets(values)), 40);
    nk.writeUInt16LE(name.length, 72);
    nk.write(name, 76, "latin1");
    return cell(nk);
  };
  const root = key("ROOT", tree);
  const header = Buffer.alloc(4096);
  header.write("regf");
  header.writeUInt32LE(1, 4);
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(5, 24);
  header.writeUInt32LE(root, 36);
  return Buffer.concat([header, bins]);
}
