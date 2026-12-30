// ECMA-335 Partition III opcode tablosu (tek bayt ve 0xFE önekli).
// Operand türü: "0" yok, "I1" int8, "U1" uint8, "U2", "I4", "I8", "F4", "F8",
// "B1"/"B4" dallanma, "T" token, "S" dize token'ı, "SW" switch.
export type CilGirdi = [string, string];

function tablo(bas: number, adlar: string, tur = "0", hedef: Record<number, CilGirdi> = {}): Record<number, CilGirdi> {
  adlar.split(" ").forEach((ad, i) => { hedef[bas + i] = [ad, tur]; });
  return hedef;
}

export const CIL_OPS: Record<number, CilGirdi> = {
  ...tablo(0x00, "nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3"),
  ...tablo(0x0e, "ldarg.s ldarga.s starg.s ldloc.s ldloca.s stloc.s", "U1"),
  ...tablo(0x14, "ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8"),
  0x1f: ["ldc.i4.s", "I1"], 0x20: ["ldc.i4", "I4"], 0x21: ["ldc.i8", "I8"], 0x22: ["ldc.r4", "F4"], 0x23: ["ldc.r8", "F8"],
  ...tablo(0x25, "dup pop"),
  ...tablo(0x27, "jmp call calli", "T"),
  0x2a: ["ret", "0"],
  ...tablo(0x2b, "br.s brfalse.s brtrue.s beq.s bge.s bgt.s ble.s blt.s bne.un.s bge.un.s bgt.un.s ble.un.s blt.un.s", "B1"),
  ...tablo(0x38, "br brfalse brtrue beq bge bgt ble blt bne.un bge.un bgt.un ble.un blt.un", "B4"),
  0x45: ["switch", "SW"],
  ...tablo(0x46, "ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8"),
  ...tablo(0x6f, "callvirt cpobj ldobj", "T"),
  0x72: ["ldstr", "S"],
  ...tablo(0x73, "newobj castclass isinst", "T"),
  0x76: ["conv.r.un", "0"], 0x79: ["unbox", "T"], 0x7a: ["throw", "0"],
  ...tablo(0x7b, "ldfld ldflda stfld ldsfld ldsflda stsfld stobj", "T"),
  ...tablo(0x82, "conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un"),
  ...tablo(0x8c, "box newarr", "T"),
  0x8e: ["ldlen", "0"], 0x8f: ["ldelema", "T"],
  ...tablo(0x90, "ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref"),
  ...tablo(0xa3, "ldelem stelem unbox.any", "T"),
  ...tablo(0xb3, "conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8"),
  0xc2: ["refanyval", "T"], 0xc3: ["ckfinite", "0"], 0xc6: ["mkrefany", "T"], 0xd0: ["ldtoken", "T"],
  ...tablo(0xd1, "conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally"),
  0xdd: ["leave", "B4"], 0xde: ["leave.s", "B1"], 0xdf: ["stind.i", "0"], 0xe0: ["conv.u", "0"],
};

export const CIL_FE_OPS: Record<number, CilGirdi> = {
  ...tablo(0x00, "arglist ceq cgt cgt.un clt clt.un"),
  ...tablo(0x06, "ldftn ldvirtftn", "T"),
  ...tablo(0x09, "ldarg ldarga starg ldloc ldloca stloc", "U2"),
  0x0f: ["localloc", "0"], 0x11: ["endfilter", "0"], 0x12: ["unaligned.", "U1"], 0x13: ["volatile.", "0"], 0x14: ["tail.", "0"],
  0x15: ["initobj", "T"], 0x16: ["constrained.", "T"], 0x17: ["cpblk", "0"], 0x18: ["initblk", "0"], 0x19: ["no.", "U1"],
  0x1a: ["rethrow", "0"], 0x1c: ["sizeof", "T"], 0x1d: ["refanytype", "0"], 0x1e: ["readonly.", "0"],
};
