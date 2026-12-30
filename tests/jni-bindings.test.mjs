// jni-bindings.test.mjs: WP-32-D — JNI metin bağlamaları (yürütme/device yok).
// Koş: node --test tests/jni-bindings.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_android_jni } from "../dist/rea-domains/android/JadxBridge.js";

const NATIVE = [
  "#include <jni.h>",
  "JNINativeMethod yontemler[] = {",
  '    {"basla", "(I)V", (void*)Java_com_ornek_Ornek_basla},',
  '    {"durum", "()Z", (void*)Java_com_ornek_Ornek_durum},',
  "};",
  "JNIEXPORT void JNICALL Java_com_ornek_Ornek_duru(void* env) {}",
  "JNIEXPORT void JNICALL Java_com_ornek_Ornek_basla(void* env, jobject thiz, jint x) {}",
  "static void init() { System.loadLibrary(\"ornek-jni\"); }",
  "static void dinamik() { System.loadLibrary(libAdi); }",
].join("\n");

describe("reaplus_android_jni (statik metin)", () => {
  it("RegisterNatives tablosu, Java_* simgeleri ve loadLibrary adları çıkarılır", () => {
    const r = reaplus_android_jni(NATIVE, { dosya: "jni.c" });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_android_jni");
    assert.equal(r.details.dosya, "jni.c");
    const natives = r.details.natives;
    assert.equal(natives.length, 2);
    assert.deepEqual(natives.map((n) => n.name), ["basla", "durum"]);
    assert.deepEqual(natives.map((n) => n.signature), ["(I)V", "()Z"]);
    assert.ok(natives.every((n) => n.offset >= 0 && n.table === "yontemler"));
    const exports = r.details.exports;
    assert.ok(exports.some((e) => e.symbol === "Java_com_ornek_Ornek_basla"));
    assert.ok(exports.some((e) => e.symbol === "Java_com_ornek_Ornek_duru"));
    assert.deepEqual(r.details.libraries.map((l) => l.name), ["ornek-jni"]);
    assert.ok(r.details.unknown.some((u) => /libAdi/.test(u.ifade ?? "")));
  });

  it(" RegisterNatives çağrısı tabloya bağlanır; eşleşmeyen tablo unknown", () => {
    const kaynak = [
      'JNINativeMethod tablo[] = { {"x", "()V", 0} };',
      "RegisterNatives(env, klaz, tablo, 1);",
      "RegisterNatives(env, klaz, bulunamayan, 1);",
    ].join("\n");
    const r = reaplus_android_jni(kaynak);
    assert.equal(r.ok, true);
    assert.ok(r.details.natives.some((n) => n.name === "x" && n.call_offset >= 0));
    assert.ok(r.details.unknown.some((u) => /bulunamayan/.test(u.ifade ?? "")));
  });

  it("boş girdi ve sayfa sınırı kapı/uyarı üretir", () => {
    assert.equal(reaplus_android_jni("").ok, false);
    const r = reaplus_android_jni(NATIVE, { offset: 0, limit: 1 });
    assert.equal(r.details.natives.length, 1);
    assert.equal(r.details.truncated.natives, true);
    assert.equal(reaplus_android_jni(NATIVE, { limit: -1 }).ok, false);
  });
});
