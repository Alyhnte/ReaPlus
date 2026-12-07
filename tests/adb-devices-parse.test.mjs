// adb-devices-parse.test.mjs: ADB-1 — adb devices çıkışının saf ayrıştırması
// (gerçek adb/cihaz yok; UNVERIFIED satırını kanıtla kapatır).
// Koş: node --test tests/adb-devices-parse.test.mjs tests/apk-adb2.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseAdbDevices, parseAdbDevicesDetailed } from "../dist/rea-domains/android/AdbBridge.js";

describe("ADB-1: adb devices durum kolonu", () => {
  it('seride "device" geçen offline satır cihaz sayılmaz', () => {
    assert.deepEqual(parseAdbDevices("List of devices attached\nfake-device\toffline\n"), []);
  });

  it("durum=device satırı cihazdır", () => {
    assert.deepEqual(parseAdbDevices("List of devices attached\nreal\t\tdevice\n"), ["real"]);
  });

  it("mDNS kablosuz serisi TCP olarak sınıflanır", () => {
    const cikti = "List of devices attached\n" +
      "adb-tls-connect.192-168-1-10._tcp.,\t\tdevice product:pixel transport_id:2\n" +
      "real-serie\t\tdevice product:pixel transport_id:1\n";
    const detay = parseAdbDevicesDetailed(cikti);
    const mdns = detay.find((c) => c.seri.startsWith("adb-tls-connect."));
    const usb = detay.find((c) => c.seri === "real-serie");
    assert.equal(mdns.tur, "tcp");
    assert.notEqual(usb.tur, "tcp"); // USB olduğu uydurulmaz: unknown kalır
    // USB/bilinmeyen önce, TCP sonra (varsayılan cihaz seçiminde USB önceliği).
    assert.deepEqual(parseAdbDevices(cikti), ["real-serie", "adb-tls-connect.192-168-1-10._tcp.,"]);
  });

  it("emulator/ bilinmeyen seri TCP ya da USB diye uydurulmaz", () => {
    const d = parseAdbDevicesDetailed("List of devices attached\nemulator-5554\tdevice\n");
    assert.deepEqual(d, [{ seri: "emulator-5554", durum: "device", tur: "unknown" }]);
  });

  it("unauthorized/offline cihaz listeye girmez", () => {
    const cikti = "List of devices attached\nbir\t\tunauthorized\niki\t\toffline\nuc\tdevice\n";
    assert.deepEqual(parseAdbDevices(cikti), ["uc"]);
  });
});
