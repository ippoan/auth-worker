import { describe, it, expect } from "vitest";
import { isValidPrinterAddr, normalizePrinterAddr } from "../../src/lib/printer-addr";

// 宛先の規則 (Refs ippoan/alc-app#1191)。例の値は合成 (プライベート範囲の形だけ)。
describe("normalizePrinterAddr / isValidPrinterAddr", () => {
  it.each([
    ["10.0.0.1", "10.0.0.1:631"],
    ["10.255.255.255:631", "10.255.255.255:631"],
    ["172.16.0.1", "172.16.0.1:631"],
    ["172.31.255.254:631", "172.31.255.254:631"],
    ["192.168.0.10", "192.168.0.10:631"],
    ["192.168.1.20:631", "192.168.1.20:631"],
    ["10.0.0.0", "10.0.0.0:631"],
  ])("%s → %s", (input, want) => {
    expect(normalizePrinterAddr(input)).toBe(want);
    expect(isValidPrinterAddr(input)).toBe(true);
  });

  it.each([
    // プライベートの外
    "192.0.2.10",
    "8.8.8.8:631",
    "172.15.0.1",
    "172.32.0.1",
    "192.169.0.1",
    "11.0.0.1",
    "127.0.0.1",
    // port は 631 だけ
    "192.168.1.20:80",
    "192.168.1.20:6310",
    "192.168.1.20:",
    // 形が違う
    "printer.local",
    "printer.local:631",
    "192.168.1",
    "192.168.1.20.5",
    "192.168.1.256",
    "192.168.01.20",
    "192.168.1.20 ",
    " 192.168.1.20",
    "192.168..20",
    "",
    "[::1]:631",
    "fe80::1",
  ])("%s → null", (input) => {
    expect(normalizePrinterAddr(input)).toBeNull();
    expect(isValidPrinterAddr(input)).toBe(false);
  });

  it.each([null, undefined, 1921681020, { addr: "192.168.1.20" }])("文字列でない %s → null", (input) => {
    expect(normalizePrinterAddr(input)).toBeNull();
  });
});
