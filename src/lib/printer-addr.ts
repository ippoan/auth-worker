/**
 * 端末のプリンターの宛先 (Refs ippoan/alc-app#1191)。印刷は alc-app → alc-cam 拡張 → host → プリンターへ IPP で
 * PDF を直送するので、宛先は拠点の LAN の中に限る。**同じ規則を auth-worker の保存時・拡張・host の 3 か所で持つ**:
 *
 * - IPv4 のプライベート範囲 (10/8・172.16/12・192.168/16) の `a.b.c.d` か `a.b.c.d:631`
 * - port は 631 だけ (省略時 631)。ホスト名は不可
 * - 各 octet は 0〜255 の 10 進 (先頭の 0 は不可。`010` を 8 進に読む実装とずれないため)
 *
 * 保存する形は正規形 `a.b.c.d:631`。
 */

const OCTET = /^(0|[1-9][0-9]{0,2})$/;

/** 宛先を正規形 `a.b.c.d:631` にする。規則に合わなければ null。 */
export function normalizePrinterAddr(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const m = /^([0-9.]+)(?::([0-9]+))?$/.exec(value);
  if (!m) return null;
  if (m[2] !== undefined && m[2] !== "631") return null;
  const parts = m[1]!.split(".");
  if (parts.length !== 4 || !parts.every((p) => OCTET.test(p) && Number(p) <= 255)) return null;
  const [a, b] = parts.map(Number) as [number, number];
  const isPrivate = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  return isPrivate ? `${parts.join(".")}:631` : null;
}

/** 宛先が規則に合うか (`normalizePrinterAddr` が null でないか)。 */
export function isValidPrinterAddr(value: unknown): boolean {
  return normalizePrinterAddr(value) !== null;
}
