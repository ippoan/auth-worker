/**
 * Chrome 拡張のブラウザ端末 (role `device-browser`) の pairing まわり (ohishi-exp/ohishi-pwa)。
 *
 * 流れは既存の headless pairing (`lib/device-pair.ts`) そのもので、この role のときだけ次を足す:
 *
 *   - 有効期限を短くする (`BROWSER_PAIRING_TTL_SECONDS`、5 分)
 *   - 承認者へ LINE WORKS で承認依頼を送る (宛先は `device-notify-targets` の `device-browser`。
 *     本文に照合コード・端末名・承認 URL を入れる。拡張の画面にも同じ照合コードが出る)
 *   - start は認証なしで叩けるので、同じ IP からの連打を 60 秒に 1 回へ抑える (通知の乱発を防ぐ)
 *
 * PWA の Worker は `verifyBrowserDeviceToken` を RPC (`BrowserDeviceEntrypoint`) 越しに呼ぶ。
 * JWT の署名・期限に加えて **credential が失効していないかを毎回 KV で見る** ので、
 * 一覧画面 (`/device/browsers`) で失効すれば JWT の残り時間を待たずに止まる。
 */
import type { Env } from "../index";
import { DEVICE_JWT_AUDIENCE, DEVICE_ROLE_BROWSER, getDeviceRecord, listDeviceRecordsByTenant } from "./device";
import type { DeviceRecord } from "./device";
import { resolveNotifyRecipient, sendDeviceNotify } from "./device-notify-send";
import { verifyJwt } from "./jwt";
import { resolveSecret } from "./secret";

/** ブラウザ端末の承認待ちの有効期限 (秒)。 */
export const BROWSER_PAIRING_TTL_SECONDS = 300;
/** 同じ IP からの start を抑える間隔 (秒、KV の最短 TTL)。 */
export const BROWSER_PAIRING_IP_WINDOW_SECONDS = 60;
/** 端末名 (拡張が送る label) の上限。 */
export const BROWSER_LABEL_MAX = 80;

const IP_PREFIX = "devpair:browser-ip:";

/** Chrome 拡張が付ける端末トークンのヘッダー (PWA の Worker と `/oidc/authorize` が読む)。 */
export const BROWSER_DEVICE_HEADER = "X-Ohishi-Device";
/** Access に渡す端末の identity の email のドメイン (実在の宛先ではない。Access のポリシーで絞る用)。 */
export const BROWSER_DEVICE_EMAIL_DOMAIN = "browser.devices.ippoan.org";

/** label を 1 行・上限文字数に整える。空なら既定名。 */
export function sanitizeBrowserLabel(raw: string): string {
  // 制御文字を空白に (通知本文・承認画面が崩れないように)
  // eslint-disable-next-line no-control-regex
  const s = raw.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return (s || "ブラウザ (名前なし)").slice(0, BROWSER_LABEL_MAX);
}

/**
 * 同じ IP からの start を窓の間 1 回に抑える。通してよければ true (そのとき窓を始める)。
 * IP が取れないとき (ローカル・テスト) は抑えない。
 */
export async function takeBrowserPairingSlot(env: Env, ip: string | null): Promise<boolean> {
  if (!ip) return true;
  const key = IP_PREFIX + ip;
  if (await env.AUTH_CONFIG.get(key)) return false;
  await env.AUTH_CONFIG.put(key, "1", { expirationTtl: BROWSER_PAIRING_IP_WINDOW_SECONDS });
  return true;
}

/** 承認依頼の本文。 */
export function browserPairingNotifyText(userCode: string, label: string, approveUrl: string): string {
  return [
    "【ブラウザ端末の承認依頼】",
    `照合コード: ${userCode}`,
    `端末: ${label}`,
    `有効期限: ${Math.round(BROWSER_PAIRING_TTL_SECONDS / 60)} 分`,
    "拡張の画面と照合コードが同じときだけ承認してください。",
    approveUrl,
  ].join("\n");
}

/**
 * 承認依頼を送る。送れたら true。宛先が無い・送信の失敗は false (pairing 自体は続ける。
 * 拡張は「通知が届かなかった」と出し、照合コードを口頭で伝えてもらう)。throw しない。
 */
export async function notifyBrowserPairing(
  env: Env,
  userCode: string,
  label: string,
  approveUrl: string,
): Promise<boolean> {
  try {
    const recipient = await resolveNotifyRecipient(env, DEVICE_ROLE_BROWSER);
    if (!recipient) {
      console.error(JSON.stringify({ event: "browser_pairing_notify_no_target" }));
      return false;
    }
    const res = await sendDeviceNotify(env, recipient, browserPairingNotifyText(userCode, label, approveUrl), {
      event: "browser_pairing_notify_failed",
    });
    return res.ok;
  } catch (err) {
    console.error(
      JSON.stringify({ event: "browser_pairing_notify_failed", error: err instanceof Error ? err.name : "unknown" }),
    );
    return false;
  }
}

/** PWA の Worker に返す、確かめ済みのブラウザ端末。 */
export interface VerifiedBrowserDevice {
  device_id: string;
  tenant_id: string;
  label: string;
}

/**
 * 拡張が付けてきた device JWT を確かめる。署名・期限・aud・role に加え、credential が
 * KV に在って失効していないことまで見る。どれかが外れたら null。
 */
export async function verifyBrowserDeviceToken(env: Env, token: string): Promise<VerifiedBrowserDevice | null> {
  if (!token) return null;
  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) return null;
  const payload = await verifyJwt(token, secret, env.WORKER_ENV);
  if (!payload) return null;
  const claims = payload as unknown as { sub?: unknown; aud?: unknown; role?: unknown };
  if (claims.aud !== DEVICE_JWT_AUDIENCE || claims.role !== DEVICE_ROLE_BROWSER) return null;
  if (typeof claims.sub !== "string" || !claims.sub) return null;
  const record = await getDeviceRecord(env, claims.sub);
  if (!record || record.revoked || record.role !== DEVICE_ROLE_BROWSER) return null;
  return { device_id: record.device_id, tenant_id: record.tenant_id, label: record.label };
}

/** tenant のブラウザ端末 (失効済みも含む) を発行日時の新しい順に。 */
export async function listBrowserDevices(env: Env, tenantId: string): Promise<DeviceRecord[]> {
  const all = await listDeviceRecordsByTenant(env, tenantId, { includeRevoked: true });
  return all.filter((r) => r.role === DEVICE_ROLE_BROWSER);
}
