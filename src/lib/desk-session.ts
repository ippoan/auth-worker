/**
 * 点呼受付 (alc-app の `?role=tenko_desk`) の「翌朝まで保つ」ログイン (Google / LINE WORKS) の置き場。
 *
 * alc-app は無操作 5 分で共有 cookie ごとログアウトし、access JWT の寿命も 1 時間なので、
 * 点呼受付を開いたままの PC では都度ログインが要る。点呼受付から「保つ」を選んで
 * ログインした PC にだけ、JWT を取り直すための別の cookie を配る。
 *
 * - cookie は opaque な乱数で **HttpOnly・host-only・Path=/desk-session**。画面の JS からは読めず、
 *   ほかの口にも送られない。KV には sha256 だけを置く
 * - 期限は次の朝 {@link DESK_SESSION_END_HOUR_JST} 時 (JST)。使っても延びない (毎朝 1 回ログインする)
 * - 取り直せるのは、ログインの戻り先だった origin の画面だけ (`origin` を記録し、要求の Origin と照合する)
 */
import type { Env } from "../index";
import { sha256Hex } from "./device";

/** ログインの入口 (`/oauth/google/redirect?keep=…`、`/oauth/lineworks/redirect?keep=…`) で受ける値 */
export const DESK_SESSION_KEEP = "tenko_desk";
export const DESK_SESSION_COOKIE = "logi_desk_session";
export const DESK_SESSION_PATH = "/desk-session";
/** 切れる時刻 (JST)。0 時にすると夜の点呼の途中で切れる */
export const DESK_SESSION_END_HOUR_JST = 4;
/** 残りがこれより短ければ次の日の朝まで (明け方のログインがすぐ切れないように) */
const MIN_REMAINING_SEC = 3600;
const DAY_SEC = 86400;
const JST_OFFSET_SEC = 9 * 3600;

/** 取り直しのたびに利用者を引き直すための、ログインの相手ごとの鍵 */
export type DeskSessionIdentity =
  | { google_sub: string }
  | { lineworks_id: string; tenant_id: string };

export type DeskSessionRecord = DeskSessionIdentity & {
  email: string;
  name: string;
  /** ログインの戻り先の origin。取り直しの要求の Origin と一致しなければ渡さない */
  origin: string;
  /** 失効時刻 (unix 秒) */
  expires_at: number;
};

/** 次に切れる時刻 (unix 秒) */
export function deskSessionExpiresAt(nowSec: number): number {
  const jst = nowSec + JST_OFFSET_SEC;
  let end = jst - (jst % DAY_SEC) + DESK_SESSION_END_HOUR_JST * 3600;
  while (end - jst < MIN_REMAINING_SEC) end += DAY_SEC;
  return end - JST_OFFSET_SEC;
}

/** KV の key。AUTH_CONFIG は本番と staging で同じ namespace なので env で分ける */
async function recordKey(env: Env, raw: string): Promise<string> {
  return `desk_session:${env.WORKER_ENV || "prod"}:${await sha256Hex(raw)}`;
}

function readCookie(request: Request): string | null {
  const m = new RegExp(`(?:^|;\\s*)${DESK_SESSION_COOKIE}=([0-9a-f]{64})(?:;|$)`).exec(
    request.headers.get("Cookie") ?? "",
  );
  return m ? m[1]! : null;
}

/** 発行して Set-Cookie の値を返す */
export async function issueDeskSession(
  env: Env,
  user: DeskSessionIdentity & Pick<DeskSessionRecord, "email" | "name" | "origin">,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<string> {
  const raw = [...crypto.getRandomValues(new Uint8Array(32))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const expiresAt = deskSessionExpiresAt(nowSec);
  const ttl = expiresAt - nowSec;
  const record: DeskSessionRecord = { ...user, expires_at: expiresAt };
  await env.AUTH_CONFIG.put(await recordKey(env, raw), JSON.stringify(record), { expirationTtl: ttl });
  return `${DESK_SESSION_COOKIE}=${raw}; Path=${DESK_SESSION_PATH}; Max-Age=${ttl}; Secure; HttpOnly; SameSite=Lax`;
}

/** 要求の cookie に当たる記録。無い・切れている・別の origin からの要求なら null */
export async function readDeskSession(
  env: Env,
  request: Request,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<DeskSessionRecord | null> {
  const raw = readCookie(request);
  if (!raw) return null;
  const json = await env.AUTH_CONFIG.get(await recordKey(env, raw));
  if (!json) return null;
  const record = JSON.parse(json) as DeskSessionRecord;
  if (record.expires_at <= nowSec || record.origin !== request.headers.get("Origin")) return null;
  return record;
}

/** 要求の cookie の記録を消す (無ければ何もしない) */
export async function deleteDeskSession(env: Env, request: Request): Promise<void> {
  const raw = readCookie(request);
  if (raw) await env.AUTH_CONFIG.delete(await recordKey(env, raw));
}

export function clearDeskSessionCookie(): string {
  return `${DESK_SESSION_COOKIE}=; Path=${DESK_SESSION_PATH}; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}
