/**
 * PC に保つログインの置き場。種類は 2 つ ({@link KeptLoginKind}) で、違いは定義の値だけ。同じコードを通す。
 *
 * - {@link TENKO_DESK}: 点呼受付の「翌朝まで保つ」ログイン (下)
 * - {@link BT_PHONE}: 運行管理者の画面の「スマホでログイン」 (Refs ippoan/alc-app#1228)。
 *   **サーバーは「携帯が応答した」を確かめられない** — 判断は PC の中の host と画面がする。
 *   cookie が在れば携帯が無くても JWT は出る = 「この PC のログインを覚え、携帯が離れたら画面が鍵を掛ける」
 *   強さ (ユーザー了承済み)。だから携帯のアドレスは受け取らず、記録にも置かない
 *
 * ## 点呼受付 (alc-app の `?role=tenko_desk`) の「翌朝まで保つ」ログイン (Google / LINE WORKS)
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
import { ACCESS_TOKEN_EXPIRY_SECS } from "./access-token";
import { sha256Hex } from "./device";

/** ログインの入口 (`/oauth/google/redirect?keep=…`、`/oauth/lineworks/redirect?keep=…`) で受ける値 */
export const DESK_SESSION_KEEP = "tenko_desk";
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

/** 保つログインの種類ごとの違い */
export interface KeptLoginKind {
  /** ログインの入口の `keep=` で受ける値 */
  keep: string;
  /** KV の key の頭と、log の event の頭 */
  name: string;
  cookie: string;
  /** cookie の Path = 取り直しと終了の口の置き場 */
  path: string;
  /** ログインの時刻から切れる時刻を決める (どちらも unix 秒) */
  expiresAt: (nowSec: number) => number;
  /** 渡す access JWT の寿命 (秒) */
  tokenSec: number;
  /** 席の一覧 ({@link listDeskSeats}) に載せるか */
  seat: boolean;
}

export const TENKO_DESK: KeptLoginKind = {
  keep: DESK_SESSION_KEEP,
  name: "desk_session",
  cookie: "logi_desk_session",
  path: "/desk-session",
  expiresAt: deskSessionExpiresAt,
  tokenSec: ACCESS_TOKEN_EXPIRY_SECS,
  seat: true,
};

/** ログインから 90 日固定 (使っても延びない)。画面が 1 分ごとに携帯を確かめるので JWT は短くする */
export const BT_PHONE: KeptLoginKind = {
  keep: "bt_phone",
  name: "bt_session",
  cookie: "logi_bt_session",
  path: "/bt-login",
  expiresAt: (nowSec) => nowSec + 90 * DAY_SEC,
  tokenSec: 600,
  seat: false,
};

/** LINE WORKS の入口の `keep` の値に当たる種類。知らない値は undefined (Google の入口は点呼受付だけを受ける) */
export function keptLoginKind(keep: string | null | undefined): KeptLoginKind | undefined {
  return [TENKO_DESK, BT_PHONE].find((k) => k.keep === keep);
}

/** KV の key。AUTH_CONFIG は本番と staging で同じ namespace なので env で分ける */
async function recordKey(env: Env, raw: string, kind: KeptLoginKind): Promise<string> {
  return `${kind.name}:${env.WORKER_ENV || "prod"}:${await sha256Hex(raw)}`;
}

function readCookie(request: Request, kind: KeptLoginKind): string | null {
  const m = new RegExp(`(?:^|;\\s*)${kind.cookie}=([0-9a-f]{64})(?:;|$)`).exec(
    request.headers.get("Cookie") ?? "",
  );
  return m ? m[1]! : null;
}

/** 発行して Set-Cookie の値を返す */
export async function issueDeskSession(
  env: Env,
  user: DeskSessionIdentity & Pick<DeskSessionRecord, "email" | "name" | "origin">,
  nowSec: number = Math.floor(Date.now() / 1000),
  kind: KeptLoginKind = TENKO_DESK,
): Promise<string> {
  const raw = [...crypto.getRandomValues(new Uint8Array(32))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const expiresAt = kind.expiresAt(nowSec);
  const ttl = expiresAt - nowSec;
  const record: DeskSessionRecord = { ...user, expires_at: expiresAt };
  await env.AUTH_CONFIG.put(await recordKey(env, raw, kind), JSON.stringify(record), { expirationTtl: ttl });
  return `${kind.cookie}=${raw}; Path=${kind.path}; Max-Age=${ttl}; Secure; HttpOnly; SameSite=Lax`;
}

/** 要求の cookie に当たる記録。無い・切れている・別の origin からの要求なら null */
export async function readDeskSession(
  env: Env,
  request: Request,
  nowSec: number = Math.floor(Date.now() / 1000),
  kind: KeptLoginKind = TENKO_DESK,
): Promise<DeskSessionRecord | null> {
  const raw = readCookie(request, kind);
  if (!raw) return null;
  const json = await env.AUTH_CONFIG.get(await recordKey(env, raw, kind));
  if (!json) return null;
  const record = JSON.parse(json) as DeskSessionRecord;
  if (record.expires_at <= nowSec || record.origin !== request.headers.get("Origin")) return null;
  return record;
}

/** 要求の cookie の記録を消す (無ければ何もしない) */
export async function deleteDeskSession(
  env: Env,
  request: Request,
  kind: KeptLoginKind = TENKO_DESK,
): Promise<void> {
  const raw = readCookie(request, kind);
  if (raw) await env.AUTH_CONFIG.delete(await recordKey(env, raw, kind));
}

export function clearDeskSessionCookie(kind: KeptLoginKind): string {
  return `${kind.cookie}=; Path=${kind.path}; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}

/**
 * 保つログインをしている PC の一覧 (alc-app のシステム管理者の「テスト着信」の宛先)。
 *
 * JWT を取り直すたび (点呼受付を開いたときと約 50 分ごと) に {@link touchDeskSeat} が書き直し、
 * {@link SEAT_TTL_SEC} で消える = 最近開いていた PC だけが並ぶ。
 * 席の ID は cookie の乱数の sha256 の頭なので、ID から cookie は作れない
 */
const SEAT_TTL_SEC = 70 * 60;
/** KV の expirationTtl の下限 */
const KV_MIN_TTL_SEC = 60;

export interface DeskSeat {
  seat_id: string;
  email: string;
  provider: "google" | "lineworks";
}

function seatPrefix(env: Env, tenantId: string): string {
  return `desk_seat:${env.WORKER_ENV || "prod"}:${tenantId}:`;
}

/** この PC を一覧に載せて席の ID を返す。{@link readDeskSession} を通った要求にだけ使う */
export async function touchDeskSeat(
  env: Env,
  request: Request,
  tenantId: string,
  record: DeskSessionRecord,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<string> {
  const seatId = `desk-${(await sha256Hex(readCookie(request, TENKO_DESK)!)).slice(0, 16)}`;
  const seat: DeskSeat = {
    seat_id: seatId,
    email: record.email,
    provider: "google_sub" in record ? "google" : "lineworks",
  };
  await env.AUTH_CONFIG.put(`${seatPrefix(env, tenantId)}${seatId}`, JSON.stringify(seat), {
    expirationTtl: Math.max(KV_MIN_TTL_SEC, Math.min(SEAT_TTL_SEC, record.expires_at - nowSec)),
  });
  return seatId;
}

/** テナントの、最近開いていた PC の一覧 */
export async function listDeskSeats(env: Env, tenantId: string): Promise<DeskSeat[]> {
  const { keys } = await env.AUTH_CONFIG.list({ prefix: seatPrefix(env, tenantId) });
  const values = await Promise.all(keys.map(({ name }) => env.AUTH_CONFIG.get(name)));
  // 一覧を引いてから読むまでに切れたものは null
  return values.filter((v) => v !== null).map((v) => JSON.parse(v) as DeskSeat);
}
