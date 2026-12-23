/**
 * POST /device/phone-share-token — 「スマホの画面を共有」(alc-app) の一時鍵。
 *
 * キオスクの機体 (Vein Station など) の USB を抜き、空いた口に会社の携帯をつなぐ。機体の鍵で取った JWT は
 * 抜いた時点で画面が捨てる (残り時間も 15 分以下) ので、**抜く前に**この鍵へ引き換えて持たせる。
 *
 * - 引き換えられるのは、キオスク・運行管理者席・測定台の鍵の JWT だけ。一時鍵 (`device-phone-share`) からは作れない
 *   (期限を延ばすには機体が要る)
 * - できることは、携帯の画面をシステム管理者に見せること (signaling の `screen-sys-` は `device-` の role を受ける) と、
 *   つないだ 1 台の台帳・記録の口だけ (`device-data-proxy.ts` の `PHONE_SHARE_ROUTES`)
 * - JWT の残り時間より長い鍵を渡すので、機体の鍵が失効していないかを登録簿で確かめてから出す
 */
import type { Env } from "../index";
import {
  DEVICE_ROLE_BP_STATION,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_PHONE_SHARE,
  DEVICE_ROLE_TENKO_MANAGER,
  getDeviceRecord,
  mintDeviceJwt,
  verifyDeviceJwt,
} from "../lib/device";
import { corsJsonResponse, extractToken } from "../lib/errors";
import { resolveSecret } from "../lib/secret";
import { getAlarmKeyRecord } from "./alarm-key";

/** 一時鍵の期限 (秒) */
export const PHONE_SHARE_TOKEN_TTL_SECONDS = 3600;

const ALLOWED_ROLES: ReadonlySet<string> = new Set([
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_TENKO_MANAGER,
  DEVICE_ROLE_BP_STATION,
]);

const ALARM_SUB_PREFIX = "alarm:";

function noStore(data: unknown, status = 200): Response {
  const res = corsJsonResponse(data, status);
  res.headers.set("Cache-Control", "no-store");
  return res;
}

/** 機体の鍵 (または端末登録) が、いまも同じテナントで有効か */
async function isStillRegistered(env: Env, sub: string, tenantId: string): Promise<boolean> {
  if (sub.startsWith(ALARM_SUB_PREFIX)) {
    const key = await getAlarmKeyRecord(env, sub.slice(ALARM_SUB_PREFIX.length));
    return !!key && key.tenant_id === tenantId && key.revoked_at === undefined;
  }
  const record = await getDeviceRecord(env, sub);
  return !!record && record.tenant_id === tenantId && !record.revoked;
}

export async function handleDevicePhoneShareToken(request: Request, env: Env): Promise<Response> {
  if (!env.AUTH_CONFIG || !(await resolveSecret(env.JWT_SECRET))) return noStore({ error: "server_error" }, 503);
  const claims = await verifyDeviceJwt(env, extractToken(request) ?? "");
  if (!claims) return noStore({ error: "unauthorized" }, 401);
  if (!ALLOWED_ROLES.has(claims.role) || !(await isStillRegistered(env, claims.sub, claims.tenant_id))) {
    return noStore({ error: "forbidden" }, 403);
  }
  const token = await mintDeviceJwt(
    env,
    { device_id: claims.sub, tenant_id: claims.tenant_id, role: DEVICE_ROLE_PHONE_SHARE },
    Math.floor(Date.now() / 1000),
    PHONE_SHARE_TOKEN_TTL_SECONDS,
    { devDevice: claims.dev_device },
  );
  return noStore({ access_token: token, expires_in: PHONE_SHARE_TOKEN_TTL_SECONDS });
}
