/**
 * POST /device/phone-support-token — 社員アプリの「サポートを受ける」の鍵 (Refs ippoan/alc-app#1250)。
 *
 * 社員証の代わりに登録した携帯は、登録の鍵の署名だけで「どの会社の、誰の携帯か」を示せる。端末としての別の承認
 * (`/device/pair/*`) を求めない。まだ登録していない携帯は、今までどおり承認を受ける。
 *
 * - 署名・登録・持ち主の在籍は alc-people-worker が毎回確かめる (登録を消せば、次からは出ない)
 * - 渡す鍵は承認した端末と同じ種別 `device-phone-remote`。できるのは、自分の画面をシステム管理者に見せることだけ
 */
import type { Env } from "../index";
import { DEVICE_JWT_TTL_SECONDS, DEVICE_ROLE_PHONE_REMOTE, mintDeviceJwt } from "../lib/device";
import { corsJsonResponse } from "../lib/errors";
import { resolveSecret } from "../lib/secret";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function noStore(data: unknown, status = 200): Response {
  const res = corsJsonResponse(data, status);
  res.headers.set("Cache-Control", "no-store");
  return res;
}

export async function handleDevicePhoneSupportToken(request: Request, env: Env): Promise<Response> {
  if (!env.ALC_PEOPLE || !(await resolveSecret(env.JWT_SECRET))) return noStore({ error: "server_error" }, 503);
  const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
  const { tenant_id, phone_id, at, mac } = body ?? {};
  if (typeof tenant_id !== "string" || !UUID.test(tenant_id) || typeof phone_id !== "string" || !UUID.test(phone_id)
    || !Number.isSafeInteger(at) || typeof mac !== "string") {
    return noStore({ error: "bad_request" }, 400);
  }
  const res = await env.ALC_PEOPLE.fetch("https://alc-people/api/employee-phones/support", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tenant_id, phone_id, at, mac }),
  });
  // 204 だけを通す。署名が違う・登録が無い (403) と、形が違う (400) は、どれも「登録の無い携帯」
  if (res.status !== 204) {
    return res.status >= 500 ? noStore({ error: "server_error" }, 503) : noStore({ error: "unauthorized" }, 401);
  }
  const token = await mintDeviceJwt(
    env,
    { device_id: `phone:${phone_id}`, tenant_id, role: DEVICE_ROLE_PHONE_REMOTE },
    Math.floor(Date.now() / 1000),
  );
  return noStore({ access_token: token, expires_in: DEVICE_JWT_TTL_SECONDS });
}
