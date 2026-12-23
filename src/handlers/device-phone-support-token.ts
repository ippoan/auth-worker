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
import { noStoreJson } from "../lib/errors";
import { verifyPhoneProof } from "../lib/phone-proof";
import { resolveSecret } from "../lib/secret";

export async function handleDevicePhoneSupportToken(request: Request, env: Env): Promise<Response> {
  if (!(await resolveSecret(env.JWT_SECRET))) return noStoreJson({ error: "server_error" }, 503);
  const phone = await verifyPhoneProof(request, env);
  if (phone instanceof Response) return phone;
  const token = await mintDeviceJwt(
    env,
    { device_id: `phone:${phone.phoneId}`, tenant_id: phone.tenantId, role: DEVICE_ROLE_PHONE_REMOTE },
    Math.floor(Date.now() / 1000),
  );
  return noStoreJson({ access_token: token, expires_in: DEVICE_JWT_TTL_SECONDS });
}
