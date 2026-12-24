/**
 * 社員証の代わりに登録した携帯の証明 (`{tenant_id, phone_id, at, mac}`) を確かめる (Refs ippoan/alc-app#1250)。
 * 署名・登録・持ち主の在籍は alc-people-worker が毎回確かめる (登録を消せば、次からは通らない)
 */
import type { Env } from "../index";
import { noStoreJson } from "./errors";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** 通れば会社と携帯の id と持ち主の名前 (名前を返さない版の alc-people-worker なら null)、通らなければそのまま返す応答 */
export async function verifyPhoneProof(request: Request, env: Env): Promise<{ tenantId: string; phoneId: string; name: string | null } | Response> {
  if (!env.ALC_PEOPLE) return noStoreJson({ error: "server_error" }, 503);
  const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
  const { tenant_id, phone_id, at, mac } = body ?? {};
  if (typeof tenant_id !== "string" || !UUID.test(tenant_id) || typeof phone_id !== "string" || !UUID.test(phone_id)
    || !Number.isSafeInteger(at) || typeof mac !== "string") {
    return noStoreJson({ error: "bad_request" }, 400);
  }
  const res = await env.ALC_PEOPLE.fetch("https://alc-people/api/employee-phones/support", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tenant_id, phone_id, at, mac }),
  });
  const owner = res.status === 200 ? ((await res.json().catch(() => null)) as { name?: unknown } | null) : null;
  const name = typeof owner?.name === "string" ? owner.name : null;
  // 持ち主の名前が入った 200 と、204 (名前を返さない版) だけを通す。署名が違う・登録が無い (403) と、形が違う (400) は、どれも「登録の無い携帯」
  if (name === null && res.status !== 204) {
    return res.status >= 500 ? noStoreJson({ error: "server_error" }, 503) : noStoreJson({ error: "unauthorized" }, 401);
  }
  return { tenantId: tenant_id, phoneId: phone_id, name };
}
