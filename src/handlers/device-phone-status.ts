/**
 * POST /device/phone-status — 社員アプリを開いたときに、携帯が自分の状態 (アプリの版・ユーザー補助や許可のオン・オフ) を知らせる
 * (Refs ippoan/alc-app#1250)。管理者の「登録済みの携帯」に出すだけで、認可には使わない。
 *
 * 署名・登録・持ち主の在籍・項目の形は alc-people-worker が確かめる。ここは大きさだけを見て、そのまま渡す
 */
import type { Env } from "../index";
import { noStoreJson } from "../lib/errors";

const MAX_BODY = 2048;

export async function handleDevicePhoneStatus(request: Request, env: Env): Promise<Response> {
  if (!env.ALC_PEOPLE) return noStoreJson({ error: "server_error" }, 503);
  const body = await request.text();
  if (body.length > MAX_BODY) return noStoreJson({ error: "bad_request" }, 400);
  const res = await env.ALC_PEOPLE.fetch("https://alc-people/api/employee-phones/status", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  if (res.status === 204) return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
  if (res.status === 400) return noStoreJson({ error: "bad_request" }, 400);
  return res.status === 403 ? noStoreJson({ error: "unauthorized" }, 401) : noStoreJson({ error: "server_error" }, 503);
}
