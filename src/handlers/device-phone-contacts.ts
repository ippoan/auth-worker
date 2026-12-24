/**
 * POST /device/phone-contacts — 社員アプリの「連絡先」(Refs ippoan/alc-app#1250)。
 *
 * 会社の全員 (LINE WORKS のメンバー) の名前・ログイン ID・携帯の番号を、**社員証の代わりに登録した携帯にだけ**返す。
 * 会社は登録の行から決まる (署名の対象)。鍵は渡さず、呼ぶたびに登録を確かめるので、登録を消した携帯・退職した人の
 * 携帯には次から返らない。`owner` はその携帯を登録した本人 (社員証の欄に名前を出す)。
 *
 * ★ 番号と名前はログに出さない。キャッシュもさせない
 */
import type { Env } from "../index";
import { verifyPhoneProof } from "../lib/phone-proof";
import { noStoreJson } from "../lib/errors";

export async function handleDevicePhoneContacts(request: Request, env: Env): Promise<Response> {
  if (!env.ALC_LINEWORKS) return noStoreJson({ error: "server_error" }, 503);
  const phone = await verifyPhoneProof(request, env);
  if (phone instanceof Response) return phone;
  const res = await env.ALC_LINEWORKS.fetch("https://alc-lineworks/api/internal/lineworks/contacts", {
    headers: { "X-Tenant-ID": phone.tenantId },
  });
  if (!res.ok) return noStoreJson({ error: "contacts_unavailable" }, 502);
  return noStoreJson({ ...(phone.name !== null && { owner: { name: phone.name } }), contacts: await res.json() });
}
