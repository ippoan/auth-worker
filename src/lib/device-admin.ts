/**
 * 端末の管理 (端末の鍵・警告デバイスの鍵・端末への指示) を使ってよい人の判定。この 1 か所だけで決める
 * (Refs ippoan/alc-app#1114)。
 *
 * 通すのは次の 2 つだけ:
 *   - session JWT の role が `admin` (システム管理者)
 *   - それ以外のログイン (viewer・payroll) で、LINE WORKS のユーザーに結び付いた社員の role に
 *     `manager` (運行管理者) か `admin` がある人。**毎回** `GET /api/bp-notify/me` で引く
 *
 * 呼び手: `/device/setup` 系 (device-setup.ts の `pageSession`・`adminRequest` ほか)、`/device/pair`・`/device/revoke`
 * (device.ts)、`/device/pair/approve` (device-pair.ts)。口を足すときも `deviceAdminSession` を通すこと
 * (test/integration/device-admin-routes.test.ts が口を数えて確かめる)。
 */

import type { Env } from "../index";
import { forwardViaAlcBinding, resolveAlcBinding } from "./alc-backend-route";
import { DEVICE_ROLES } from "./device";
import { escapeHtml } from "./html";
import { verifiedIdentityHeaders } from "./identity-headers";
import { verifyJwt } from "./jwt";
import { resolveSecret } from "./secret";

const ME_PATH = "/api/bp-notify/me";

export interface OperatorSession {
  tenantId: string;
  email: string;
  /** JWT の `token_kind` claim (issue #433 と同じ claim)。通常の Google ログインは
   *  付けないため `""`。dev-login (`"dev"`) / device-key (`"device-key"`) はここに入る。 */
  tokenKind: string;
  /** JWT の `idp` claim (`"google"` / `"lineworks"`。無ければ `""`。lib/access-token.ts)。
   *  読むのは `lib/developer.ts::isDeveloperGoogleSession` だけ (Refs ippoan/alc-app#387)。 */
  idp: string;
  /** JWT の `role` claim。無ければ `""`。 */
  role: string;
  /** 端末に発行した JWT か (利用者のログインではない)。`aud` は必ず見る — `DEVICE_ROLES` に無い端末の role がある。 */
  isDevice: boolean;
}

/** session JWT を検証して operator を返す。token 無し・検証に落ちる・tenant 無しは null。**役割は見ない。** */
export async function operatorSessionFromToken(
  token: string | null,
  env: Env,
): Promise<OperatorSession | null> {
  if (!token) return null;
  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) return null;
  const payload = await verifyJwt(token, secret, env.WORKER_ENV);
  if (!payload) return null;
  const tenantId =
    (payload.tenant_id as string | undefined) || (payload.org as string | undefined) || "";
  if (!tenantId) return null;
  const role = (payload.role as string | undefined) || "";
  return {
    tenantId,
    email: (payload.email as string | undefined) || "",
    tokenKind: (payload.token_kind as string | undefined) || "",
    idp: (payload.idp as string | undefined) || "",
    role,
    isDevice: payload.aud !== undefined || DEVICE_ROLES.has(role),
  };
}

/** 断った理由。`unavailable` = 上流の障害で確かめられなかった (権限が無いのとは別に 503 で返す)。 */
export type DeviceAdminDenial = "unauthorized" | "manager_required" | "unavailable";

/** token の持ち主が端末の管理をしてよければ session、だめなら断る理由。 */
export async function deviceAdminSession(
  token: string | null,
  env: Env,
): Promise<OperatorSession | DeviceAdminDenial> {
  const session = await operatorSessionFromToken(token, env);
  if (!token || !session) return "unauthorized";
  if (session.isDevice) return "manager_required";
  if (session.role === "admin") return session;
  const linked = await isLinkedManager(token, env);
  if (linked === null) return "unavailable";
  return linked ? session : "manager_required";
}

/** 結び付いた社員が運行管理者か管理者か。確かめられなければ null。 */
async function isLinkedManager(token: string, env: Env): Promise<boolean | null> {
  // 利用者を特定する claim が欠けた token では社員を引けない (= 権限を示せない)
  const headers = await verifiedIdentityHeaders(env, token);
  if (!headers) return false;
  const target = resolveAlcBinding(ME_PATH, env, "browser", "GET");
  if (!target) return null;
  try {
    const res = await forwardViaAlcBinding(target, ME_PATH, "", { method: "GET", headers, body: undefined });
    if (res.status !== 200) return null;
    const { employee } = (await res.json()) as { employee?: { role?: unknown } | null };
    if (employee === null) return false;
    const role = employee?.role;
    if (!Array.isArray(role)) return null;
    return role.includes("manager") || role.includes("admin");
  } catch {
    return null;
  }
}

const DENIAL_STATUS: Readonly<Record<DeviceAdminDenial, number>> = {
  unauthorized: 401,
  manager_required: 403,
  unavailable: 503,
};

/** JSON の口で断るときの応答。 */
export function deviceAdminDeniedJson(denial: DeviceAdminDenial): Response {
  const error = denial === "unavailable" ? "manager_check_unavailable" : denial;
  return new Response(JSON.stringify({ error }), {
    status: DENIAL_STATUS[denial],
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

/**
 * ページで断るときの応答 (未ログインの扱いは呼び手ごとに違うので受けない)。
 * ログインは有効なので /login へは送らず (ループになる)、cookie も消さない。
 */
export function deviceAdminDeniedPage(
  issuer: string,
  denial: Exclude<DeviceAdminDenial, "unauthorized">,
): Response {
  const [title, message] =
    denial === "manager_required"
      ? ["開くことができません", "運行管理者かシステム管理者だけが使えます。"]
      : ["確認できませんでした", "運行管理者かどうかを確かめられませんでした。しばらくしてから開き直してください。"];
  const html = `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>body{font-family:system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.3rem}.muted{color:#666;font-size:.9rem}a{color:#1a56db}</style></head>
<body><h1>${title}</h1><p>${message}</p>
<p><a href="${escapeHtml(issuer)}/logout">ログアウトして別のアカウントでログインする</a></p>
<p class="muted">${escapeHtml(issuer)}</p></body></html>`;
  return new Response(html, {
    status: DENIAL_STATUS[denial],
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}
