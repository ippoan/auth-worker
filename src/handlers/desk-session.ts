/**
 * 点呼受付の「翌朝まで保つ」ログインの口 (置き場と期限は `lib/desk-session.ts`)。
 *
 * - `POST /desk-session/token` — cookie から access JWT を取り直す。`{access_token, expires_in, session_expires_at, seat_id}`。
 *   **共有 cookie (`logi_auth_token`) は書かない** — 使えるのは受け取った画面の中だけで、ほかのアプリの
 *   ログインは延びない。取り直すたびにログインと同じ口で利用者を引き直し、ACL も見る
 * - `POST /desk-session/end` — 記録と cookie を消す
 *
 * 別 origin の画面から cookie 付きで叩くので、CORS は要求の Origin を名指しで返す (許可リストに在るものだけ)。
 * 本文も独自ヘッダも無い POST なので preflight は来ない。
 */
import type { Env } from "../index";
import { ACCESS_TOKEN_EXPIRY_SECS, createAccessToken } from "../lib/access-token";
import { checkAppTenant, checkOrgAccess } from "../lib/acl";
import { upsertGoogleUser, upsertLineworksUser } from "../lib/alc-internal";
import { getAllowedOrigins } from "../lib/config";
import { clearDeskSessionCookie, deleteDeskSession, readDeskSession, touchDeskSeat } from "../lib/desk-session";
import { resolveSecret } from "../lib/secret";
import { isAllowedRedirectUri } from "../lib/security";

function reply(origin: string, status: number, body: unknown, clearCookie = false): Response {
  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Credentials": "true",
    Vary: "Origin",
  });
  if (clearCookie) headers.append("Set-Cookie", clearDeskSessionCookie());
  return new Response(JSON.stringify(body), { status, headers });
}

/** 許可リストに在る Origin。無ければ null (CORS ヘッダを付けずに断る) */
async function allowedOrigin(request: Request, env: Env): Promise<string | null> {
  const origin = request.headers.get("Origin");
  return origin && isAllowedRedirectUri(origin, await getAllowedOrigins(env)) ? origin : null;
}

function forbidden(): Response {
  return new Response(JSON.stringify({ error: "forbidden_origin" }), {
    status: 403,
    headers: { "Content-Type": "application/json" },
  });
}

export async function handleDeskSessionToken(request: Request, env: Env): Promise<Response> {
  const origin = await allowedOrigin(request, env);
  if (!origin) return forbidden();

  const session = await readDeskSession(env, request);
  if (!session) return reply(origin, 401, { error: "no_session" });

  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) return reply(origin, 503, { error: "server_error" });

  let user: Awaited<ReturnType<typeof upsertGoogleUser>>;
  try {
    const { email, name } = session;
    user =
      "google_sub" in session
        ? await upsertGoogleUser(env, { google_sub: session.google_sub, email, name })
        : await upsertLineworksUser(env, {
            tenant_id: session.tenant_id,
            lineworks_id: session.lineworks_id,
            email,
            name,
          });
  } catch (e) {
    // 一時的な失敗ではログインを捨てない (画面が後でやり直す)
    console.log(JSON.stringify({ event: "desk_session_failure", error: String(e) }));
    return reply(origin, 502, { error: "upstream_error" });
  }
  if (
    !user ||
    !(await checkOrgAccess(env, origin, user.tenant_id, user.email)) ||
    !checkAppTenant(env, origin, user.tenant_id, user.email)
  ) {
    await deleteDeskSession(env, request);
    console.log(JSON.stringify({ event: "desk_session_denied" }));
    return reply(origin, 401, { error: "no_session" }, true);
  }

  const token = await createAccessToken(
    {
      id: user.id,
      email: user.email,
      name: user.name,
      tenant_id: user.tenant_id,
      role: user.role,
      permissions: user.permissions ?? [],
    },
    secret,
    user.slug,
    undefined,
    // `idp` はログインのときと同じ値 (lib/access-token.ts)。元が Google なら google、LINE WORKS なら lineworks
    "google_sub" in session ? "google" : "lineworks",
  );
  console.log(JSON.stringify({ event: "desk_session_token", tenantId: user.tenant_id }));
  return reply(origin, 200, {
    access_token: token,
    expires_in: ACCESS_TOKEN_EXPIRY_SECS,
    session_expires_at: session.expires_at,
    seat_id: await touchDeskSeat(env, request, user.tenant_id, session),
  });
}

export async function handleDeskSessionEnd(request: Request, env: Env): Promise<Response> {
  const origin = await allowedOrigin(request, env);
  if (!origin) return forbidden();
  await deleteDeskSession(env, request);
  return reply(origin, 200, { ok: true }, true);
}
