/**
 * `GET /oidc/authorize`
 *
 * Cloudflare Access が user を送り込む認可 endpoint (RFC 6749 §4.1)。
 *
 * ## この surface の存在理由 = 追加ログインをゼロにすること
 *
 * 既に `logi_auth_token` を持っている user は、**IdP へ一切飛ばさずその場で code を
 * 発行して Access に返す**。これにより Access のリダイレクトは既存セッションで無言に
 * 通り、利用者から見ると「触ったことのない別の認証系」が一切出てこない。
 * cookie が無い / 期限切れの時だけ既存の `/login` に送り、戻り先として自分自身を渡す。
 *
 * 既存 `/mcp/authorize` は常に GitHub / Google の OAuth に飛ばす作りで、目的が違う
 * (あちらは外部 IdP の identity を取りに行く / こちらは自分が持っている identity を
 * 渡す)。よって流用せず別 handler にしてある。`/mcp/*` には触っていない。
 *
 * ## Query params
 *   response_type=code / client_id / redirect_uri / state / scope / nonce
 *   code_challenge + code_challenge_method=S256 (任意、Access の PKCE 設定が on の時)
 */
import type { Env } from "../index";
import { getAuthCookies } from "../lib/cookies";
import { errorResponse } from "../lib/errors";
import { verifyJwt } from "../lib/jwt";
import {
  OIDC_CODE_TTL_SEC,
  generateOidcOpaqueToken,
  putOidcCode,
  type OidcIdentityClaims,
} from "../lib/oidc-authcode";
import {
  findOidcClient,
  isRegisteredRedirectUri,
  resolveAllOidcClients,
} from "../lib/oidc-clients";
import { OIDC_SURFACE_PATH, oidcIssuer } from "../lib/oidc-surface";
import { resolveSecret } from "../lib/secret";
import {
  BROWSER_DEVICE_EMAIL_DOMAIN,
  BROWSER_DEVICE_HEADER,
  verifyBrowserDeviceToken,
} from "../lib/browser-device";
import { DEVICE_ROLE_BROWSER } from "../lib/device";

/**
 * redirect_uri に error を載せて返す (RFC 6749 §4.1.2.1)。`iss` も常に載せる
 * (RFC 9207 — client が mix-up attack を検出できるように、error response にも要る)。
 */
function redirectError(
  redirectUri: string,
  error: string,
  description: string,
  state: string | null,
  iss: string,
): Response {
  const u = new URL(redirectUri);
  u.searchParams.set("error", error);
  u.searchParams.set("error_description", description);
  if (state) u.searchParams.set("state", state);
  u.searchParams.set("iss", iss);
  return Response.redirect(u.toString(), 302);
}

/**
 * `logi_auth_token` を検証して identity claims を取り出す。
 *
 * 同名 cookie が複数届く (host-only と Domain 付きが併存する、Refs #387) 場合に
 * 先頭だけ見ると有効な方が陰に隠れるため、**全候補を順に検証**して最初に通ったものを使う。
 * `env` claim も突き合わせる (cross-env replay 防止、#218)。
 */
async function identityFromSession(
  request: Request,
  env: Env,
): Promise<OidcIdentityClaims | null> {
  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) return null;
  for (const token of getAuthCookies(request)) {
    // 署名 / exp / env claim の検証と claim の取り出しはどちらも verifyJwt 1 本。
    // 以前は verifyJwt の payload decoder が atob 直呼び (latin1) で `name` の
    // ような多バイト claim を化けさせたため、取り出しだけ decodeJwtPayload に
    // 逃がす二段構えにしていたが、jwt.ts 側が UTF-8 safe になったので不要。
    const payload = await verifyJwt(token, secret, env.WORKER_ENV);
    if (!payload) continue;
    const sub = typeof payload.sub === "string" ? payload.sub : "";
    const email = typeof payload.email === "string" ? payload.email : "";
    // sub / email が無いトークンは Access に渡しても identity にならないので通さない。
    if (!sub || !email) continue;
    const claims: OidcIdentityClaims = { sub, email };
    if (typeof payload.name === "string") claims.name = payload.name;
    if (typeof payload.tenant_id === "string") claims.tenant_id = payload.tenant_id;
    if (typeof payload.role === "string") claims.role = payload.role;
    if (typeof payload.org_slug === "string") claims.org_slug = payload.org_slug;
    return claims;
  }
  return null;
}

/**
 * Cloudflare Access の `state` から「利用者が最初に開いたホストとパス」を読む (ログ専用)。
 *
 * Access の state は `<署名>.<base64(encodeURIComponent(JSON))>` で、JSON に `hostname` と
 * `redirectURL` が入る (2026-12-26 実測)。**公開された仕様ではない**ので、読めなければ null にするだけで
 * 認可の動きには使わない。クエリには個人名などが入りうるのでパスだけにする。
 */
export function accessReturnTarget(state: string | null): { host: string; path: string } | null {
  try {
    const encoded = decodeURIComponent(state!.split(".")[1]!);
    const { hostname, redirectURL } = JSON.parse(decodeURIComponent(atob(encoded))) as Record<string, unknown>;
    if (typeof hostname !== "string" || typeof redirectURL !== "string") return null;
    return { host: hostname, path: new URL(redirectURL, `https://${hostname}`).pathname };
  } catch {
    return null;
  }
}

/**
 * Chrome 拡張の端末トークン (`X-Ohishi-Device`) から identity を出す。`device_browser` の client だけが呼ぶ。
 * 失効も見る (`verifyBrowserDeviceToken`)。sub / email は端末ごとに固定 (人の email ではない)。
 */
async function identityFromBrowserDevice(
  request: Request,
  env: Env,
): Promise<OidcIdentityClaims | null> {
  const token = request.headers.get(BROWSER_DEVICE_HEADER) ?? "";
  const device = await verifyBrowserDeviceToken(env, token);
  if (!device) return null;
  return {
    sub: `${DEVICE_ROLE_BROWSER}:${device.device_id}`,
    email: `${device.device_id}@${BROWSER_DEVICE_EMAIL_DOMAIN}`,
    name: device.label,
    tenant_id: device.tenant_id,
    role: DEVICE_ROLE_BROWSER,
  };
}

export async function handleOidcAuthorize(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const q = url.searchParams;
  const iss = oidcIssuer(env);

  const clients = await resolveAllOidcClients(env);
  if (!clients) {
    return errorResponse(503, "oidc clients not configured");
  }

  // ── client_id / redirect_uri は redirect **せずに** 400 で返す (RFC 6749 §4.1.2.1)。
  //    ここで redirect すると、未検証の redirect_uri へ飛ばす open redirect になる。
  const clientId = q.get("client_id") || "";
  const client = findOidcClient(clients, clientId);
  if (!client) {
    return errorResponse(400, "unknown client_id");
  }
  const redirectUri = q.get("redirect_uri") || "";
  if (!isRegisteredRedirectUri(client, redirectUri)) {
    return errorResponse(400, "redirect_uri is not registered for this client");
  }

  // ── ここから先は検証済みの redirect_uri へ error を返せる ──
  const state = q.get("state");
  if (q.get("response_type") !== "code") {
    return redirectError(
      redirectUri,
      "unsupported_response_type",
      "only response_type=code is supported",
      state,
      iss,
    );
  }
  const codeChallenge = q.get("code_challenge");
  if (codeChallenge && q.get("code_challenge_method") !== "S256") {
    return redirectError(
      redirectUri,
      "invalid_request",
      "only code_challenge_method=S256 is supported",
      state,
      iss,
    );
  }

  // ── 既存セッションがあるか。これが「追加ログインゼロ」の分岐点 ──
  // PWA 専用 client (device_browser) だけは、拡張の端末トークンでも通す (ログイン不要を保つ)。
  const claims =
    (client.device_browser ? await identityFromBrowserDevice(request, env) : null) ??
    (await identityFromSession(request, env));
  // 「開いた画面と違う所に着く」「ログインが 2 回要る」を後から追うための 1 行。どのアプリの
  // どのパスから来て、そのとき既存セッションが使えたか。identity は出さない (下の granted と同じ)。
  const target = accessReturnTarget(state);
  console.log(
    JSON.stringify({
      event: "oidc_authorize",
      client_id: client.client_id,
      session: claims !== null,
      return_host: target?.host ?? null,
      return_path: target?.path ?? null,
    }),
  );
  if (!claims) {
    // 既存の browser login に送り、戻り先として **この authorize URL をそのまま** 渡す。
    // login 完了後にここへ戻ってくると cookie が付いているので、今度は無言で code が出る。
    const origin = env.AUTH_WORKER_ORIGIN || url.origin;
    const returnTo = `${origin}${OIDC_SURFACE_PATH}/authorize${url.search}`;
    return Response.redirect(
      `${origin}/login?redirect_uri=${encodeURIComponent(returnTo)}`,
      302,
    );
  }

  const code = generateOidcOpaqueToken();
  const scope = q.get("scope") || "openid";
  await putOidcCode(env, code, {
    client_id: client.client_id,
    redirect_uri: redirectUri,
    ...(q.get("nonce") ? { nonce: q.get("nonce")! } : {}),
    ...(codeChallenge ? { code_challenge: codeChallenge } : {}),
    scope,
    claims,
  });

  console.log(
    JSON.stringify({
      event: "oidc_authorize_granted",
      client_id: client.client_id,
      // identity そのもの (email / sub) は出さない。追跡には tenant/role で足りる。
      tenant_id: claims.tenant_id ?? null,
      role: claims.role ?? null,
      code_ttl_sec: OIDC_CODE_TTL_SEC,
    }),
  );

  const out = new URL(redirectUri);
  out.searchParams.set("code", code);
  if (state) out.searchParams.set("state", state);
  out.searchParams.set("iss", iss);
  return Response.redirect(out.toString(), 302);
}
