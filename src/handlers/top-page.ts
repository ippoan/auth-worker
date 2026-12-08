/**
 * Top page handler
 * Serves WOFF auth landing page with app navigation menu
 */
import type { Env } from "../index";
import { renderTopPage, type AppEntry } from "../lib/top-html";
import {
  clearAuthCookieVariants,
  clearBounceCookie,
  getAuthCookies,
  getBounce,
  setBounceCookie,
  type BounceReason,
} from "../lib/cookies";
import { classifyOrigin, getDisplayOrigins } from "../lib/config";
import { isTenantInOrgAllowlist } from "../lib/acl";
import { verifyJwt, decodeJwtPayload, type JwtPayload } from "../lib/jwt";
import { resolveSecret } from "../lib/secret";
import { fetchMyOrgs } from "../lib/alc-session";
import { verifiedIdentityHeaders } from "../lib/identity-headers";

/** Known app patterns — matches both production and staging URLs */
const APP_PATTERNS: Array<{
  match: (origin: string) => boolean;
  name: string;
  icon: string;
  description: string;
}> = [
  { match: (o) => o.includes("nuxt-pwa-carins") || o.includes("carins"), name: "車検証管理", icon: "車", description: "車検証・ファイル管理" },
  // nuxt-dtako-logs (GPS トラック位置) は dtako.ippoan.org (運行管理) と別アプリ。
  // 旧 ohishi2.mtamaramu.com / 新 dtako-logs.ippoan.org のどちらの origin でも
  // 「車両位置」に分類する。"dtako-logs" は下の "dtako" パターンより前で
  // マッチさせる必要がある (= "DTako 管理" に吸われない)。配列順 = dedup priority。
  { match: (o) => o.includes("ohishi2") || o.includes("dtako-logs"), name: "車両位置", icon: "🚛", description: "GPS トラック位置" },
  { match: (o) => o.includes("dtako-admin") || o.includes("dtako"), name: "DTako 管理", icon: "DVR", description: "ドライブレコーダーログ" },
  { match: (o) => o.includes("nuxt-items") || o.includes("items"), name: "物品管理", icon: "箱", description: "組織・個人の物品管理" },
  // 点呼簿 (ohishi-exp/nuxt-tenko-book) は alc より前に置く (今は "tenko-book" が alc に吸われないが、将来の衝突を避ける。配列順 = dedup priority)。
  { match: (o) => o.includes("tenko-book"), name: "点呼簿", icon: "📋", description: "点呼記録簿・運行の確認" },
  { match: (o) => o.includes("alc-app") || (o.includes("alc") && !o.includes("alc-api")), name: "アルコールチェック", icon: "🍺", description: "アルコール検知・管理" },
  // ichibanboshi-seikyu (燃料サーチャージ請求) は一番星本体 (売上分析) と別アプリ。
  // 「一番星」より前に置いて先にマッチさせる (= "ichibanboshi" 部分一致で
  // 「一番星」に吸収され、name dedup で消えるのを防ぐ)。
  { match: (o) => o.includes("ichibanboshi-seikyu"), name: "一番星 請求", icon: "🧾", description: "燃料サーチャージ請求" },
  { match: (o) => o.includes("nuxt-ichibanboshi") || o.includes("ichibanboshi"), name: "一番星", icon: "⭐", description: "一番星管理" },
  { match: (o) => o.includes("nuxt-notify") || o.includes("notify"), name: "通知管理", icon: "📨", description: "メッセージ配信" },
  { match: (o) => o.includes("nuxt-trouble") || o.includes("trouble"), name: "トラブル管理", icon: "🚨", description: "トラブル・事故管理" },
  { match: (o) => o.includes("vehicle-maintenance") || o.includes("maintenance"), name: "車両整備", icon: "🔧", description: "定期点検・修理・部品交換の記録" },
  { match: (o) => o.includes("nuxt-leave") || o.includes("leave."), name: "休暇申請", icon: "🗓", description: "休暇申請 PDF の紐づけ" },
];

/** Map origin URL to app metadata */
function originToApp(origin: string): AppEntry {
  for (const pattern of APP_PATTERNS) {
    if (pattern.match(origin)) {
      return { name: pattern.name, url: origin, icon: pattern.icon, description: pattern.description };
    }
  }
  return { name: origin, url: origin, icon: "App", description: "" };
}

function claimsFromPayload(payload: JwtPayload | null): {
  tenantId: string;
  email: string;
} {
  if (!payload) return { tenantId: "", email: "" };
  return {
    tenantId:
      (payload.tenant_id as string | undefined) ||
      (payload.org as string | undefined) ||
      "",
    email: (payload.email as string | undefined) || "",
  };
}

/**
 * 所属組織数を引く (api-my-orgs.ts と同じ前段 proxy 形)。
 * 判定不能 (identity claim 不足 / fetch 失敗 / 非 200 / 応答形不正) は null を
 * 返し、caller は fail-open で /top 表示を続行する — rust 障害やレスポンス変化で
 * ポータル全体を巻き添えにしない。
 */
async function myOrgsCount(env: Env, token: string): Promise<number | null> {
  try {
    const identity = await verifiedIdentityHeaders(env, token);
    if (!identity) return null;
    const result = await fetchMyOrgs(env, identity);
    if (!result.ok) return null;
    const data = result.data as { organizations?: unknown };
    return Array.isArray(data.organizations) ? data.organizations.length : null;
  } catch {
    return null;
  }
}

export async function handleTopPage(
  request: Request,
  env: Env,
): Promise<Response> {
  const url = new URL(request.url);
  // cloudflared quick tunnel 経由では request.url が http scheme になるので
  // X-Forwarded-Proto ヘッダーを優先して public origin を再構築する。
  const forwardedProto = request.headers.get("x-forwarded-proto");
  if (forwardedProto && forwardedProto !== url.protocol.replace(":", "")) {
    url.protocol = `${forwardedProto}:`;
  }

  // Server-side auth check: verify the cookie JWT (signature + exp).
  // Skip verification for WOFF flow (?woff=1) — the page must render so the
  // WOFF SDK can run and obtain a token client-side. ?lw_callback=1 also
  // bypasses because the OAuth callback may redirect here in the same response
  // that issued Set-Cookie, before the UA persists it for the next request.
  //
  // Refs #387: 同名 cookie が複数届くことがある (host-only と Domain 付きの併存)。
  // 先頭 1 個だけ見ると古い cookie が有効な cookie を陰にして永遠に invalid に
  // なるため、全候補を verify し、最初に通ったものを採用する。
  const cookieTokens = getAuthCookies(request);
  let cookieToken: string | null = cookieTokens[0] ?? null;
  const jwtSecret = await resolveSecret(env.JWT_SECRET);
  // Refs #218: token に env claim があれば WORKER_ENV と一致を強制
  let payload: JwtPayload | null = null;
  if (jwtSecret) {
    for (const candidate of cookieTokens) {
      const p = await verifyJwt(candidate, jwtSecret, env.WORKER_ENV);
      if (p) {
        payload = p;
        cookieToken = candidate;
        break;
      }
    }
  }
  const hasWoff = url.searchParams.has("woff");
  const hasLwCallback = url.searchParams.has("lw_callback");
  // 診断ログ (login ループ調査): token 本体は出さず、cookie 有無 / 検証成否 /
  // 失敗理由 (exp/env/alg) と query gate の状態だけを構造化ログに出す。
  let jwtDiag: Record<string, unknown> = {};
  if (cookieToken && !payload) {
    const raw = decodeJwtPayload(cookieToken);
    const parts = cookieToken.split(".");
    let alg: unknown;
    if (parts.length === 3) {
      try {
        alg = (JSON.parse(atob(parts[0]!.replace(/-/g, "+").replace(/_/g, "/"))) as { alg?: string }).alg;
      } catch {
        alg = "decode_err";
      }
    }
    jwtDiag = {
      jwtParts: parts.length,
      alg,
      hasJwtSecret: !!jwtSecret,
      claimExp: raw?.exp ?? null,
      nowSec: Math.floor(Date.now() / 1000),
      expired: typeof raw?.exp === "number" ? raw.exp <= Math.floor(Date.now() / 1000) : null,
      claimEnv: (raw?.env as string | undefined) ?? null,
      workerEnv: env.WORKER_ENV ?? null,
    };
  }
  // Refs #387: cookie が有るのに全候補が検証に落ちた = 毒 cookie (期限切れ /
  // staging↔prod の env claim 不一致 / 署名不正)。redirect 応答で破棄まで行い、
  // 手動 logout に頼らず自動回復させる (放置すると /login 往復が続く)。
  const willRedirect = !hasWoff && !hasLwCallback && !payload;
  const clearPoison = willRedirect && cookieTokens.length > 0;
  // Refs #526: /top ↔ /login の往復回数と弾いた理由を短命 cookie (logi_bounce) で
  // /login のログへ運ぶ。挙動には関与しない (ログ専用)。
  const prevBounce = getBounce(request);
  const bounceCount = (prevBounce?.count ?? 0) + 1;
  let bounce: { count: number; reason: BounceReason } | null = null;
  if (willRedirect) {
    let reason: BounceReason = "invalid";
    if (cookieTokens.length === 0) reason = "no_cookie";
    else if (jwtDiag.expired === true) reason = "expired";
    else if (jwtDiag.claimEnv && jwtDiag.claimEnv !== env.WORKER_ENV) reason = "env_mismatch";
    bounce = { count: bounceCount, reason };
  }
  console.log(
    JSON.stringify({
      event: "top_gate",
      hasCookie: !!cookieToken,
      cookieCount: cookieTokens.length,
      cookieLen: cookieToken?.length ?? 0,
      payloadValid: !!payload,
      hasWoff,
      hasLwCallback,
      willRedirectToLogin: willRedirect,
      clearedPoisonCookie: clearPoison,
      ...jwtDiag,
      bounce,
    }),
  );
  if (bounce) {
    const loginUrl = `${url.origin}/login?redirect_uri=${encodeURIComponent(url.origin + "/top")}`;
    const headers = new Headers({ Location: loginUrl });
    if (clearPoison) {
      for (const c of clearAuthCookieVariants(url.hostname)) {
        headers.append("Set-Cookie", c);
      }
    }
    headers.append("Set-Cookie", setBounceCookie(bounce.count, bounce.reason));
    return new Response(null, { status: 302, headers });
  }

  // dangling tenant 検知: セッション JWT は有効でも、その tenant の tenants 行が
  // rust 側に無いと my-orgs が空になり、下流アプリは未認可扱い (再ログイン要求)
  // になる (2026-07-13 本番で顕在化)。0 件なら **/login ではなく /logout** へ飛ばす:
  //   - /login 直行は「同じ account → 同じ tenant_id → 同じ空 my-orgs」で
  //     自動 login ループになる (この gate が最初に踏んだバグ)。
  //   - /logout は cookie/session を破棄して /login で**止まる** (自動再認証
  //     しない) ので、ユーザーは別アカウントに切り替えられ、ループしない。
  // 判定不能 (rust 障害・claim 不足・応答形不正) は fail-open、?woff は gate 対象外。
  if (payload && cookieToken && !hasWoff) {
    const orgCount = await myOrgsCount(env, cookieToken);
    if (orgCount === 0) {
      const { tenantId } = claimsFromPayload(payload);
      const noOrgBounce = { count: bounceCount, reason: "no_org" as const };
      console.log(JSON.stringify({ event: "top_no_org", tenantId, bounce: noOrgBounce }));
      // Response.redirect() の headers は immutable で Set-Cookie を足せない
      const headers = new Headers({ Location: `${url.origin}/logout` });
      headers.append("Set-Cookie", setBounceCookie(noOrgBounce.count, noOrgBounce.reason));
      return new Response(null, { status: 302, headers });
    }
  }

  console.log(JSON.stringify({ event: "top_page" }));

  const requestOrigin = url.origin;
  const { tenantId, email } = claimsFromPayload(payload);

  const apps = (await getDisplayOrigins(env))
    .split(",")
    .map((s: string) => s.trim())
    .filter(
      (s: string) =>
        s && s !== env.AUTH_WORKER_ORIGIN && !s.includes("auth-worker") && !s.includes("auth."),
    )
    .map(originToApp);

  // Deduplicate by app name. 同名衝突時は `.ippoan.org` の canonical URL を優先
  // (例: 車両位置 = 旧 ohishi2.mtamaramu.com と 新 dtako-logs.ippoan.org が両方
  // allowlist に居る移行期間中、リンク先を ippoan ドメインに寄せる)。
  // Map は挿入順を保持するので、初出位置 = タイル表示順は変わらない。
  const byName = new Map<string, AppEntry>();
  for (const app of apps) {
    const existing = byName.get(app.name);
    if (!existing) {
      byName.set(app.name, app);
      continue;
    }
    if (!existing.url.includes(".ippoan.org") && app.url.includes(".ippoan.org")) {
      byName.set(app.name, app); // canonical (ippoan) を優先、表示位置は維持
    }
  }
  const uniqueApps = [...byName.values()];

  // Drop ohishi-exp tiles unless the cookie JWT's tenant_id / email is allowlisted.
  // 判定は tile に依らないのでループの外で 1 回だけ (USER_ACL の KV をキャッシュ無しで読むため)。
  const ohishiAllowed = await isTenantInOrgAllowlist(env, "ohishi-exp", tenantId, email);
  const visibleApps: AppEntry[] = [];
  for (const app of uniqueApps) {
    const org = await classifyOrigin(env, app.url);
    if (org === "ohishi-exp" && !ohishiAllowed) {
      continue;
    }
    visibleApps.push(app);
  }

  const html = renderTopPage(visibleApps, requestOrigin, {
    workerEnv: env.WORKER_ENV,
  });
  const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
  // 正常描画 = 往復が終わったので計数をリセット (Refs #526)
  if (prevBounce) headers.append("Set-Cookie", clearBounceCookie());
  return new Response(html, { headers });
}
