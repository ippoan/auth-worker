/**
 * ブラウザ端末 (role `device-browser`、Chrome 拡張) の一覧と 1 台ずつの失効 (ohishi-exp/ohishi-pwa)。
 *
 *   GET  /device/browsers         — operator の tenant のブラウザ端末一覧 (失効済みも灰色で出す)
 *   POST /device/browsers/revoke  — 1 台を失効する (フォーム送信。Origin 照合)
 *
 * どちらも `/device/pair/approve` と同じく運行管理者かシステム管理者だけ (lib/device-admin.ts)。
 * 失効は `revokeDeviceCredential` (以後 `/device/token` が通らない) で、PWA の Worker は
 * `BrowserDeviceEntrypoint.verify` が毎回 KV を見るので、手元の JWT もその場で通らなくなる。
 */
import type { Env } from "../index";
import { getAuthCookie } from "../lib/cookies";
import { deviceAdminDeniedPage, deviceAdminSession } from "../lib/device-admin";
import { DEVICE_ROLE_BROWSER, getDeviceRecord, revokeDeviceCredential } from "../lib/device";
import { listBrowserDevices } from "../lib/browser-device";
import { escapeHtml } from "../lib/html";
import { isReadOnlyToken } from "./device-setup";

function issuerOf(env: Env): string {
  return env.AUTH_WORKER_ORIGIN || "https://auth.ippoan.org";
}

function html(body: string, status = 200): Response {
  return new Response(
    `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ブラウザ端末</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.3rem}table{border-collapse:collapse;width:100%}td,th{padding:.4rem;border-bottom:1px solid #ddd;text-align:left;font-size:.95rem}
.revoked{color:#999}button{padding:.3rem .8rem;border-radius:.3rem;border:0;background:#c62828;color:#fff;cursor:pointer}
.muted{color:#666;font-size:.85rem}</style></head><body>${body}</body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } },
  );
}

function fmt(sec: number): string {
  // 表示は JST
  return new Date((sec + 9 * 3600) * 1000).toISOString().slice(0, 16).replace("T", " ");
}

/** GET /device/browsers */
export async function handleBrowserDevicesPage(request: Request, env: Env): Promise<Response> {
  const issuer = issuerOf(env);
  const session = await deviceAdminSession(getAuthCookie(request), env);
  if (session === "unauthorized") {
    return Response.redirect(
      `${issuer}/login?redirect_uri=${encodeURIComponent(`${issuer}/device/browsers`)}`,
      302,
    );
  }
  if (typeof session === "string") return deviceAdminDeniedPage(issuer, session);

  const rows = (await listBrowserDevices(env, session.tenantId))
    .map((r) => {
      const action = r.revoked
        ? "失効済み"
        : `<form method="post" action="${escapeHtml(issuer)}/device/browsers/revoke" onsubmit="return confirm('この端末を失効しますか？')">
<input type="hidden" name="device_id" value="${escapeHtml(r.device_id)}"><button type="submit">失効</button></form>`;
      return `<tr class="${r.revoked ? "revoked" : ""}"><td>${escapeHtml(r.label)}</td><td>${fmt(r.created_at)}</td><td>${action}</td></tr>`;
    })
    .join("");
  return html(`<h1>ブラウザ端末 (Chrome 拡張)</h1>
<table><thead><tr><th>端末名</th><th>承認日時 (JST)</th><th></th></tr></thead>
<tbody>${rows || '<tr><td colspan="3" class="muted">まだありません</td></tr>'}</tbody></table>
<p class="muted">失効すると、その端末の拡張はすぐに社内画面を開けなくなります。もう一度使うには拡張から認証し直します。</p>`);
}

/** POST /device/browsers/revoke */
export async function handleBrowserDeviceRevoke(request: Request, env: Env): Promise<Response> {
  const issuer = issuerOf(env);
  const session = await deviceAdminSession(getAuthCookie(request), env);
  if (session === "unauthorized") return html("<h1>未ログイン</h1><p>ログインし直してください。</p>", 401);
  if (typeof session === "string") return deviceAdminDeniedPage(issuer, session);
  if (request.headers.get("Origin") !== issuer) return html("<h1>リクエスト拒否</h1><p>Origin が一致しません。</p>", 403);
  if (isReadOnlyToken(session)) return html("<h1>失効できません</h1><p>開発用のトークンでは失効できません。</p>", 403);

  let deviceId = "";
  try {
    deviceId = ((await request.formData()).get("device_id") as string | null) ?? "";
  } catch {
    return html("<h1>不正なリクエスト</h1>", 400);
  }
  const record = deviceId ? await getDeviceRecord(env, deviceId) : null;
  // 他 tenant・別 role の端末はここからは失効させない (見つからない扱い)
  if (!record || record.tenant_id !== session.tenantId || record.role !== DEVICE_ROLE_BROWSER) {
    return html("<h1>見つかりません</h1>", 404);
  }
  await revokeDeviceCredential(env, deviceId);
  return Response.redirect(`${issuer}/device/browsers`, 303);
}
