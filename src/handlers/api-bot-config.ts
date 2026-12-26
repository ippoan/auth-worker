/**
 * Bot Config API endpoints
 * Client JS → auth-worker API → rust-alc-api REST API
 */

import type { Env } from "../index";
import type {
  BotConfigListResponse,
  BotConfigResponse,
} from "../types/admin-api";
import {
  buildAdminForwardHeaders,
  debugRustResponse,
  fetchAdminBackend,
} from "../lib/admin-proxy";
import { isDeveloperEmail } from "../lib/developer";
import { resolveSecret } from "../lib/secret";

/** Bot 設定の口 (alc-lineworks-worker) */
const BOT_CONFIGS_PATH = "/api/admin/bot/configs";
/** 開発者だけの export の口 (alc-lineworks-worker。振り分けの表は admin proxy からだけ回す。W9、Refs ippoan/rust-alc-api#680) */
const BOT_CONFIGS_EXPORT_PATH = "/api/admin/bot/configs/export";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function extractToken(request: Request): string | null {
  const auth = request.headers.get("Authorization");
  if (auth?.startsWith("Bearer ")) {
    return auth.slice(7);
  }
  return null;
}

export async function handleBotConfigList(
  request: Request,
  env: Env,
): Promise<Response> {
  const token = extractToken(request);
  if (!token) return jsonResponse({ error: "Unauthorized" }, 401);

  console.log(JSON.stringify({ event: "bot_config_list" }));

  const headers = await buildAdminForwardHeaders(token, env, "bot_config_list", { write: false });
  if (!headers) return jsonResponse({ error: "Unauthorized" }, 401);

  // 振り分けの表で alc-lineworks-worker へ (binding が無ければ Cloud Run。Refs ippoan/rust-alc-api#680)
  const resp = await fetchAdminBackend(env, BOT_CONFIGS_PATH, "", {
    method: "GET",
    headers,
  });

  if (!resp.ok) {
    const text = await resp.text();
    debugRustResponse(env, "bot_config_list", resp.status, text);
    return jsonResponse({ error: text }, resp.status);
  }

  const data = (await resp.json()) as BotConfigListResponse;

  return jsonResponse({
    configs: data.configs.map((c) => ({
      id: c.id,
      provider: c.provider,
      name: c.name,
      clientId: c.client_id,
      hasClientSecret: true,
      serviceAccount: c.service_account,
      botId: c.bot_id,
      enabled: c.enabled,
      createdAt: c.created_at,
      updatedAt: c.updated_at,
    })),
  });
}

export async function handleBotConfigUpsert(
  request: Request,
  env: Env,
): Promise<Response> {
  const token = extractToken(request);
  if (!token) return jsonResponse({ error: "Unauthorized" }, 401);

  const body = (await request.json()) as {
    id?: string;
    provider?: string;
    name: string;
    clientId: string;
    clientSecret?: string;
    /** webhook (トークルームへの招待など) の署名の検証の鍵。空なら変えない */
    botSecret?: string;
    serviceAccount: string;
    botId: string;
    enabled: boolean;
  };

  if (!body.name || !body.clientId || !body.botId || !body.serviceAccount) {
    return jsonResponse(
      { error: "name, clientId, serviceAccount, and botId are required" },
      400,
    );
  }

  console.log(
    JSON.stringify({
      event: "bot_config_upsert",
      name: body.name,
      botId: body.botId,
    }),
  );

  const headers = await buildAdminForwardHeaders(
    token,
    env,
    "bot_config_upsert",
    { write: true, extra: { "Content-Type": "application/json" } },
  );
  if (!headers) return jsonResponse({ error: "Unauthorized" }, 401);

  const resp = await fetchAdminBackend(env, BOT_CONFIGS_PATH, "", {
    method: "POST",
    headers,
    body: JSON.stringify({
      id: body.id || null,
      provider: body.provider || "lineworks",
      name: body.name,
      client_id: body.clientId,
      client_secret: body.clientSecret || null,
      bot_secret: body.botSecret || null,
      service_account: body.serviceAccount,
      bot_id: body.botId,
      enabled: body.enabled ?? true,
    }),
  });

  if (!resp.ok) {
    const text = await resp.text();
    debugRustResponse(env, "bot_config_upsert", resp.status, text);
    return jsonResponse({ error: text }, resp.status);
  }

  const c = (await resp.json()) as BotConfigResponse;

  return jsonResponse({
    id: c.id,
    provider: c.provider,
    name: c.name,
    clientId: c.client_id,
    hasClientSecret: true,
    serviceAccount: c.service_account,
    botId: c.bot_id,
    enabled: c.enabled,
  });
}

export async function handleBotConfigExport(
  request: Request,
  env: Env,
): Promise<Response> {
  const token = extractToken(request);
  if (!token) return jsonResponse({ error: "Unauthorized" }, 401);

  const url = new URL(request.url);
  const tenantId = url.searchParams.get("tenant_id");
  if (!tenantId) return jsonResponse({ error: "tenant_id is required" }, 400);
  if (!UUID_RE.test(tenantId)) return jsonResponse({ error: "tenant_id must be a UUID" }, 400);

  console.log(
    JSON.stringify({ event: "bot_config_export", tenant_id: tenantId }),
  );

  const headers = await buildAdminForwardHeaders(
    token,
    env,
    "bot_config_export",
    { write: false },
  );
  if (!headers) return jsonResponse({ error: "Unauthorized" }, 401);
  // 開発者だけ (rust-alc-api の DEVELOPER_EMAILS の判定を、ここの DEVELOPER_EMAILS に寄せた)。
  // export する会社は query の tenant_id で、alc-lineworks-worker はその X-Tenant-ID だけを見る
  if (!isDeveloperEmail(String(headers["X-User-Email"]))) {
    return jsonResponse({ error: "Forbidden" }, 403);
  }
  headers["X-Tenant-ID"] = tenantId;

  const resp = await fetchAdminBackend(
    env,
    BOT_CONFIGS_EXPORT_PATH,
    `?tenant_id=${encodeURIComponent(tenantId)}`,
    { method: "GET", headers },
  );

  if (!resp.ok) {
    const text = await resp.text();
    debugRustResponse(env, "bot_config_export", resp.status, text);
    return jsonResponse({ error: text }, resp.status);
  }

  // pass-through JSON body, suggest download with Content-Disposition
  const body = await resp.text();
  const filename = `bot-configs-${tenantId}-${new Date().toISOString().slice(0, 10)}.json`;
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}

export async function handleBotConfigDelete(
  request: Request,
  env: Env,
): Promise<Response> {
  const token = extractToken(request);
  if (!token) return jsonResponse({ error: "Unauthorized" }, 401);

  const body = (await request.json()) as { id: string };
  if (!body.id) {
    return jsonResponse({ error: "id is required" }, 400);
  }

  console.log(JSON.stringify({ event: "bot_config_delete", id: body.id }));

  const headers = await buildAdminForwardHeaders(
    token,
    env,
    "bot_config_delete",
    { write: true, extra: { "Content-Type": "application/json" } },
  );
  if (!headers) return jsonResponse({ error: "Unauthorized" }, 401);

  const resp = await fetchAdminBackend(env, BOT_CONFIGS_PATH, "", {
    method: "DELETE",
    headers,
    body: JSON.stringify({ id: body.id }),
  });

  if (!resp.ok) {
    const text = await resp.text();
    debugRustResponse(env, "bot_config_delete", resp.status, text);
    return jsonResponse({ error: text }, resp.status);
  }

  return jsonResponse({ success: true });
}
