import { describe, it, expect, vi } from "vitest";
import { buildAdminForwardHeaders } from "../../src/lib/admin-proxy";
import { handleAdminNotifyApi } from "../../src/handlers/admin-notify-api";
import { handleLineUserDelete, handleLineUsersList } from "../../src/handlers/api-line-users";
import { handleBotConfigDelete, handleBotConfigUpsert } from "../../src/handlers/api-bot-config";
import { DEVICE_ROLE_KIOSK } from "../../src/lib/device";
import { createMockEnv, TEST_JWT_SECRET } from "../helpers/mock-env";
import { makeJwt } from "../helpers/live-env";

const make = (claims: Record<string, unknown> = {}) => makeJwt(TEST_JWT_SECRET, { tenant_id: "t-1", ...claims });

/** 別用途の token。どれも同じ JWT_SECRET で正しく署名されている。 */
const DEVICE_TOKENS: Array<[string, Record<string, unknown>]> = [
  ["aud=device", { aud: "device", role: "device-tenko-manager" }],
  ["aud=hub", { aud: "hub" }],
  ["aud の無い古い端末 token", { role: DEVICE_ROLE_KIOSK }],
];
const READ_ONLY_TOKENS: Array<[string, Record<string, unknown>]> = [
  ["dev", { token_kind: "dev" }],
  ["device-key", { token_kind: "device-key" }],
];

/** 下流の worker の偽物。呼ばれた回数だけ見る。 */
function backend() {
  const fetch = vi.fn(async () => new Response("[]", { status: 200 }));
  const binding = { fetch } as unknown as Fetcher;
  return { fetch, env: createMockEnv({ ALC_NOTIFY: binding, ALC_LINEWORKS: binding }) };
}

const request = (path: string, method: string, token: string, body?: unknown) =>
  new Request(`https://auth.test.example${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

describe("buildAdminForwardHeaders", () => {
  const { env } = backend();

  it("injects the verified identity for a browser session, for reads and writes", async () => {
    for (const write of [false, true]) {
      const h = await buildAdminForwardHeaders(make(), env, "e", { write, extra: { "X-Extra": "1" } });
      expect(h).toMatchObject({ "X-Tenant-ID": "t-1", "X-User-Role": "admin", "X-Extra": "1" });
    }
  });

  it.each(DEVICE_TOKENS)("refuses a device token (%s) even for reads", async (_n, claims) => {
    expect(await buildAdminForwardHeaders(make(claims), env, "e", { write: false })).toBeNull();
  });

  it.each(READ_ONLY_TOKENS)("lets a %s token read but not write", async (_n, claims) => {
    expect(await buildAdminForwardHeaders(make(claims), env, "e", { write: false })).not.toBeNull();
    expect(await buildAdminForwardHeaders(make(claims), env, "e", { write: true })).toBeNull();
  });
});

describe("admin APIs do not reach the backend with a token for another purpose", () => {
  const upsert = { name: "n", client_id: "c", service_account: "s", bot_id: "b", clientId: "c", serviceAccount: "s", botId: "b" };
  const writes: Array<[string, (env: ReturnType<typeof createMockEnv>, token: string) => Promise<Response>]> = [
    ["line-users/delete", (env, t) => handleLineUserDelete(request("/api/line-users/delete", "POST", t, { id: "r1" }), env)],
    ["bot-config/upsert", (env, t) => handleBotConfigUpsert(request("/api/bot-config/upsert", "POST", t, upsert), env)],
    ["bot-config/delete", (env, t) => handleBotConfigDelete(request("/api/bot-config/delete", "POST", t, { id: "c1" }), env)],
    ["admin/notify DELETE", (env, t) => handleAdminNotifyApi(request("/admin/notify/api/notify/recipients/r1", "DELETE", t), env)],
    ["admin/notify PUT", (env, t) => handleAdminNotifyApi(request("/admin/notify/api/notify/line-config", "PUT", t, {}), env)],
  ];

  it.each(writes)("%s", async (_name, call) => {
    for (const [, claims] of [...DEVICE_TOKENS, ...READ_ONLY_TOKENS]) {
      const { env, fetch } = backend();
      const res = await call(env, make(claims));
      expect(res.status).toBe(401);
      expect(fetch).not.toHaveBeenCalled();
    }
  });

  it("line-users/list refuses a device token and serves a read-only one", async () => {
    const { env, fetch } = backend();
    const list = (claims: Record<string, unknown>) =>
      handleLineUsersList(request("/api/line-users/list", "POST", make(claims)), env);
    expect((await list({ aud: "device" })).status).toBe(401);
    expect(fetch).not.toHaveBeenCalled();
    expect((await list({ token_kind: "dev" })).status).toBe(200);
  });
});
