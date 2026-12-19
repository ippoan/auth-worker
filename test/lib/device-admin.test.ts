// 端末の管理を使ってよい人の判定 (Refs ippoan/alc-app#1114)。口ごとの確認は test/integration/device-admin-routes.test.ts
import { describe, it, expect, vi } from "vitest";
import {
  deviceAdminDeniedJson,
  deviceAdminDeniedPage,
  deviceAdminSession,
} from "../../src/lib/device-admin";
import { signTestJwt } from "../helpers/test-jwt";
import type { Env } from "../../src/index";

const SECRET = "device-admin-test-secret";
const USER = { sub: "user-1", email: "op@example.com", tenant_id: "tenant-1", env: "staging" };

/** `/api/bp-notify/me` の相手を差し替えた env。`me` を省くと binding 無し */
function makeEnv(me?: () => Response | Promise<Response>) {
  const fetcher = vi.fn(async (_url: string, _init: RequestInit) => me!());
  const env = {
    JWT_SECRET: SECRET,
    WORKER_ENV: "staging",
    ...(me ? { ALC_MEASUREMENTS: { fetch: fetcher } } : {}),
  } as unknown as Env;
  return { env, fetcher };
}

const employee = (role: unknown) => () => Response.json({ employee: { id: "e1", name: "架空の人", role } });
const token = (claims: Record<string, unknown>) => signTestJwt({ ...USER, ...claims }, SECRET);

describe("deviceAdminSession", () => {
  it("role が admin なら照会せずに通す", async () => {
    const { env, fetcher } = makeEnv(employee([]));
    expect(await deviceAdminSession(await token({ role: "admin", idp: "google", token_kind: "dev" }), env)).toEqual({
      tenantId: "tenant-1",
      email: "op@example.com",
      tokenKind: "dev",
      idp: "google",
      role: "admin",
      isDevice: false,
    });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each([
    ["viewer", ["manager"]],
    ["viewer", ["driver", "admin"]],
    ["payroll", ["manager", "driver"]],
  ])("role が %s で、結び付いた社員が %j なら通す (検証済みの identity で引く)", async (role, linked) => {
    const { env, fetcher } = makeEnv(employee(linked));
    expect(await deviceAdminSession(await token({ role }), env)).toMatchObject({ tenantId: "tenant-1", role });
    expect(fetcher).toHaveBeenCalledTimes(1);
    const [url, init] = fetcher.mock.calls[0]!;
    expect(new URL(url).pathname).toBe("/api/bp-notify/me");
    expect(init).toMatchObject({
      method: "GET",
      headers: {
        "X-Tenant-ID": "tenant-1",
        "X-User-ID": "user-1",
        "X-User-Email": "op@example.com",
        "X-User-Role": role,
      },
    });
  });

  it("結果を覚えない (毎回引く)", async () => {
    let role = ["manager"];
    const { env } = makeEnv(() => employee(role)());
    const t = await token({ role: "viewer" });
    expect(await deviceAdminSession(t, env)).toMatchObject({ role: "viewer" });
    role = ["driver"];
    expect(await deviceAdminSession(t, env)).toBe("manager_required");
  });

  it.each([
    ["乗務員だけ", employee(["driver"])],
    ["役割が空", employee([])],
    ["結び付け無し", () => Response.json({ employee: null })],
  ])("%s → manager_required", async (_name, me) => {
    expect(await deviceAdminSession(await token({ role: "viewer" }), makeEnv(me).env)).toBe("manager_required");
  });

  it.each([
    ["DEVICE_ROLES の role (aud の無い旧い token)", { role: "device-kiosk" }],
    ["DEVICE_ROLES に無い端末の role は aud で", { role: "device-tenko-manager", aud: "device" }],
    ["role が admin でも aud があれば端末", { role: "admin", aud: "hub" }],
  ])("端末の JWT は照会もせずに断る: %s", async (_name, claims) => {
    const { env, fetcher } = makeEnv(employee(["admin"]));
    expect(await deviceAdminSession(await token(claims), env)).toBe("manager_required");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("利用者を特定できない token (sub 無し・role 無し) は断る", async () => {
    const { env, fetcher } = makeEnv(employee(["admin"]));
    expect(await deviceAdminSession(await token({ role: "viewer", sub: undefined }), env)).toBe("manager_required");
    expect(await deviceAdminSession(await token({}), env)).toBe("manager_required");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each<[string, (() => Response | Promise<Response>) | undefined]>([
    ["binding 無し", undefined],
    ["例外", () => Promise.reject(new Error("boom"))],
    ["500", () => new Response("x", { status: 500 })],
    ["404", () => new Response("x", { status: 404 })],
    ["401", () => new Response("x", { status: 401 })],
    ["JSON でない", () => new Response("<html>")],
    ["null", () => Response.json(null)],
    ["employee が無い", () => Response.json({})],
    ["role が配列でない", employee("manager")],
  ])("確かめられない (%s) → unavailable", async (_name, me) => {
    expect(await deviceAdminSession(await token({ role: "viewer" }), makeEnv(me).env)).toBe("unavailable");
  });

  it("token 無し・署名違い・tenant 無し・鍵の未設定 → unauthorized", async () => {
    const { env } = makeEnv(employee(["admin"]));
    expect(await deviceAdminSession(null, env)).toBe("unauthorized");
    expect(await deviceAdminSession(await signTestJwt({ ...USER, role: "admin" }, "other"), env)).toBe("unauthorized");
    expect(await deviceAdminSession(await token({ role: "admin", tenant_id: undefined }), env)).toBe("unauthorized");
    expect(await deviceAdminSession(await token({ role: "admin" }), { ...env, JWT_SECRET: "" } as Env)).toBe("unauthorized");
  });

  it("tenant は org でもよく、email は無くてもよい (admin)", async () => {
    const t = await signTestJwt({ org: "org-9", role: "admin" }, SECRET);
    expect(await deviceAdminSession(t, makeEnv().env)).toMatchObject({ tenantId: "org-9", email: "" });
  });
});

describe("断るときの応答", () => {
  it.each([
    ["unauthorized", 401, "unauthorized"],
    ["manager_required", 403, "manager_required"],
    ["unavailable", 503, "manager_check_unavailable"],
  ] as const)("JSON: %s → %i", async (denial, status, error) => {
    const res = deviceAdminDeniedJson(denial);
    expect(res.status).toBe(status);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ error });
  });

  it.each([
    ["manager_required", 403, "運行管理者かシステム管理者だけが使えます"],
    ["unavailable", 503, "確かめられませんでした"],
  ] as const)("ページ: %s → %i (ログアウトのリンクを出し、cookie は消さない)", async (denial, status, text) => {
    const res = deviceAdminDeniedPage("https://auth.test.example", denial);
    expect(res.status).toBe(status);
    expect(res.headers.get("Location")).toBeNull();
    expect(res.headers.getSetCookie()).toEqual([]);
    const html = await res.text();
    expect(html).toContain(text);
    expect(html).toContain('href="https://auth.test.example/logout"');
  });
});
