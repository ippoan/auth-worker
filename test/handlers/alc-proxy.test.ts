import { describe, it, expect, vi, beforeEach, afterAll } from "vitest";
import { createMockEnv, TEST_JWT_SECRET } from "../helpers/mock-env";
import { makeJwt } from "../helpers/live-env";

// ACL は別ユニットでテスト済み。ここでは handler の flow
// (token 抽出 → 検証 → origin 必須 → identity 注入 → forward) を固定する。
// 振り分け表は「どの path にも binding がある」fake に差し替える (W9 で Cloud Run 退避を撤去。
// 表に無い path が 404 になることは alc-binding-route.test.ts が本物の表で確認する)。
vi.mock("../../src/lib/acl", () => ({
  checkOrgAccess: vi.fn(async () => true),
  checkAppTenant: vi.fn(() => true),
}));
vi.mock("../../src/lib/alc-backend-route", async (orig) =>
  (await import("../helpers/fake-alc-route")).fakeAlcRouteFactory(await orig<object>()),
);

import { handleAlcProxy } from "../../src/handlers/alc-proxy";
import { DEVICE_ROLES, mintDeviceJwt } from "../../src/lib/device";

const ORIGIN = "https://alc.ippoan.org";
const PROXY_SECRET = "test-internal-shared-secret-32!!";
const originalFetch = globalThis.fetch;
afterAll(() => {
  globalThis.fetch = originalFetch;
});

function env(overrides: Record<string, unknown> = {}) {
  return createMockEnv({
    INTERNAL_SHARED_SECRET: PROXY_SECRET, // consumer worker proof 用 (resolveAllSharedSecrets)
    ...overrides,
  });
}

function req(
  path: string,
  init: RequestInit & {
    token?: string | null;
    origin?: string | null;
    proxySecret?: string | null;
  } = {},
) {
  const headers: Record<string, string> = {};
  const token = init.token === undefined ? makeJwt(TEST_JWT_SECRET) : init.token;
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (init.origin !== null) headers["X-Alc-Proxy-Origin"] = init.origin ?? ORIGIN;
  if (init.proxySecret !== null) headers["X-Alc-Proxy-Secret"] = init.proxySecret ?? PROXY_SECRET;
  return new Request(`https://auth.test.example${path}`, {
    method: init.method ?? "GET",
    headers: { ...headers, ...(init.headers as Record<string, string>) },
    body: init.body,
  });
}

describe("handleAlcProxy (rust-alc-api#434 step 3, 方式 B)", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("X-Alc-Proxy-Secret 欠落は 401 (consumer worker proof 不能 → 直叩き/origin 詐称を弾く)", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", { proxySecret: null }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("X-Alc-Proxy-Secret 不一致は 401", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", { proxySecret: "wrong-secret" }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("INTERNAL_SHARED_SECRET 未 bind は 503 (fail-closed で route 無効化)", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees"),
      env({ INTERNAL_SHARED_SECRET: undefined }),
    );
    expect(res.status).toBe(503);
  });

  it("token 無しは 401", async () => {
    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token: null }), env());
    expect(res.status).toBe(401);
  });

  it("X-Alc-Proxy-Origin 欠落は 401 (ACL 強制不能なので fail-closed)", async () => {
    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { origin: null }), env());
    expect(res.status).toBe(401);
  });

  it("署名不正な token は 401", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", { token: makeJwt("wrong-secret") }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("正常: X-Tenant-ID/X-User-* を注入して binding に forward (Authorization は付けない)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(req("/alc-proxy/api/employees?x=1"), env());
    expect(res.status).toBe(200);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    // /alc-proxy 以降の path + query
    expect(String(url)).toBe("https://alc-api.test.example/api/employees?x=1");
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["Authorization"]).toBeUndefined(); // Cloud Run 用 OIDC は付けない (W9)
    expect(h["X-Tenant-ID"]).toBe("11111111-1111-1111-1111-111111111111");
    expect(h["X-User-ID"]).toBe("22222222-2222-2222-2222-222222222222");
    expect(h["X-User-Email"]).toBe("test@example.com");
    expect(h["X-User-Role"]).toBe("admin");
  });

  it("X-Alc-Preview-Api-Base は無視する (W9 で flip 前 preview override を撤去)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    for (const previewBase of [
      "https://v1-2-3---rust-alc-api-747065218280.asia-northeast1.run.app",
      "https://evil.example/",
      "not a url",
    ]) {
      fetchMock.mockClear();
      const res = await handleAlcProxy(
        req("/alc-proxy/api/employees", {
          headers: { "X-Alc-Preview-Api-Base": previewBase },
        }),
        env(),
      );
      // 400 にならず、forward 先も preview に変わらない (binding の転送先のまま)
      expect(res.status, previewBase).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0]![0])).toBe("https://alc-api.test.example/api/employees");
    }
  });

  it("token_kind=dev + POST は 403 dev_token_write_forbidden (issue #433)", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ a: 1 }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("dev_token_write_forbidden");
  });

  it("token_kind=dev + DELETE/PUT/PATCH も 403", async () => {
    for (const method of ["DELETE", "PUT", "PATCH"]) {
      const res = await handleAlcProxy(
        req("/alc-proxy/api/employees", {
          method,
          token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
        }),
        env(),
      );
      expect(res.status, method).toBe(403);
    }
  });

  it("token_kind=dev + GET/HEAD は通す (read-only は許可)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    for (const method of ["GET", "HEAD"]) {
      const res = await handleAlcProxy(
        req("/alc-proxy/api/employees", {
          method,
          token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
        }),
        env(),
      );
      expect(res.status, method).toBe(200);
    }
  });

  it("token_kind=device-key (issue #522) + POST は 403 (dev と同じ read-only enforcement)", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "device-key" }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("dev_token_write_forbidden");
  });

  it("token_kind=device-key + GET は通す (read-only は許可)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", {
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "device-key" }),
      }),
      env(),
    );
    expect(res.status).toBe(200);
  });

  it("token_kind=dev + POST: ALC_PROXY_DEV_WRITE_ALLOWLIST に一致する path は通す", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
      }),
      env({ ALC_PROXY_DEV_WRITE_ALLOWLIST: "/api/employees" }),
    );
    expect(res.status).toBe(200);
  });

  it("token_kind=dev + POST: allowlist に無い path は 403 のまま (prefix境界: /api/employees-x は /api/employees を許可しない)", async () => {
    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees-x", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
      }),
      env({ ALC_PROXY_DEV_WRITE_ALLOWLIST: "/api/employees" }),
    );
    expect(res.status).toBe(403);
  });

  it("token_kind=dev + POST: allowlist の sub-path (/api/employees/123) も通す", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees/123", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
      }),
      env({ ALC_PROXY_DEV_WRITE_ALLOWLIST: "/api/employees" }),
    );
    expect(res.status).toBe(200);
  });

  it("token_kind 無し (通常 login token) の POST は forbidden にならない (回帰確認)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", { method: "POST" }),
      env(),
    );
    expect(res.status).toBe(200);
  });

  it("POST は body を forward する", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await handleAlcProxy(
      req("/alc-proxy/api/measurements", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ a: 1 }),
      }),
      env(),
    );
    const [, init] = fetchMock.mock.calls[0]!;
    expect((init as RequestInit).method).toBe("POST");
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["Content-Type"]).toBe("application/json");
    expect((init as RequestInit).body).toBeDefined();
  });
});

describe("handleAlcProxy: device 系 token を弾く (issue #482)", () => {
  beforeEach(() => vi.restoreAllMocks());

  /** forward されたら必ず落ちる fetch。401 で止まっていることを「呼ばれない」で示す。 */
  function noForwardFetch() {
    const fetchMock = vi.fn(async (): Promise<Response> => new Response("ok", { status: 200 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  it("`/device/token` が出す本物の device JWT は 401 (連鎖 ①→② を切る)", async () => {
    // #482 の連鎖: `/device/pair-internal` は INTERNAL_SHARED_SECRET* (= この
    // route の X-Alc-Proxy-Secret と同じ集合) だけで **body の tenant_id を
    // そのまま**採用して credential を mint できる。その credential から出た
    // device JWT がここを通ると X-Tenant-ID 詐称が成立する。
    const e = env();
    const fetchMock = noForwardFetch();
    const token = await mintDeviceJwt(
      e,
      {
        device_id: "dev-1",
        tenant_id: "99999999-9999-9999-9999-999999999999", // 呼び手が選んだ任意 tenant
        secret_hash: "x",
        label: "l",
        role: "device-dtako-relay",
        created_at: 0,
        revoked: false,
      },
      Math.floor(Date.now() / 1000),
    );

    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token }), e);
    expect(res.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([...DEVICE_ROLES])(
    "role=%s は `aud` が無くても 401 (deploy 前に発行済みの device JWT は TTL 1h 生きるため)",
    async (role) => {
      const fetchMock = noForwardFetch();
      // `aud` を持たない = #482 の deploy より前に mint された device JWT の形。
      // `aud` の有無だけを見ていると、この 1 時間ぶんが素通りしてしまう。
      const token = makeJwt(TEST_JWT_SECRET, {
        role,
        tenant_id: "99999999-9999-9999-9999-999999999999",
        env: "prod",
      });
      const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token }), env());
      expect(res.status).toBe(401);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it("`aud` が有る token は 401 (hub-token / cam-relay-token も同じ鍵で署名される)", async () => {
    const fetchMock = noForwardFetch();
    const token = makeJwt(TEST_JWT_SECRET, { aud: "hub", env: "prod" });
    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token }), env());
    expect(res.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("browser JWT (aud 無し・role=admin) はこれまで通り通る", async () => {
    const fetchMock = vi.fn(async (): Promise<Response> => new Response("ok", { status: 200 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const res = await handleAlcProxy(req("/alc-proxy/api/employees"), env());
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("handleAlcProxy: X-Device-Dev / X-Device-Role は付けない (Refs ippoan/alc-app#387)", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("client が X-Device-Dev: 1 / X-Device-Role を付けて送っても、backend への要求にどちらも無い", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleAlcProxy(
      req("/alc-proxy/api/employees", {
        headers: { "X-Device-Dev": "1", "X-Device-Role": "device-tenko-manager" },
      }),
      env(),
    );
    expect(res.status).toBe(200);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("x-device-dev");
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("x-device-role");
  });
});

describe("handleAlcProxy: X-User-Permissions は検証済み JWT の perms からだけ作る (Refs ohishi-exp/rust-leave-worker#1)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function forwardedHeaders(token: string, headers: Record<string, string> = {}) {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token, headers }), env());
    expect(res.status).toBe(200);
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  function names(h: Record<string, string>): string[] {
    return Object.keys(h).map((k) => k.toLowerCase());
  }

  it("perms が 1 つ以上あれば空白区切りで付ける", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { perms: ["leave.use", "*"] }));
    expect(h["X-User-Permissions"]).toBe("leave.use *");
  });

  it("perms 無し・空配列・配列でない → ヘッダ無し", async () => {
    for (const extra of [{}, { perms: [] }, { perms: "leave.use" }]) {
      const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, extra));
      expect(names(h)).not.toContain("x-user-permissions");
    }
  });

  it("形に合わない値は捨てる (全部捨てたらヘッダ無し)", async () => {
    const h = await forwardedHeaders(
      makeJwt(TEST_JWT_SECRET, { perms: ["leave.use", "Leave", "a b", "x\r\nX-Other: 1", 3, "", ".x"] }),
    );
    expect(h["X-User-Permissions"]).toBe("leave.use");
    const none = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { perms: ["A", "a b"] }));
    expect(names(none)).not.toContain("x-user-permissions");
  });

  it("クライアントが送った同名ヘッダは届かない (perms 無しの token)", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET), { "X-User-Permissions": "*" });
    expect(names(h)).not.toContain("x-user-permissions");
  });

  it("クライアントが送った同名ヘッダは JWT の値で上書きされる", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { perms: ["leave.use"] }), {
      "X-User-Permissions": "*",
    });
    expect(h["X-User-Permissions"]).toBe("leave.use");
  });
});

describe("handleAlcProxy: X-User-Developer は開発者の Google session にだけ付ける (Refs ippoan/alc-cam#2)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function forwardedHeaders(token: string, headers: Record<string, string> = {}) {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const res = await handleAlcProxy(req("/alc-proxy/api/employees", { token, headers }), env());
    expect(res.status).toBe(200);
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  const DEV = "m.tama.ramu@gmail.com";

  it("開発者のメール + Google の session → X-User-Developer: 1", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { email: DEV, idp: "google" }));
    expect(h["X-User-Developer"]).toBe("1");
  });

  it("開発者のメールでも idp が Google でない / token_kind が空でない → 付かない", async () => {
    for (const extra of [
      { idp: "line" },
      { idp: "lineworks" },
      {},
      { idp: "google", token_kind: "dev" },
      { idp: "google", token_kind: "device-key" },
    ]) {
      const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { email: DEV, ...extra }));
      expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("x-user-developer");
    }
  });

  it("開発者でないメール → 付かない", async () => {
    const h = await forwardedHeaders(
      makeJwt(TEST_JWT_SECRET, { email: "someone@example.com", idp: "google" }),
    );
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("x-user-developer");
  });

  it("クライアントが X-User-Developer: 1 を付けても、開発者でなければ届かない", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET), { "X-User-Developer": "1" });
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("x-user-developer");
  });
});

describe("handleAlcProxy: dev_axis の検証用 token は X-Device-Dev: 1 を付ける (Refs ippoan/rust-alc-api#680)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function forwardedHeaders(token: string, headers: Record<string, string> = {}) {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const res = await handleAlcProxy(req("/alc-proxy/api/measurements", { token, headers }), env());
    expect(res.status).toBe(200);
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  const lower = (h: Record<string, string>) => Object.keys(h).map((k) => k.toLowerCase());

  it("token_kind が dev で dev_axis が true → X-Device-Dev: 1", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { token_kind: "dev", dev_axis: true }));
    expect(h["X-Device-Dev"]).toBe("1");
  });

  it("dev_axis が無い・true でない・dev の token でない → 付かない", async () => {
    for (const extra of [
      { token_kind: "dev" },
      { token_kind: "dev", dev_axis: "true" },
      { dev_axis: true },
      { token_kind: "device-key", dev_axis: true },
    ]) {
      const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, extra));
      expect(lower(h)).not.toContain("x-device-dev");
    }
  });

  it("クライアントが X-Device-Dev: 1 を付けても届かない", async () => {
    const h = await forwardedHeaders(makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }), { "X-Device-Dev": "1" });
    expect(lower(h)).not.toContain("x-device-dev");
  });

  it("dev_axis でも書き込みは今までどおり 403", async () => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
    const res = await handleAlcProxy(
      req("/alc-proxy/api/measurements", {
        method: "POST",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev", dev_axis: true }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
  });
});

describe("handleAlcProxy: 開発者の Google session は X-Dev-Axis: 1 で開発の軸を読む (Refs ippoan/alc-app#983)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const DEV = "m.tama.ramu@gmail.com";
  const devGoogle = (extra: Record<string, unknown> = {}) =>
    makeJwt(TEST_JWT_SECRET, { email: DEV, idp: "google", ...extra });
  const lower = (h: Record<string, string>) => Object.keys(h).map((k) => k.toLowerCase());

  function mockBackend() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  async function forwardedHeaders(token: string, headers: Record<string, string> = {}, method = "GET") {
    const fetchMock = mockBackend();
    const res = await handleAlcProxy(
      req("/alc-proxy/api/measurements", {
        method,
        token,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : "{}",
      }),
      env(),
    );
    expect(res.status).toBe(200);
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  it("開発者の Google session + X-Dev-Axis: 1 → X-Device-Dev: 1", async () => {
    const h = await forwardedHeaders(devGoogle(), { "X-Dev-Axis": "1" });
    expect(h["X-Device-Dev"]).toBe("1");
    expect(h["X-User-Developer"]).toBe("1");
  });

  it("開発者の Google session + HEAD でも付く", async () => {
    const h = await forwardedHeaders(devGoogle(), { "X-Dev-Axis": "1" }, "HEAD");
    expect(h["X-Device-Dev"]).toBe("1");
  });

  it("開発者の Google session でもヘッダが無い → 付かない", async () => {
    const h = await forwardedHeaders(devGoogle());
    expect(lower(h)).not.toContain("x-device-dev");
  });

  it("X-Dev-Axis が 1 以外の値 → 付かない", async () => {
    for (const v of ["0", "true", "yes", "11", ""]) {
      const h = await forwardedHeaders(devGoogle(), { "X-Dev-Axis": v });
      expect(lower(h)).not.toContain("x-device-dev");
    }
  });

  it("開発者でない / idp が google でない / dev ログインの token + X-Dev-Axis: 1 → 黙って付かない", async () => {
    for (const token of [
      makeJwt(TEST_JWT_SECRET, { email: "someone@example.com", idp: "google" }),
      makeJwt(TEST_JWT_SECRET, { email: DEV, idp: "lineworks" }),
      makeJwt(TEST_JWT_SECRET, { email: DEV }),
      makeJwt(TEST_JWT_SECRET, { email: DEV, idp: "google", token_kind: "dev" }),
      makeJwt(TEST_JWT_SECRET, { email: DEV, idp: "google", token_kind: "device-key" }),
    ]) {
      const h = await forwardedHeaders(token, { "X-Dev-Axis": "1" });
      expect(lower(h)).not.toContain("x-device-dev");
    }
  });

  it("開発者の Google session + X-Dev-Axis: 1 の書き込みは 403 dev_axis_read_only で backend に届かない", async () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const fetchMock = mockBackend();
      const res = await handleAlcProxy(
        req("/alc-proxy/api/measurements", {
          method,
          token: devGoogle(),
          headers: { "X-Dev-Axis": "1" },
          body: "{}",
        }),
        env(),
      );
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: "dev_axis_read_only" });
      expect(fetchMock).not.toHaveBeenCalled();
    }
  });

  it("開発者の Google session でも X-Dev-Axis が無ければ書き込みは本番へ届く", async () => {
    const h = await forwardedHeaders(devGoogle(), {}, "POST");
    expect(lower(h)).not.toContain("x-device-dev");
  });

  it("開発者でない session + X-Dev-Axis: 1 の書き込みは今までどおり本番へ届く", async () => {
    const h = await forwardedHeaders(
      makeJwt(TEST_JWT_SECRET, { email: "someone@example.com", idp: "google" }),
      { "X-Dev-Axis": "1" },
      "POST",
    );
    expect(lower(h)).not.toContain("x-device-dev");
  });

  async function devAxisWrite(path: string, method: string, token = devGoogle()) {
    const fetchMock = mockBackend();
    const res = await handleAlcProxy(
      req(path, { method, token, headers: { "X-Dev-Axis": "1" }, body: method === "DELETE" ? undefined : "{}" }),
      env(),
    );
    return { res, fetchMock };
  }

  it("点呼の予定の口だけは開発者の Google session + X-Dev-Axis: 1 で書け、X-Device-Dev: 1 付きで届く", async () => {
    const ID = "0b8f6a52-3c1d-4e2f-9a7b-1c2d3e4f5a6b";
    for (const [method, path] of [
      ["POST", "/alc-proxy/api/tenko/schedules"],
      ["PUT", `/alc-proxy/api/tenko/schedules/${ID}`],
      ["DELETE", `/alc-proxy/api/tenko/schedules/${ID}`],
      ["POST", "/alc-proxy/api/tenko/schedules/batch"],
    ] as const) {
      const { res, fetchMock } = await devAxisWrite(path, method);
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
      expect(h["X-Device-Dev"]).toBe("1");
    }
  });

  it("点呼の予定の口に似た path・他の点呼の口の書き込みは 403 dev_axis_read_only", async () => {
    for (const path of [
      "/alc-proxy/api/tenko/schedulesX",
      "/alc-proxy/api/tenko/settings",
      "/alc-proxy/api/tenko/health-baselines",
    ]) {
      const { res, fetchMock } = await devAxisWrite(path, "POST");
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: "dev_axis_read_only" });
      expect(fetchMock).not.toHaveBeenCalled();
    }
  });

  it("開発者でない session + X-Dev-Axis: 1 の予定の書き込みは X-Device-Dev 無しで届く (今までどおり)", async () => {
    const { res, fetchMock } = await devAxisWrite(
      "/alc-proxy/api/tenko/schedules",
      "POST",
      makeJwt(TEST_JWT_SECRET, { email: "someone@example.com", idp: "google" }),
    );
    expect(res.status).toBe(200);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(lower(h)).not.toContain("x-device-dev");
  });

  const SESSION = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

  it("点呼の取り消し・中断・再開・中断で終了 (POST /api/tenko/sessions/{uuid}/(cancel|interrupt|resume|close-interrupted)) は開発者の Google session + X-Dev-Axis: 1 で X-Device-Dev: 1 付きで届く", async () => {
    for (const action of ["cancel", "interrupt", "resume", "close-interrupted"]) {
      for (const id of [SESSION, SESSION.toUpperCase()]) {
        const { res, fetchMock } = await devAxisWrite(`/alc-proxy/api/tenko/sessions/${id}/${action}`, "POST");
        expect(res.status).toBe(200);
        expect(fetchMock).toHaveBeenCalledTimes(1);
        const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
        expect(h["X-Device-Dev"]).toBe("1");
      }
    }
  });

  it("取り消し・中断・再開以外の点呼の書き込み (判定・本人の再開・遠隔への切り替え)・method 違い・形の違う path は 403 dev_axis_read_only", async () => {
    for (const [method, path] of [
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/judgment`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/self-resume`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/escalate-remote`],
      ["PUT", `/alc-proxy/api/tenko/sessions/${SESSION}/interrupt`],
      ["PATCH", `/alc-proxy/api/tenko/sessions/${SESSION}/resume`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/interrupt/`],
      ["POST", "/alc-proxy/api/tenko/sessions/not-a-uuid/resume"],
      ["PUT", `/alc-proxy/api/tenko/sessions/${SESSION}/close-interrupted`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/close-interrupted/`],
      ["POST", "/alc-proxy/api/tenko/sessions/not-a-uuid/close-interrupted"],
      ["PUT", `/alc-proxy/api/tenko/sessions/${SESSION}/cancel`],
      ["DELETE", `/alc-proxy/api/tenko/sessions/${SESSION}/cancel`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/x/cancel`],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/cancel/`],
      ["POST", "/alc-proxy/api/tenko/sessions/not-a-uuid/cancel"],
      ["POST", `/alc-proxy/api/tenko/sessions/${SESSION}/${SESSION}/cancel`],
    ] as const) {
      const { res, fetchMock } = await devAxisWrite(path, method);
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: "dev_axis_read_only" });
      expect(fetchMock).not.toHaveBeenCalled();
    }
  });

  it("開発者でない session + X-Dev-Axis: 1 の点呼の取り消しは X-Device-Dev 無しで届く (今までどおり)", async () => {
    const { res, fetchMock } = await devAxisWrite(
      `/alc-proxy/api/tenko/sessions/${SESSION}/cancel`,
      "POST",
      makeJwt(TEST_JWT_SECRET, { email: "someone@example.com", idp: "google" }),
    );
    expect(res.status).toBe(200);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(lower(h)).not.toContain("x-device-dev");
  });

  it("クライアントが X-Device-Dev: 1 を直接付けても届かない (開発者の Google session でも)", async () => {
    const h = await forwardedHeaders(devGoogle(), { "X-Device-Dev": "1" });
    expect(lower(h)).not.toContain("x-device-dev");
  });
});
