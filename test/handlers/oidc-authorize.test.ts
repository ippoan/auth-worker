import { describe, it, expect, vi } from "vitest";
import { accessReturnTarget, handleOidcAuthorize } from "../../src/handlers/oidc-authorize";
import { createMockEnv, TEST_JWT_SECRET, type MockAlarmNonceNamespace } from "../helpers/mock-env";
// cookie を実際に発行しているのは本番の signJwt (UTF-8 safe)。テスト用 helper
// (test-jwt.ts) は btoa 直呼びで多バイト claim を扱えないため、こちらを使う。
import { signJwt } from "../../src/lib/jwt";
import type { Env } from "../../src/index";
import type { OidcCodeRecord } from "../../src/lib/oidc-authcode";

const REDIRECT_URI = "https://team.cloudflareaccess.com/cdn-cgi/access/callback";
const CLIENTS = JSON.stringify([
  { client_id: "cf-access", client_secret: "s3cret", redirect_uris: [REDIRECT_URI] },
]);

function envWith(overrides: Partial<Env> = {}): Env {
  return createMockEnv({
    ACCESS_OIDC_CLIENTS: CLIENTS,
    ...overrides,
  });
}

function authorizeUrl(params: Record<string, string> = {}): string {
  const u = new URL("https://auth.test.example/oidc/authorize");
  const defaults: Record<string, string> = {
    response_type: "code",
    client_id: "cf-access",
    redirect_uri: REDIRECT_URI,
    state: "st-1",
    scope: "openid email",
  };
  for (const [k, v] of Object.entries({ ...defaults, ...params })) {
    if (v !== "") u.searchParams.set(k, v);
  }
  return u.toString();
}

/** 有効な logi_auth_token を持つリクエストを作る。 */
async function requestWithSession(
  url: string,
  claims: Record<string, unknown> = {},
): Promise<Request> {
  const jwt = await signJwt(
    {
      // verifyJwt は exp 必須。signJwt は補わないので fixture 側で明示する。
      exp: Math.floor(Date.now() / 1000) + 3600,
      sub: "user-1",
      email: "taro@ippoan.org",
      name: "大石 太郎",
      tenant_id: "tenant-1",
      role: "admin",
      env: "prod",
      ...claims,
    },
    TEST_JWT_SECRET,
  );
  return new Request(url, { headers: { Cookie: `logi_auth_token=${jwt}` } });
}

/** 発行された code の DO (`ALARM_NONCE_DO` の mock) のレコードを取り出す。 */
function storedCode(env: Env): { code: string; record: OidcCodeRecord } {
  const data = (env.ALARM_NONCE_DO as unknown as MockAlarmNonceNamespace)._data as Record<string, string>;
  const key = Object.keys(data).find((k) => k.startsWith("oidc:code:"))!;
  const { exp: _exp, ...record } = JSON.parse(data[key]!) as OidcCodeRecord & { exp: number };
  return { code: key.slice("oidc:code:".length), record };
}

describe("GET /oidc/authorize — silent SSO (the whole point of this surface)", () => {
  it("issues a code WITHOUT bouncing to any IdP when a valid session cookie exists", async () => {
    const env = envWith();
    const res = await handleOidcAuthorize(await requestWithSession(authorizeUrl()), env);

    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("Location")!);
    // 外部 IdP (GitHub / Google) にも /login にも飛ばず、まっすぐ client に戻る。
    expect(loc.origin + loc.pathname).toBe(REDIRECT_URI);
    expect(loc.searchParams.get("code")).toBeTruthy();
    expect(loc.searchParams.get("state")).toBe("st-1");
  });

  it("carries iss on the success redirect (RFC 9207 mix-up defence)", async () => {
    const env = envWith();
    const res = await handleOidcAuthorize(await requestWithSession(authorizeUrl()), env);
    const loc = new URL(res.headers.get("Location")!);
    expect(loc.searchParams.get("iss")).toBe("https://auth.test.example/oidc");
  });

  it("copies identity from the session into the stored code", async () => {
    const env = envWith();
    await handleOidcAuthorize(await requestWithSession(authorizeUrl()), env);
    const { record } = storedCode(env);
    expect(record.claims).toEqual({
      sub: "user-1",
      email: "taro@ippoan.org",
      name: "大石 太郎",
      tenant_id: "tenant-1",
      role: "admin",
    });
    expect(record.client_id).toBe("cf-access");
    expect(record.redirect_uri).toBe(REDIRECT_URI);
    expect(record.scope).toBe("openid email");
  });

  it("stores nonce and code_challenge when supplied", async () => {
    const env = envWith();
    await handleOidcAuthorize(
      await requestWithSession(
        authorizeUrl({ nonce: "n-9", code_challenge: "chal", code_challenge_method: "S256" }),
      ),
      env,
    );
    const { record } = storedCode(env);
    expect(record.nonce).toBe("n-9");
    expect(record.code_challenge).toBe("chal");
  });

  it("omits nonce / code_challenge when not supplied (no empty-string keys)", async () => {
    const env = envWith();
    await handleOidcAuthorize(await requestWithSession(authorizeUrl()), env);
    const { record } = storedCode(env);
    expect(record.nonce).toBeUndefined();
    expect(record.code_challenge).toBeUndefined();
  });

  it("defaults scope to openid when the client omits it", async () => {
    const env = envWith();
    await handleOidcAuthorize(await requestWithSession(authorizeUrl({ scope: "" })), env);
    expect(storedCode(env).record.scope).toBe("openid");
  });

  it("carries optional claims only when present in the session", async () => {
    const env = envWith();
    const jwt = await signJwt(
      { exp: Math.floor(Date.now() / 1000) + 3600, sub: "u2", email: "b@ippoan.org", env: "prod" },
      TEST_JWT_SECRET,
    );
    await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: `logi_auth_token=${jwt}` } }),
      env,
    );
    expect(storedCode(env).record.claims).toEqual({ sub: "u2", email: "b@ippoan.org" });
  });

  it("includes org_slug when the session carries it", async () => {
    const env = envWith();
    await handleOidcAuthorize(
      await requestWithSession(authorizeUrl(), { org_slug: "ippoan" }),
      env,
    );
    expect(storedCode(env).record.claims.org_slug).toBe("ippoan");
  });

  it("picks the valid cookie when a stale duplicate shadows it (Refs #387)", async () => {
    const env = envWith();
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const stale = await signJwt({ exp, sub: "old", email: "old@x", env: "staging" }, TEST_JWT_SECRET);
    const good = await signJwt(
      { exp, sub: "user-1", email: "taro@ippoan.org", env: "prod" },
      TEST_JWT_SECRET,
    );
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), {
        headers: { Cookie: `logi_auth_token=${stale}; logi_auth_token=${good}` },
      }),
      env,
    );
    expect(res.status).toBe(302);
    expect(storedCode(env).record.claims.sub).toBe("user-1");
  });

  it("omits state from the redirect when the client did not send one", async () => {
    const env = envWith();
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ state: "" })),
      env,
    );
    expect(new URL(res.headers.get("Location")!).searchParams.has("state")).toBe(false);
  });
});

describe("GET /oidc/authorize — falling back to login", () => {
  it("sends the user to /login with this authorize URL as the return target", async () => {
    const env = envWith();
    const res = await handleOidcAuthorize(new Request(authorizeUrl()), env);
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("Location")!);
    expect(loc.origin + loc.pathname).toBe("https://auth.test.example/login");
    const back = new URL(loc.searchParams.get("redirect_uri")!);
    expect(back.pathname).toBe("/oidc/authorize");
    // 元の query を落とすと login 後に client へ戻れなくなるので、そのまま持ち回る。
    expect(back.searchParams.get("client_id")).toBe("cf-access");
    expect(back.searchParams.get("state")).toBe("st-1");
    expect(back.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
  });

  it.each([
    ["an expired session", { exp: Math.floor(Date.now() / 1000) - 10 }],
    ["a session from another environment (#218 cross-env replay)", { env: "staging" }],
    ["a session with no sub", { sub: "" }],
    ["a session with no email", { email: "" }],
  ])("falls back to login for %s", async (_label, claims) => {
    const env = envWith();
    const jwt = await signJwt(
      { exp: Math.floor(Date.now() / 1000) + 3600, sub: "u", email: "a@x", env: "prod", ...claims },
      TEST_JWT_SECRET,
    );
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: `logi_auth_token=${jwt}` } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it("falls back to login when the cookie is signed with the wrong secret", async () => {
    const env = envWith();
    const jwt = await signJwt(
      { exp: Math.floor(Date.now() / 1000) + 3600, sub: "u", email: "a@x", env: "prod" },
      "a-different-secret!!",
    );
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: `logi_auth_token=${jwt}` } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it("falls back to login for a structurally broken cookie (not a JWT at all)", async () => {
    const env = envWith();
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: "logi_auth_token=not-a-jwt" } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it.each([
    ["sub", { sub: 12345 }],
    ["email", { email: { nested: true } }],
  ])("falls back to login when %s is not a string", async (_label, claims) => {
    const env = envWith();
    const jwt = await signJwt(
      { exp: Math.floor(Date.now() / 1000) + 3600, sub: "u", email: "a@x", env: "prod", ...claims },
      TEST_JWT_SECRET,
    );
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: `logi_auth_token=${jwt}` } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it("ignores non-string optional claims rather than copying them through", async () => {
    const env = envWith();
    const jwt = await signJwt(
      {
        exp: Math.floor(Date.now() / 1000) + 3600,
        sub: "u",
        email: "a@x",
        env: "prod",
        name: 42,
        tenant_id: [],
        role: null,
        org_slug: 7,
      },
      TEST_JWT_SECRET,
    );
    await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { Cookie: `logi_auth_token=${jwt}` } }),
      env,
    );
    expect(storedCode(env).record.claims).toEqual({ sub: "u", email: "a@x" });
  });

  it("falls back to login when JWT_SECRET is unavailable", async () => {
    const env = envWith({ JWT_SECRET: undefined });
    const res = await handleOidcAuthorize(await requestWithSession(authorizeUrl()), env);
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it("uses the request origin when AUTH_WORKER_ORIGIN is unset", async () => {
    const env = envWith({ AUTH_WORKER_ORIGIN: "" });
    const res = await handleOidcAuthorize(new Request(authorizeUrl()), env);
    expect(res.headers.get("Location")!.startsWith("https://auth.test.example/login")).toBe(true);
  });
});

describe("GET /oidc/authorize — rejections", () => {
  it("returns 400 when client_id is absent entirely", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ client_id: "" })),
      envWith(),
    );
    expect(res.status).toBe(400);
  });

  it("returns 400 (not a redirect) for an unknown client_id", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ client_id: "nope" })),
      envWith(),
    );
    expect(res.status).toBe(400);
  });

  it("returns 400 for an unregistered redirect_uri — never redirects there (open redirect)", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ redirect_uri: "https://evil.example/steal" })),
      envWith(),
    );
    expect(res.status).toBe(400);
    expect(res.headers.get("Location")).toBeNull();
  });

  it("returns 400 when redirect_uri is missing entirely", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ redirect_uri: "" })),
      envWith(),
    );
    expect(res.status).toBe(400);
  });

  it("redirects an unsupported response_type back to the client as an error", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ response_type: "token" })),
      envWith(),
    );
    const loc = new URL(res.headers.get("Location")!);
    expect(loc.origin + loc.pathname).toBe(REDIRECT_URI);
    expect(loc.searchParams.get("error")).toBe("unsupported_response_type");
    expect(loc.searchParams.get("state")).toBe("st-1");
    expect(loc.searchParams.get("iss")).toBe("https://auth.test.example/oidc");
  });

  it("rejects a non-S256 code_challenge_method", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(
        authorizeUrl({ code_challenge: "c", code_challenge_method: "plain" }),
      ),
      envWith(),
    );
    expect(new URL(res.headers.get("Location")!).searchParams.get("error")).toBe("invalid_request");
  });

  it("rejects a code_challenge with no method at all", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ code_challenge: "c" })),
      envWith(),
    );
    expect(new URL(res.headers.get("Location")!).searchParams.get("error")).toBe("invalid_request");
  });

  it("omits state from the error redirect when none was sent", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ response_type: "token", state: "" })),
      envWith(),
    );
    expect(new URL(res.headers.get("Location")!).searchParams.has("state")).toBe(false);
  });

  it("returns 503 when the client registry is not configured", async () => {
    const res = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl()),
      envWith({ ACCESS_OIDC_CLIENTS: undefined }),
    );
    expect(res.status).toBe(503);
  });
});

describe("GET /oidc/authorize — device_browser client (ohishi-exp/ohishi-pwa)", () => {
  const DEVICE_CLIENTS = JSON.stringify([
    { client_id: "cf-access", client_secret: "s3cret", redirect_uris: [REDIRECT_URI] },
    { client_id: "cf-access-pwa", client_secret: "s3cret2", redirect_uris: [REDIRECT_URI], device_browser: true },
  ]);

  async function deviceToken(env: Env): Promise<{ id: string; token: string }> {
    const { createDeviceCredential, mintDeviceJwt, DEVICE_ROLE_BROWSER } = await import("../../src/lib/device");
    const now = Math.floor(Date.now() / 1000);
    const cred = await createDeviceCredential(env, "tenant-9", "事務所PC [Windows]", now, DEVICE_ROLE_BROWSER);
    return { id: cred.device_id, token: await mintDeviceJwt(env, cred.record, now) };
  }

  it("拡張の端末トークンだけで (ログイン無しで) code を出し、identity は端末", async () => {
    const env = envWith({ ACCESS_OIDC_CLIENTS: DEVICE_CLIENTS });
    const { id, token } = await deviceToken(env);
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl({ client_id: "cf-access-pwa" }), { headers: { "X-Ohishi-Device": token } }),
      env,
    );
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get("Location")!).searchParams.get("code")).toBeTruthy();
    const { record } = storedCode(env);
    expect(record.claims).toEqual({
      sub: `device-browser:${id}`,
      email: `${id}@browser.devices.ippoan.org`,
      name: "事務所PC [Windows]",
      tenant_id: "tenant-9",
      role: "device-browser",
    });
  });

  it("PWA 用 secret (ACCESS_OIDC_CLIENTS_PWA) に置いた client でも同じく通る", async () => {
    const env = envWith({
      ACCESS_OIDC_CLIENTS: CLIENTS,
      ACCESS_OIDC_CLIENTS_PWA: JSON.stringify([
        { client_id: "cf-access-pwa", client_secret: "s3cret2", redirect_uris: [REDIRECT_URI], device_browser: true },
      ]),
    } as Partial<Env>);
    const { token } = await deviceToken(env);
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl({ client_id: "cf-access-pwa" }), { headers: { "X-Ohishi-Device": token } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).searchParams.get("code")).toBeTruthy();
  });

  it("既存の client では端末トークンを受けない (他の Access app に入れない)", async () => {
    const env = envWith({ ACCESS_OIDC_CLIENTS: DEVICE_CLIENTS });
    const { token } = await deviceToken(env);
    const res = await handleOidcAuthorize(
      new Request(authorizeUrl(), { headers: { "X-Ohishi-Device": token } }),
      env,
    );
    expect(new URL(res.headers.get("Location")!).pathname).toBe("/login");
  });

  it("端末トークンが無効なら、セッションがあればそちらで、無ければ /login", async () => {
    const env = envWith({ ACCESS_OIDC_CLIENTS: DEVICE_CLIENTS });
    const bad = await handleOidcAuthorize(
      new Request(authorizeUrl({ client_id: "cf-access-pwa" }), { headers: { "X-Ohishi-Device": "x.y.z" } }),
      env,
    );
    expect(new URL(bad.headers.get("Location")!).pathname).toBe("/login");
    const withSession = await handleOidcAuthorize(
      await requestWithSession(authorizeUrl({ client_id: "cf-access-pwa" })),
      env,
    );
    expect(new URL(withSession.headers.get("Location")!).searchParams.get("code")).toBeTruthy();
    expect(storedCode(env).record.claims.sub).toBe("user-1");
  });

  it("device_browser が boolean でない設定は client 全体を拒否 (fail-closed)", async () => {
    const env = envWith({
      ACCESS_OIDC_CLIENTS: JSON.stringify([
        { client_id: "cf-access-pwa", client_secret: "s", redirect_uris: [REDIRECT_URI], device_browser: "yes" },
      ]),
    });
    const res = await handleOidcAuthorize(new Request(authorizeUrl({ client_id: "cf-access-pwa" })), env);
    expect(res.status).toBe(503);
  });
});

describe("GET /oidc/authorize — Access の戻り先をログに残す", () => {
  const accessState = (json: unknown) =>
    `sig.${encodeURIComponent(btoa(encodeURIComponent(JSON.stringify(json))))}`;

  it("state からホストとパスだけを読む (クエリは捨てる)", () => {
    expect(
      accessReturnTarget(accessState({ hostname: "app.example.test", redirectURL: "/fuel/intank?name=taro" })),
    ).toEqual({ host: "app.example.test", path: "/fuel/intank" });
    expect(accessReturnTarget(accessState({ hostname: "app.example.test", redirectURL: "/" }))?.path).toBe("/");
  });

  it("読めない state は null (認可は止めない)", () => {
    for (const s of [null, "st-1", "a.%%%", accessState({ hostname: "x" }), accessState(null)]) {
      expect(accessReturnTarget(s)).toBeNull();
    }
  });

  it("セッションの有無と戻り先を 1 行出し、identity は出さない", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const url = authorizeUrl({ state: accessState({ hostname: "app.example.test", redirectURL: "/fuel/intank" }) });
    await handleOidcAuthorize(new Request(url), envWith());
    await handleOidcAuthorize(await requestWithSession(url), envWith());
    await handleOidcAuthorize(new Request(authorizeUrl()), envWith());
    const lines = log.mock.calls.map((c) => String(c[0])).filter((l) => l.includes('"oidc_authorize"'));
    log.mockRestore();
    const base = { event: "oidc_authorize", client_id: "cf-access" };
    expect(lines.map((l) => JSON.parse(l) as unknown)).toEqual([
      { ...base, session: false, return_host: "app.example.test", return_path: "/fuel/intank" },
      { ...base, session: true, return_host: "app.example.test", return_path: "/fuel/intank" },
      { ...base, session: false, return_host: null, return_path: null },
    ]);
    expect(lines.join()).not.toMatch(/taro|user-1/);
  });
});
