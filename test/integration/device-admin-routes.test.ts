// 端末の管理の口すべてに「運行管理者かシステム管理者だけ」の判定が掛かっていることを、router から通して確かめる
// (Refs ippoan/alc-app#1114)。口を足したら下の GUARDED か EXEMPT に足さないと最初のテストが落ちる。
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// 非公開の package を読むので置き換える (この口とは無関係)
vi.mock("../../src/handlers/egov-redirect", () => ({ handleEgovRedirect: vi.fn() }));

import worker, { type Env } from "../../src/index";
import { createMockKV } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";

const SECRET = "device-admin-routes-secret";
const ISSUER = "https://auth.test.example";
const SRC = join(dirname(fileURLToPath(import.meta.url)), "../../src");

interface Guarded {
  method: "GET" | "POST";
  path: string;
  /** 断り方 (page = HTML) */
  kind: "json" | "page";
  /** 未ログインの応答 */
  anonymous: 401 | 302;
  /** token の受け取り方 (既定 cookie) */
  bearer?: true;
}

const json = (method: "GET" | "POST", path: string): Guarded => ({ method, path, kind: "json", anonymous: 401 });

const GUARDED: Guarded[] = [
  { method: "GET", path: "/device/setup", kind: "page", anonymous: 302 },
  { method: "GET", path: "/device/setup/vein", kind: "page", anonymous: 302 },
  { method: "GET", path: "/device/setup/c6", kind: "page", anonymous: 302 },
  { method: "GET", path: "/device/pair/approve", kind: "page", anonymous: 302 },
  { method: "POST", path: "/device/pair/approve", kind: "page", anonymous: 401 },
  { method: "GET", path: "/device/browsers", kind: "page", anonymous: 302 },
  { method: "POST", path: "/device/browsers/revoke", kind: "page", anonymous: 401 },
  { ...json("POST", "/device/pair"), bearer: true },
  { ...json("POST", "/device/revoke"), bearer: true },
  json("GET", "/device/setup/list"),
  json("GET", "/device/setup/alarm-keys"),
  json("GET", "/device/setup/connected"),
  json("GET", "/device/setup/events"),
  json("GET", "/device/setup/latest"),
  json("GET", "/device/setup/ota/cmd-1"),
  json("POST", "/device/setup/pair"),
  json("POST", "/device/setup/alarm-key"),
  json("POST", "/device/setup/alarm-key/revoke"),
  json("POST", "/device/setup/alarm-key/rename"),
  json("POST", "/device/setup/alarm-keys/printer"),
  json("POST", "/device/setup/ota"),
  json("POST", "/device/setup/serial-ota"),
  json("POST", "/device/setup/version"),
  json("POST", "/device/setup/battery"),
  json("POST", "/device/setup/gw"),
  json("POST", "/device/setup/bus5v"),
  json("POST", "/device/setup/bp_status"),
  json("POST", "/device/setup/bp_unbond"),
  json("POST", "/device/setup/reboot"),
  json("POST", "/device/setup/site"),
];

/** 別の守りがある (端末の credential・署名・共有の秘密・MCP の device flow) か、状態を変えず認証の要らない口 */
const EXEMPT = [
  "/device",
  "/device/verify",
  "/device/proceed",
  "/device/alarm-nonce",
  "/device/alarm-token",
  "/device/cam-relay-token",
  "/device/claim-ticket",
  "/device/hub-token",
  "/device/introspect",
  "/device/pair-internal",
  "/device/pair/start",
  "/device/pair/token",
  "/device/phone-share-token",
  "/device/phone-status",
  "/device/phone-contacts",
  "/device/phone-support-token",
  "/device/site/backfill",
  "/device/token",
];

const originalFetch = globalThis.fetch;
/** 判定を通った後の handler が触る外 (firmware の manifest) */
const outsideFetch = vi.fn(async () => Response.json({ version: "1.0.0" }));

beforeEach(() => {
  vi.spyOn(console, "log").mockImplementation(() => {});
  outsideFetch.mockClear();
  globalThis.fetch = outsideFetch as unknown as typeof fetch;
});
afterEach(() => {
  vi.restoreAllMocks();
  globalThis.fetch = originalFetch;
});

type Me = () => Response | Promise<Response>;
const employee = (role: string[]): Me => () => Response.json({ employee: { id: "e1", name: "架空の人", role } });

async function call(route: Guarded, claims: Record<string, unknown> | null, me?: Me) {
  const recorder = vi.fn(async () => Response.json({ id: "cmd-1", devices: [], sent: 0 }));
  const kv = createMockKV();
  const put = vi.spyOn(kv, "put");
  const env = {
    AUTH_CONFIG: kv,
    JWT_SECRET: SECRET,
    WORKER_ENV: "prod",
    AUTH_WORKER_ORIGIN: ISSUER,
    INTERNAL_SHARED_SECRET: "shared",
    ALC_RECORDER: { fetch: recorder },
    ...(me ? { ALC_MEASUREMENTS: { fetch: async () => me() } } : {}),
  } as unknown as Env;
  const headers: Record<string, string> = { Origin: ISSUER };
  if (claims) {
    const token = await signTestJwt(
      { sub: "user-1", email: "op@example.com", tenant_id: "tenant-1", env: "prod", ...claims },
      SECRET,
    );
    if (route.bearer) headers.Authorization = `Bearer ${token}`;
    else headers.Cookie = `logi_auth_token=${token}`;
  }
  const res = await worker.fetch(
    new Request(`${ISSUER}${route.path}`, {
      method: route.method,
      headers,
      ...(route.method === "POST" ? { body: "{}" } : {}),
    }),
    env,
  );
  return { res, touched: recorder.mock.calls.length + put.mock.calls.length + outsideFetch.mock.calls.length };
}

/** 判定で断られた応答か (handler の中の 400 / 403 などと区別する) */
async function isDenied(route: Guarded, res: Response): Promise<boolean> {
  const body = await res.text();
  return route.kind === "page"
    ? /運行管理者かシステム管理者だけが使えます|運行管理者かどうかを確かめられませんでした/.test(body)
    : /"error":"(manager_required|manager_check_unavailable|unauthorized)"/.test(body);
}

describe("端末の管理の口の数え上げ", () => {
  it("index.ts の /device の口は、判定が掛かる口か、別の守りがある口のどちらかに必ず載っている", () => {
    const index = readFileSync(join(SRC, "index.ts"), "utf8");
    const cases = [...index.matchAll(/case "(\/device(?:\/[^"]*)?)"/g)].map((m) => m[1]!);
    const patterns = [...index.matchAll(/\/\^\\\/device\\\/[^\n]*?\$\//g)].map((m) => m[0]);
    expect(patterns).toEqual([String.raw`/^\/device\/setup\/ota\/([^/]+)$/`]);
    const guarded = GUARDED.map((r) => r.path).filter((p) => p !== "/device/setup/ota/cmd-1");
    // GET と POST の両方にある path は 2 回ずつ数える
    expect(cases.sort()).toEqual([...guarded, ...EXEMPT].sort());
  });

  it("役割を見ない session の読み方 (cookieSession) を使うのは、開発者の判定を重ねる maker-certification だけ", () => {
    const dir = join(SRC, "handlers");
    const users = readdirSync(dir).filter((f) =>
      /(?<!function )\b(cookieSession|operatorSessionFromToken)\(/.test(readFileSync(join(dir, f), "utf8")),
    );
    // device-setup.ts は cookieSession の定義そのもの (中で operatorSessionFromToken を 1 回呼ぶ)
    expect(users).toEqual(["device-setup.ts", "maker-certification.ts"]);
    const setup = readFileSync(join(dir, "device-setup.ts"), "utf8");
    expect(setup.match(/\b(cookieSession|operatorSessionFromToken)\(/g)).toEqual([
      "cookieSession(",
      "operatorSessionFromToken(",
    ]);
  });
});

describe.each(GUARDED)("$method $path", (route) => {
  it.each<[string, Record<string, unknown>, Me | undefined]>([
    ["システム管理者", { role: "admin" }, undefined],
    ["運行管理者に結び付いた viewer", { role: "viewer" }, employee(["manager"])],
  ])("%s は通る", async (_name, claims, me) => {
    const { res } = await call(route, claims, me);
    expect(res.status).not.toBe(500);
    expect(await isDenied(route, res)).toBe(false);
  });

  it.each<[string, number, Record<string, unknown>, Me | undefined]>([
    ["乗務員だけの viewer", 403, { role: "viewer" }, employee(["driver"])],
    ["結び付け無し", 403, { role: "viewer" }, () => Response.json({ employee: null })],
    ["端末の JWT (aud)", 403, { role: "device-tenko-manager", aud: "device" }, employee(["admin"])],
    ["端末の JWT (role)", 403, { role: "device-kiosk" }, employee(["admin"])],
    ["/me が 5xx", 503, { role: "viewer" }, () => new Response("x", { status: 502 })],
    ["/me が 404", 503, { role: "viewer" }, () => new Response("x", { status: 404 })],
    ["/me の本文が壊れている", 503, { role: "viewer" }, () => new Response("{")],
    ["binding 無し", 503, { role: "viewer" }, undefined],
  ])("%s は %i で、何も読み書きしない", async (_name, status, claims, me) => {
    const { res, touched } = await call(route, claims, me);
    expect(res.status).toBe(status);
    expect(res.headers.getSetCookie()).toEqual([]);
    expect(await isDenied(route, res)).toBe(true);
    expect(touched).toBe(0);
  });

  it("未ログインの応答は変わらない", async () => {
    const { res, touched } = await call(route, null, employee(["admin"]));
    expect(res.status).toBe(route.anonymous);
    if (route.anonymous === 302) expect(res.headers.get("Location")).toContain(`${ISSUER}/login?redirect_uri=`);
    expect(touched).toBe(0);
  });
});
