/**
 * 「スマホでログイン」(`keep=bt_phone`、Refs ippoan/alc-app#1228) を worker の入口から通す。
 * 相手 (LINE WORKS・Google・alc-auth-worker) と ACL だけを mock し、state の署名・cookie・KV は実物を使う。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMockEnv, type MockKV } from "../helpers/mock-env";

vi.mock("../../src/lib/alc-internal", async (original) => ({
  ...(await original<typeof import("../../src/lib/alc-internal")>()),
  resolveSsoConfig: vi.fn(),
  upsertGoogleUser: vi.fn(),
  upsertLineworksUser: vi.fn(),
  saveRefreshToken: vi.fn(),
}));
vi.mock("../../src/lib/lineworks-oauth", async (original) => ({
  ...(await original<typeof import("../../src/lib/lineworks-oauth")>()),
  exchangeCode: vi.fn(async () => ({ access_token: "lw-access" })),
  fetchUserProfile: vi.fn(async () => ({ userId: "lw1", email: "u@example.com" })),
  displayName: vi.fn(() => "U"),
  emailOrId: vi.fn(() => "u@example.com"),
}));
vi.mock("../../src/lib/lineworks-crypto", () => ({ decryptBotSecret: vi.fn(async () => "client-secret") }));
vi.mock("../../src/lib/acl", () => ({ checkOrgAccess: vi.fn(), checkAppTenant: vi.fn() }));

import worker, { type Env } from "../../src/index";
import { checkAppTenant, checkOrgAccess } from "../../src/lib/acl";
import { resolveSsoConfig, upsertGoogleUser, upsertLineworksUser } from "../../src/lib/alc-internal";
import { listDeskSeats } from "../../src/lib/desk-session";
import { decodeJwtPayload } from "../../src/lib/jwt";
import { generateOAuthState } from "../../src/lib/security";

const AUTH = "https://auth.test.example";
const ORIGIN = "https://app1.test.example";
/** 許可リストには在るが、ログインの戻り先ではない origin */
const OTHER_ALLOWED = "https://app2.test.example";
const DAYS_90 = 90 * 86400;
const USER = {
  id: "u1", tenant_id: "t1", email: "u@example.com", name: "U", role: "admin",
  google_sub: null, lineworks_id: "lw1", line_user_id: null, slug: "s1",
};
const upsert = vi.mocked(upsertLineworksUser);

let env: Env;
let kv: MockKV;
let logs: string[];

const call = (req: Request) =>
  worker.fetch(req, env);
const post = (path: string, cookie?: string, origin: string | null = ORIGIN) =>
  call(new Request(`${AUTH}${path}`, {
    method: "POST",
    headers: { ...(cookie ? { Cookie: cookie } : {}), ...(origin ? { Origin: origin } : {}) },
  }));
const stateOf = (res: Response) => new URL(res.headers.get("Location")!).searchParams.get("state")!;
const keepOf = (state: string) =>
  (JSON.parse(atob(state.split(".")[0]!.replace(/-/g, "+").replace(/_/g, "/"))) as { keep?: string }).keep;
const records = (prefix: string) => Object.keys(kv._data).filter((k) => k.startsWith(prefix));

/** LINE WORKS でログインして、配られた Set-Cookie を返す */
async function login(keep: string): Promise<string[]> {
  const to = await call(new Request(
    `${AUTH}/oauth/lineworks/redirect?redirect_uri=${ORIGIN}/page&address=ohishi&keep=${keep}`,
  ));
  const back = await call(new Request(
    `${AUTH}/oauth/lineworks/callback?code=c&state=${encodeURIComponent(stateOf(to))}`,
  ));
  expect(back.status).toBe(302);
  return back.headers.getSetCookie();
}
const btCookie = async () => (await login("bt_phone"))[1]!.split(";")[0]!;

beforeEach(() => {
  logs = [];
  vi.spyOn(console, "log").mockImplementation((...a) => void logs.push(a.join(" ")));
  upsert.mockReset().mockResolvedValue(USER);
  vi.mocked(checkOrgAccess).mockReset().mockResolvedValue(true);
  vi.mocked(checkAppTenant).mockReset().mockReturnValue(true);
  vi.mocked(resolveSsoConfig).mockResolvedValue({
    tenant_id: "t1", client_id: "client", client_secret_encrypted: "enc", external_org_id: "org1", woff_id: null,
  });
  env = createMockEnv();
  kv = env.AUTH_CONFIG as unknown as MockKV;
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("ログインの入口", () => {
  it("LINE WORKS のログインで、90 日の記憶 cookie を足す。KV には乱数を置かない", async () => {
    const before = Math.floor(Date.now() / 1000);
    const cookies = await login("bt_phone");
    expect(cookies).toHaveLength(2);
    expect(cookies[0]).toContain("logi_auth_token=");
    // host-only (Domain 無し)・HttpOnly・Path=/bt-login
    expect(cookies[1]).toMatch(
      /^logi_bt_session=[0-9a-f]{64}; Path=\/bt-login; Max-Age=7776000; Secure; HttpOnly; SameSite=Lax$/,
    );
    const [key, ...rest] = records("bt_session:");
    expect(rest).toEqual([]);
    expect(records("desk_session:")).toEqual([]);
    expect(key).toMatch(new RegExp(`^bt_session:${env.WORKER_ENV || "prod"}:[0-9a-f]{64}$`));
    expect(kv._ttls[key!]).toBe(DAYS_90);
    const record = JSON.parse(kv._data[key!]!) as { expires_at: number };
    expect(record).toEqual({
      lineworks_id: "lw1", tenant_id: "t1", email: "u@example.com", name: "U", origin: ORIGIN,
      expires_at: expect.any(Number),
    });
    expect(record.expires_at).toBeGreaterThanOrEqual(before + DAYS_90);
    const raw = cookies[1]!.slice("logi_bt_session=".length).split(";")[0]!;
    expect(JSON.stringify(kv._data)).not.toContain(raw);
  });

  it("知らない keep は無視し、cookie を足さない", async () => {
    expect(await login("other")).toHaveLength(1);
    expect(records("bt_session:")).toEqual([]);
  });

  it("Google の入口は bt_phone を無視する (redirect も callback も)", async () => {
    const res = await call(new Request(
      `${AUTH}/oauth/google/redirect?redirect_uri=${ORIGIN}/page&keep=bt_phone`,
    ));
    expect(res.status).toBe(302);
    expect(keepOf(stateOf(res))).toBeUndefined();

    // 署名の通った state に keep=bt_phone が載っていても、callback は cookie を足さない
    const idToken = `h.${btoa(JSON.stringify({ sub: "g1", email: "u@example.com", email_verified: true }))}.s`;
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ id_token: idToken })));
    vi.mocked(upsertGoogleUser).mockResolvedValue({ ...USER, google_sub: "g1" });
    const state = await generateOAuthState(`${ORIGIN}/page`, env.OAUTH_STATE_SECRET, { keep: "bt_phone" });
    const back = await call(new Request(
      `${AUTH}/oauth/google/callback?code=c&state=${encodeURIComponent(state)}`,
    ));
    expect(back.status).toBe(302);
    expect(back.headers.getSetCookie().join()).toContain("logi_auth_token=");
    expect(back.headers.getSetCookie().join()).not.toContain("logi_bt_session");
    expect(records("bt_session:")).toEqual([]);
  });
});

describe("POST /bt-login/token", () => {
  it("600 秒の JWT を渡す。利用者は引き直し、共有 cookie は書かず、席の一覧にも載せない", async () => {
    const cookie = await btCookie();
    upsert.mockClear();
    const res = await post("/bt-login/token", cookie);
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBe("true");
    expect(res.headers.getSetCookie()).toEqual([]);
    const body = (await res.json()) as { access_token: string; expires_in: number; session_expires_at: number };
    expect(Object.keys(body).sort()).toEqual(["access_token", "expires_in", "session_expires_at"]);
    expect(body.expires_in).toBe(600);
    const jwt = decodeJwtPayload(body.access_token) as unknown as Record<string, number | string>;
    expect(jwt).toMatchObject({ sub: "u1", tenant_id: "t1", role: "admin", idp: "lineworks", org_slug: "s1" });
    expect(Number(jwt.exp) - Number(jwt.iat)).toBe(600);
    expect(upsert).toHaveBeenCalledWith(env, {
      tenant_id: "t1", lineworks_id: "lw1", email: "u@example.com", name: "U",
    });
    expect(await listDeskSeats(env, "t1")).toEqual([]);
  });

  it("使っても延びず、ログインから 90 日で 401", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-21T00:00:00Z") });
    const start = Date.now();
    const cookie = await btCookie();
    vi.setSystemTime(start + (DAYS_90 - 1) * 1000);
    const res = await post("/bt-login/token", cookie);
    expect(res.status).toBe(200);
    expect(((await res.json()) as { session_expires_at: number }).session_expires_at).toBe(start / 1000 + DAYS_90);
    // KV の mock は期限で消さないので、記録の expires_at で断っている
    vi.setSystemTime(start + DAYS_90 * 1000);
    expect((await post("/bt-login/token", cookie)).status).toBe(401);
  });

  it("許可していない origin・Origin 無しは 403 で、CORS ヘッダも付けない", async () => {
    const cookie = await btCookie();
    for (const path of ["/bt-login/token", "/bt-login/end"]) {
      for (const origin of ["https://evil.example.com", null]) {
        const res = await post(path, cookie, origin);
        expect(res.status).toBe(403);
        expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
      }
    }
    // 断った end では消えていない
    expect((await post("/bt-login/token", cookie)).status).toBe(200);
  });

  it("許可リストに在っても、記録と違う origin には渡さない", async () => {
    const cookie = await btCookie();
    expect((await post("/bt-login/token", cookie, OTHER_ALLOWED)).status).toBe(401);
    expect((await post("/bt-login/token", cookie)).status).toBe(200);
  });

  it("cookie が無ければ 401", async () => {
    expect((await post("/bt-login/token")).status).toBe(401);
  });

  it("利用者を引けない一時的な失敗は 502 で、記録を残す", async () => {
    const cookie = await btCookie();
    upsert.mockRejectedValueOnce(new Error("down"));
    const res = await post("/bt-login/token", cookie);
    expect(res.status).toBe(502);
    expect(res.headers.getSetCookie()).toEqual([]);
    expect((await post("/bt-login/token", cookie)).status).toBe(200);
  });

  it.each([
    ["組織の ACL", () => vi.mocked(checkOrgAccess).mockResolvedValueOnce(false)],
    ["アプリの ACL", () => vi.mocked(checkAppTenant).mockReturnValueOnce(false)],
  ])("%s で断ったら 401 で、記録と cookie を消す", async (_name, arrange) => {
    const cookie = await btCookie();
    arrange();
    const res = await post("/bt-login/token", cookie);
    expect(res.status).toBe(401);
    expect(res.headers.get("Set-Cookie")).toContain("logi_bt_session=; Path=/bt-login; Max-Age=0");
    expect(records("bt_session:")).toEqual([]);
    expect((await post("/bt-login/token", cookie)).status).toBe(401);
  });
});

it("POST /bt-login/end で記録と cookie を消し、以後は 401", async () => {
  const cookie = await btCookie();
  const res = await post("/bt-login/end", cookie);
  expect(res.status).toBe(200);
  expect(res.headers.get("Set-Cookie")).toContain("logi_bt_session=; Path=/bt-login; Max-Age=0");
  expect(records("bt_session:")).toEqual([]);
  expect((await post("/bt-login/token", cookie)).status).toBe(401);
});

it("点呼受付の cookie では /bt-login/token を通れず、逆も通れない (乱数を相手の cookie の名前に付け替えても)", async () => {
  const desk = (await login("tenko_desk"))[1]!.split(";")[0]!;
  const bt = await btCookie();
  expect(desk).toMatch(/^logi_desk_session=/);
  const deskAsBt = desk.replace("logi_desk_session", "logi_bt_session");
  const btAsDesk = bt.replace("logi_bt_session", "logi_desk_session");
  for (const cookie of [desk, deskAsBt]) expect((await post("/bt-login/token", cookie)).status).toBe(401);
  for (const cookie of [bt, btAsDesk]) expect((await post("/desk-session/token", cookie)).status).toBe(401);
  // 片方を終えても、もう片方は残る
  await post("/bt-login/end", `${desk}; ${bt}`);
  expect((await post("/bt-login/token", bt)).status).toBe(401);
  expect((await post("/desk-session/token", desk)).status).toBe(200);
});

it("cookie の乱数・メールを log に出さない", async () => {
  const cookie = await btCookie();
  await post("/bt-login/token", cookie);
  upsert.mockRejectedValueOnce(new Error("down"));
  await post("/bt-login/token", cookie);
  vi.mocked(checkOrgAccess).mockResolvedValueOnce(false);
  await post("/bt-login/token", cookie);
  const all = logs.join("\n");
  for (const event of ["bt_session_token", "bt_session_failure", "bt_session_denied"]) expect(all).toContain(event);
  expect(all).not.toContain(cookie.split("=")[1]!);
  expect(all).not.toContain("u@example.com");
});
