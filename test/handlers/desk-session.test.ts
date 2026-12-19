import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMockEnv } from "../helpers/mock-env";

vi.mock("../../src/lib/alc-internal", () => ({ upsertGoogleUser: vi.fn(), upsertLineworksUser: vi.fn() }));
vi.mock("../../src/lib/acl", () => ({ checkOrgAccess: vi.fn(), checkAppTenant: vi.fn() }));

import { handleDeskSessionEnd, handleDeskSessionToken } from "../../src/handlers/desk-session";
import { checkAppTenant, checkOrgAccess } from "../../src/lib/acl";
import { upsertGoogleUser, upsertLineworksUser } from "../../src/lib/alc-internal";
import { issueDeskSession, listDeskSeats } from "../../src/lib/desk-session";
import { decodeJwtPayload } from "../../src/lib/jwt";
import type { Env } from "../../src/index";

const ORIGIN = "https://app1.test.example";
const USER = {
  id: "u1", tenant_id: "t1", email: "u@example.com", name: "U", role: "admin",
  google_sub: "g1", lineworks_id: null, line_user_id: null, slug: "s1",
};
const upsert = vi.mocked(upsertGoogleUser);

const post = (path: string, cookie?: string, origin: string | null = ORIGIN) =>
  new Request(`https://auth.test.example/desk-session/${path}`, {
    method: "POST",
    headers: { ...(cookie ? { Cookie: cookie } : {}), ...(origin ? { Origin: origin } : {}) },
  });

describe("desk-session", () => {
  let env: Env;
  let cookie: string;

  beforeEach(async () => {
    vi.spyOn(console, "log").mockImplementation(() => {});
    upsert.mockReset().mockResolvedValue(USER);
    vi.mocked(checkOrgAccess).mockReset().mockResolvedValue(true);
    vi.mocked(checkAppTenant).mockReset().mockReturnValue(true);
    env = createMockEnv();
    cookie = (await issueDeskSession(env, { google_sub: "g1", email: "u@example.com", name: "U", origin: ORIGIN })).split(";")[0]!;
  });

  it("JWT を取り直す。利用者は引き直し、共有 cookie は書かない", async () => {
    upsert.mockResolvedValue({ ...USER, permissions: ["leave.use"] });
    const res = await handleDeskSessionToken(post("token", cookie), env);
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBe("true");
    expect(res.headers.getSetCookie()).toEqual([]);
    const body = (await res.json()) as { access_token: string; expires_in: number; session_expires_at: number; seat_id: string };
    expect(await listDeskSeats(env, "t1")).toEqual([{ seat_id: body.seat_id, email: "u@example.com", provider: "google" }]);
    expect(decodeJwtPayload(body.access_token)).toMatchObject({
      sub: "u1", tenant_id: "t1", role: "admin", idp: "google", org_slug: "s1", perms: ["leave.use"],
    });
    expect(body.expires_in).toBe(3600);
    expect(body.session_expires_at).toBeGreaterThan(Date.now() / 1000);
    expect(upsert).toHaveBeenCalledWith(env, { google_sub: "g1", email: "u@example.com", name: "U" });
  });

  it("LINE WORKS で入ったログインは LINE WORKS の口で引き直す。idp は載せない", async () => {
    const id = { lineworks_id: "lw1", tenant_id: "t1", email: "u@example.com", name: "U" };
    const lw = (await issueDeskSession(env, { ...id, origin: ORIGIN })).split(";")[0]!;
    vi.mocked(upsertLineworksUser).mockResolvedValueOnce(USER);
    const res = await handleDeskSessionToken(post("token", lw), env);
    expect(res.status).toBe(200);
    expect(upsertLineworksUser).toHaveBeenCalledWith(env, id);
    expect(upsert).not.toHaveBeenCalled();
    expect(await listDeskSeats(env, "t1")).toMatchObject([{ email: "u@example.com", provider: "lineworks" }]);
    const body = (await res.json()) as { access_token: string };
    expect(decodeJwtPayload(body.access_token)).toMatchObject({ sub: "u1" });
    expect(decodeJwtPayload(body.access_token)).not.toHaveProperty("idp");
  });

  it("許可していない origin・Origin 無しは 403 で、CORS ヘッダも付けない", async () => {
    for (const origin of ["https://evil.example.com", null]) {
      for (const handler of [handleDeskSessionToken, handleDeskSessionEnd]) {
        const res = await handler(post("token", cookie, origin), env);
        expect(res.status).toBe(403);
        expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
      }
    }
    expect(upsert).not.toHaveBeenCalled();
  });

  it("cookie が無ければ 401", async () => {
    expect((await handleDeskSessionToken(post("token"), env)).status).toBe(401);
  });

  it("JWT の鍵が無ければ 503", async () => {
    expect((await handleDeskSessionToken(post("token", cookie), { ...env, JWT_SECRET: "" })).status).toBe(503);
  });

  it("利用者を引けない一時的な失敗は 502 で、ログインは残す", async () => {
    upsert.mockRejectedValueOnce(new Error("down"));
    expect((await handleDeskSessionToken(post("token", cookie), env)).status).toBe(502);
    expect((await handleDeskSessionToken(post("token", cookie), env)).status).toBe(200);
  });

  it.each([
    ["利用者が居ない", () => upsert.mockResolvedValueOnce(null)],
    ["組織の ACL", () => vi.mocked(checkOrgAccess).mockResolvedValueOnce(false)],
    ["アプリの ACL", () => vi.mocked(checkAppTenant).mockReturnValueOnce(false)],
  ])("%s で断ったら 401 で、記録と cookie を消す", async (_name, arrange) => {
    arrange();
    const res = await handleDeskSessionToken(post("token", cookie), env);
    expect(res.status).toBe(401);
    expect(res.headers.get("Set-Cookie")).toContain("logi_desk_session=; Path=/desk-session; Max-Age=0");
    expect((await handleDeskSessionToken(post("token", cookie), env)).status).toBe(401);
  });

  it("end で記録と cookie を消し、以後は取り直せない", async () => {
    const res = await handleDeskSessionEnd(post("end", cookie), env);
    expect(res.status).toBe(200);
    expect(res.headers.get("Set-Cookie")).toContain("Max-Age=0");
    expect((await handleDeskSessionToken(post("token", cookie), env)).status).toBe(401);
  });
});
