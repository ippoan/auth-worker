import { describe, expect, it } from "vitest";
import { createMockEnv } from "../helpers/mock-env";
import { deleteDeskSession, deskSessionExpiresAt, issueDeskSession, readDeskSession } from "../../src/lib/desk-session";

const sec = (iso: string) => Date.parse(iso) / 1000;
const ORIGIN = "https://app1.test.example";
const USER = { google_sub: "g1", email: "u@example.com", name: "U", origin: ORIGIN };

describe("deskSessionExpiresAt", () => {
  it.each([
    ["朝", "2026-12-19T08:00:00+09:00", "2026-12-20T04:00:00+09:00"],
    ["23 時", "2026-12-19T23:00:00+09:00", "2026-12-20T04:00:00+09:00"],
    ["0 時すぎ", "2026-12-20T00:30:00+09:00", "2026-12-20T04:00:00+09:00"],
    ["残り 1 時間ちょうど", "2026-12-20T03:00:00+09:00", "2026-12-20T04:00:00+09:00"],
    ["残り 1 時間未満は次の日まで", "2026-12-20T03:00:01+09:00", "2026-12-21T04:00:00+09:00"],
    ["4 時ちょうど", "2026-12-20T04:00:00+09:00", "2026-12-21T04:00:00+09:00"],
  ])("%s", (_name, now, end) => {
    expect(deskSessionExpiresAt(sec(now))).toBe(sec(end));
  });
});

describe("置き場", () => {
  const now = sec("2026-12-19T08:00:00+09:00");
  const request = (cookie: string | null, origin: string | null = ORIGIN) =>
    new Request("https://auth.test.example/desk-session/token", {
      method: "POST",
      headers: { ...(cookie ? { Cookie: cookie } : {}), ...(origin ? { Origin: origin } : {}) },
    });

  it("発行した cookie で読め、KV には乱数そのものを置かない。cookie と KV の期限は同じ", async () => {
    const env = createMockEnv();
    const setCookie = await issueDeskSession(env, USER, now);
    expect(setCookie).toMatch(/Max-Age=72000; Secure; HttpOnly; SameSite=Lax$/);
    const raw = setCookie.match(/=([0-9a-f]{64});/)![1]!;
    const kv = env.AUTH_CONFIG as unknown as { _data: Record<string, string>; _ttls: Record<string, number> };
    expect(JSON.stringify(kv._data)).not.toContain(raw);
    expect(Object.values(kv._ttls)).toEqual([72000]);

    const cookie = `other=1; logi_desk_session=${raw}`;
    const got = await readDeskSession(env, request(cookie), now + 10);
    expect(got).toEqual({ ...USER, expires_at: now + 72000 });
    // 期限が来たら (KV に残っていても) 読めない
    expect(await readDeskSession(env, request(cookie), now + 72000)).toBeNull();
    // 別の origin・Origin 無しには渡さない
    expect(await readDeskSession(env, request(cookie, "https://app2.test.example"), now)).toBeNull();
    expect(await readDeskSession(env, request(cookie, null), now)).toBeNull();
    // 本番と staging は KV が同じでも混ざらない
    expect(await readDeskSession({ ...env, WORKER_ENV: "staging" }, request(cookie), now)).toBeNull();
    // 消したら読めない
    await deleteDeskSession(env, request(cookie));
    expect(await readDeskSession(env, request(cookie), now)).toBeNull();
  });

  it("cookie が無い・形が違うときは null (消すほうは何もしない)", async () => {
    const env = createMockEnv({ WORKER_ENV: "" });
    expect(await readDeskSession(env, request(null))).toBeNull();
    expect(await readDeskSession(env, request("logi_desk_session=short"))).toBeNull();
    expect(await readDeskSession(env, request(`logi_desk_session=${"a".repeat(64)}`))).toBeNull();
    await deleteDeskSession(env, request(null));
  });
});
