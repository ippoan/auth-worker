/** POST /device/phone-support-token — 登録済みの携帯が、承認なしで「サポートを受ける」の鍵を取る */
import { describe, it, expect, vi } from "vitest";
import { handleDevicePhoneSupportToken } from "../../src/handlers/device-phone-support-token";
import { resolveAlcBinding } from "../../src/lib/alc-backend-route";
import { DEVICE_ROLE_PHONE_REMOTE, verifyDeviceJwt } from "../../src/lib/device";
import type { Env } from "../../src/index";

const TENANT = "11111111-1111-1111-1111-111111111111";
const PHONE = "22222222-2222-2222-2222-222222222222";
const PROOF = { tenant_id: TENANT, phone_id: PHONE, at: 1_800_000_000, mac: "bWFj" };

function setup(status = 204, over: Record<string, unknown> = {}) {
  const people = { fetch: vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status })) };
  const env = { JWT_SECRET: "phone-support-test-secret", WORKER_ENV: "staging", ALC_PEOPLE: people, ...over } as unknown as Env;
  return { people, env };
}
const post = (env: Env, body: unknown) =>
  handleDevicePhoneSupportToken(
    new Request("https://auth.test.example/device/phone-support-token", {
      method: "POST",
      body: typeof body === "string" ? body : JSON.stringify(body),
    }),
    env,
  );

describe("handleDevicePhoneSupportToken", () => {
  it("★ 登録が確かめられた携帯に、画面を見せるだけの 1 時間の鍵を、その会社の物として出す", async () => {
    const { people, env } = setup();
    const res = await post(env, { ...PROOF, role: "admin" });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = (await res.json()) as { access_token: string; expires_in: number };
    expect(body.expires_in).toBe(3600);
    expect(await verifyDeviceJwt(env, body.access_token)).toMatchObject({
      sub: `phone:${PHONE}`, tenant_id: TENANT, role: DEVICE_ROLE_PHONE_REMOTE,
    });
    const [url, init] = people.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-people/api/employee-phones/support");
    // 決めた 4 つだけを渡す
    expect(JSON.parse(init.body as string)).toEqual(PROOF);
  });

  it("★ 204 (か、持ち主の名前が入った 200) でなければ鍵を出さない", async () => {
    for (const [status, want] of [[200, 401], [400, 401], [403, 401], [500, 503], [503, 503]] as const) {
      const res = await post(setup(status).env, PROOF);
      expect(res.status, `${status}`).toBe(want);
      expect(await res.json()).not.toHaveProperty("access_token");
    }
  });

  it("形の違う要求は、聞きに行かずに 400", async () => {
    const { people, env } = setup();
    for (const bad of [
      "not json", null, {}, { ...PROOF, tenant_id: "x" }, { ...PROOF, phone_id: 1 }, { ...PROOF, phone_id: "x" },
      { ...PROOF, tenant_id: undefined }, { ...PROOF, at: "1800000000" }, { ...PROOF, at: 1.5 }, { ...PROOF, mac: 1 },
    ]) {
      expect((await post(env, bad)).status, JSON.stringify(bad)).toBe(400);
    }
    expect(people.fetch).not.toHaveBeenCalled();
  });

  it("設定が欠けていれば 503", async () => {
    expect((await post(setup(204, { ALC_PEOPLE: undefined }).env, PROOF)).status).toBe(503);
    expect((await post(setup(204, { JWT_SECRET: undefined }).env, PROOF)).status).toBe(503);
  });

  it("★ 確かめる口そのものは、どの proxy からも外へ出さない", () => {
    const { env } = setup();
    for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
      expect(resolveAlcBinding("/api/employee-phones/support", env, proxy, "POST"), proxy).toBeNull();
    }
  });
});
