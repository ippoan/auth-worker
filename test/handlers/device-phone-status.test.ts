/** POST /device/phone-status — 登録済みの携帯の状態を alc-people-worker へ渡す */
import { describe, it, expect, vi } from "vitest";
import { handleDevicePhoneStatus } from "../../src/handlers/device-phone-status";
import type { Env } from "../../src/index";

function setup(status = 204) {
  const people = { fetch: vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status })) };
  return { people, env: { ALC_PEOPLE: people } as unknown as Env };
}
const post = (env: Env, body = "{}") =>
  handleDevicePhoneStatus(new Request("https://auth.test.example/device/phone-status", { method: "POST", body }), env);

describe("handleDevicePhoneStatus", () => {
  it("★ 本文をそのまま渡し、保存できたら 204", async () => {
    const { people, env } = setup();
    const res = await post(env, '{"at":1}');
    expect(res.status).toBe(204);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const [url, init] = people.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-people/api/employee-phones/status");
    expect(init.body).toBe('{"at":1}');
  });

  it("★ 登録の無い携帯は 401。知らない応答は成功にしない", async () => {
    for (const [people, want] of [[400, 400], [403, 401], [404, 503], [500, 503], [200, 503]] as const) {
      expect((await post(setup(people).env)).status, `${people}`).toBe(want);
    }
  });

  it("大きすぎる本文は渡さない。設定が欠けていれば 503", async () => {
    const { people, env } = setup();
    expect((await post(env, "x".repeat(2049))).status).toBe(400);
    expect(people.fetch).not.toHaveBeenCalled();
    expect((await post({} as Env)).status).toBe(503);
  });
});
