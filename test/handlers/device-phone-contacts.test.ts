/** POST /device/phone-contacts — 登録済みの携帯にだけ、会社の連絡先を返す */
import { describe, it, expect, vi } from "vitest";
import { handleDevicePhoneContacts } from "../../src/handlers/device-phone-contacts";
import { resolveAlcBinding } from "../../src/lib/alc-backend-route";
import type { Env } from "../../src/index";

const TENANT = "11111111-1111-1111-1111-111111111111";
const PROOF = { tenant_id: TENANT, phone_id: "22222222-2222-2222-2222-222222222222", at: 1_800_000_000, mac: "bWFj" };
const CONTACTS = [{ name: "甲 太郎", login_id: "a@example.com", phones: ["09000000001"] }];

function setup(people = 204, lineworks = 200, owner: string | null = null) {
  const lw = { fetch: vi.fn(async (_url: string, _init: RequestInit) => new Response(JSON.stringify(CONTACTS), { status: lineworks })) };
  const env = {
    ALC_PEOPLE: { fetch: vi.fn(async () => new Response(owner, { status: people })) },
    ALC_LINEWORKS: lw,
  } as unknown as Env;
  return { lw, env };
}
const post = (env: Env, body: unknown = PROOF) =>
  handleDevicePhoneContacts(new Request("https://auth.test.example/device/phone-contacts", { method: "POST", body: JSON.stringify(body) }), env);

describe("handleDevicePhoneContacts", () => {
  it("★ 登録が確かめられた携帯に、その会社の連絡先を返す。キャッシュさせない", async () => {
    const { lw, env } = setup();
    const res = await post(env);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ contacts: CONTACTS });
    expect(lw.fetch.mock.calls).toEqual([[
      "https://alc-lineworks/api/internal/lineworks/contacts", { headers: { "X-Tenant-ID": TENANT } },
    ]]);
  });

  it("持ち主の名前が返れば、連絡先に添える。★ 名前の無い 200 は通さない", async () => {
    const get = (owner: string) => post(setup(200, 200, owner).env);
    expect(await (await get(JSON.stringify({ name: "乙 花子" }))).json()).toEqual({ owner: { name: "乙 花子" }, contacts: CONTACTS });
    for (const owner of ["{}", "x", '{"name":1}']) expect((await get(owner)).status, owner).toBe(401);
  });

  it("★ 登録の無い携帯・形の違う要求では、連絡先を引きもしない", async () => {
    for (const [people, body, want] of [[403, PROOF, 401], [500, PROOF, 503], [204, {}, 400]] as const) {
      const { lw, env } = setup(people);
      const res = await post(env, body);
      expect(res.status).toBe(want);
      expect(await res.json()).not.toHaveProperty("contacts");
      expect(lw.fetch).not.toHaveBeenCalled();
    }
  });

  it("LINE WORKS から引けなければ 502、設定が欠けていれば 503", async () => {
    const res = await post(setup(204, 403).env);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: "contacts_unavailable" });
    expect((await post({ ...setup().env, ALC_LINEWORKS: undefined } as Env)).status).toBe(503);
    expect((await post({ ...setup().env, ALC_PEOPLE: undefined } as Env)).status).toBe(503);
  });

  it("★ 番号を返す口そのものは、どの proxy からも外へ出さない", () => {
    const { env } = setup();
    for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
      expect(resolveAlcBinding("/api/internal/lineworks/contacts", env, proxy, "GET"), proxy).toBeNull();
    }
  });
});
