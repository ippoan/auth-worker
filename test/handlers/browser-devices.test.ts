import { describe, it, expect } from "vitest";
import { handleBrowserDevicesPage, handleBrowserDeviceRevoke } from "../../src/handlers/browser-devices";
import { handleDevicePairStart, handleDevicePairApprovePage } from "../../src/handlers/device-pair";
import { DEVICE_ROLE, DEVICE_ROLE_BROWSER, createDeviceCredential, getDeviceRecord } from "../../src/lib/device";
import { createMockKV } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";
import type { Env } from "../../src/index";

const SECRET = "browser-devices-test-secret";
const ISSUER = "https://auth.ippoan.org";
/** テスト固有のダミーの値 (本番の値ではない)。 */
const TENANT = "tenant-1";
const NOW = Math.floor(Date.now() / 1000);

function makeEnv(): Env {
  return { AUTH_CONFIG: createMockKV(), JWT_SECRET: SECRET, WORKER_ENV: "staging" } as unknown as Env;
}

async function cookie(claims: Record<string, unknown> = {}): Promise<Record<string, string>> {
  const t = await signTestJwt({ tenant_id: TENANT, email: "op@example.com", role: "admin", env: "staging", ...claims }, SECRET);
  return { Cookie: `logi_auth_token=${t}` };
}

function revokeReq(fields: Record<string, string> | string, headers: Record<string, string>): Request {
  let body: BodyInit;
  if (typeof fields === "string") body = fields;
  else {
    const f = new FormData();
    for (const [k, v] of Object.entries(fields)) f.append(k, v);
    body = f;
  }
  return new Request(`${ISSUER}/device/browsers/revoke`, { method: "POST", headers, body });
}

describe("POST /device/pair/start (role=device-browser)", () => {
  it("有効期限 5 分・label を整え・宛先が無ければ notified=false", async () => {
    const env = makeEnv();
    const res = await handleDevicePairStart(
      new Request(`${ISSUER}/device/pair/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.9" },
        body: JSON.stringify({ label: " 事務所PC\n仕事用 ", role: DEVICE_ROLE_BROWSER }),
      }),
      env,
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.expires_in).toBe(300);
    expect(body.notified).toBe(false);
    const kv = env.AUTH_CONFIG as unknown as { _data: Record<string, string> };
    expect(JSON.parse(kv._data[`devpair:dc:${body.device_code}`]!).label).toBe("事務所PC 仕事用");

    // 同じ IP の 2 回目は 429
    const again = await handleDevicePairStart(
      new Request(`${ISSUER}/device/pair/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.9" },
        body: JSON.stringify({ label: "x", role: DEVICE_ROLE_BROWSER }),
      }),
      env,
    );
    expect(again.status).toBe(429);
  });

  it("他の role の応答には notified が付かない", async () => {
    const res = await handleDevicePairStart(
      new Request(`${ISSUER}/device/pair/start`, { method: "POST", body: JSON.stringify({ label: "box" }) }),
      makeEnv(),
    );
    expect("notified" in ((await res.json()) as object)).toBe(false);
  });

  it("承認画面の説明がブラウザ向けになる", async () => {
    const env = makeEnv();
    const start = await handleDevicePairStart(
      new Request(`${ISSUER}/device/pair/start`, { method: "POST", body: JSON.stringify({ label: "PC", role: DEVICE_ROLE_BROWSER }) }),
      env,
    );
    const { user_code } = (await start.json()) as { user_code: string };
    const page = await handleDevicePairApprovePage(
      new Request(`${ISSUER}/device/pair/approve?user_code=${user_code}`, { headers: await cookie() }),
      env,
    );
    expect(await page.text()).toContain("社内画面 (PWA)");
  });
});

describe("GET /device/browsers", () => {
  it("未ログインは /login へ", async () => {
    const res = await handleBrowserDevicesPage(new Request(`${ISSUER}/device/browsers`), makeEnv());
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toContain("/login?redirect_uri=");
  });

  it("端末の権限では開けない", async () => {
    const res = await handleBrowserDevicesPage(
      new Request(`${ISSUER}/device/browsers`, { headers: await cookie({ role: "device-kiosk", aud: "device" }) }),
      makeEnv(),
    );
    expect(res.status).toBe(403);
  });

  it("空なら案内、ある場合は端末名と失効ボタン", async () => {
    const env = makeEnv();
    const empty = await handleBrowserDevicesPage(new Request(`${ISSUER}/device/browsers`, { headers: await cookie() }), env);
    expect(await empty.text()).toContain("まだありません");

    await createDeviceCredential(env, TENANT, "<事務所PC>", NOW, DEVICE_ROLE_BROWSER);
    const res = await handleBrowserDevicesPage(new Request(`${ISSUER}/device/browsers`, { headers: await cookie() }), env);
    const html = await res.text();
    expect(html).toContain("&lt;事務所PC&gt;");
    expect(html).toContain("/device/browsers/revoke");
  });
});

describe("POST /device/browsers/revoke", () => {
  it("自 tenant のブラウザ端末を失効して一覧へ戻る", async () => {
    const env = makeEnv();
    const c = await createDeviceCredential(env, TENANT, "PC", NOW, DEVICE_ROLE_BROWSER);
    const res = await handleBrowserDeviceRevoke(
      revokeReq({ device_id: c.device_id }, { ...(await cookie()), Origin: ISSUER }),
      env,
    );
    expect(res.status).toBe(303);
    expect((await getDeviceRecord(env, c.device_id))!.revoked).toBe(true);
    const list = await handleBrowserDevicesPage(new Request(`${ISSUER}/device/browsers`, { headers: await cookie() }), env);
    expect(await list.text()).toContain("失効済み");
  });

  it("他 tenant・別 role・不明は 404 (失効しない)", async () => {
    const env = makeEnv();
    const other = await createDeviceCredential(env, "tenant-2", "PC", NOW, DEVICE_ROLE_BROWSER);
    const box = await createDeviceCredential(env, TENANT, "box", NOW, DEVICE_ROLE);
    const h = { ...(await cookie()), Origin: ISSUER };
    for (const id of [other.device_id, box.device_id, "nope", ""]) {
      const res = await handleBrowserDeviceRevoke(revokeReq({ device_id: id }, h), env);
      expect(res.status).toBe(404);
    }
    expect(await handleBrowserDeviceRevoke(revokeReq({}, h), env).then((r) => r.status)).toBe(404);
    expect((await getDeviceRecord(env, other.device_id))!.revoked).toBe(false);
    expect((await getDeviceRecord(env, box.device_id))!.revoked).toBe(false);
  });

  it("未ログイン 401・権限なし 403・Origin 違い 403・dev token 403・本文不正 400", async () => {
    const env = makeEnv();
    expect((await handleBrowserDeviceRevoke(revokeReq({ device_id: "x" }, { Origin: ISSUER }), env)).status).toBe(401);
    expect(
      (await handleBrowserDeviceRevoke(
        revokeReq({ device_id: "x" }, { ...(await cookie({ role: "device-kiosk", aud: "device" })), Origin: ISSUER }),
        env,
      )).status,
    ).toBe(403);
    expect((await handleBrowserDeviceRevoke(revokeReq({ device_id: "x" }, { ...(await cookie()), Origin: "https://evil.example" }), env)).status).toBe(403);
    expect(
      (await handleBrowserDeviceRevoke(revokeReq({ device_id: "x" }, { ...(await cookie({ token_kind: "dev" })), Origin: ISSUER }), env)).status,
    ).toBe(403);
    expect(
      (await handleBrowserDeviceRevoke(
        revokeReq("not a form", { ...(await cookie()), Origin: ISSUER, "Content-Type": "multipart/form-data; boundary=x" }),
        env,
      )).status,
    ).toBe(400);
  });
});
