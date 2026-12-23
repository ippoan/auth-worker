/** POST /device/phone-share-token — 機体の JWT を「スマホの画面を共有」の一時鍵に引き換える */
import { describe, it, expect } from "vitest";
import { handleDevicePhoneShareToken, PHONE_SHARE_TOKEN_TTL_SECONDS } from "../../src/handlers/device-phone-share-token";
import { handleDeviceDataProxy } from "../../src/handlers/device-data-proxy";
import {
  createDeviceCredential,
  revokeDeviceCredential,
  mintDeviceJwt,
  verifyDeviceJwt,
  DEVICE_ROLE_BP_STATION,
  DEVICE_ROLE_CAM_HOST,
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_PHONE_SHARE,
  DEVICE_ROLE_TENKO_MANAGER,
} from "../../src/lib/device";
import { createMockKV } from "../helpers/mock-env";
import type { Env } from "../../src/index";

const TENANT = "11111111-1111-1111-1111-111111111111";
const FP = "deadbeefdeadbeef";
const PHONE = "/api/company-phones";
const EVENTS = `${PHONE}/33333333-3333-3333-3333-333333333333/events`;
const now = () => Math.floor(Date.now() / 1000);

function makeEnv(key: Record<string, unknown> | null = { tenant_id: TENANT }, over: Record<string, unknown> = {}): Env {
  return {
    AUTH_CONFIG: createMockKV(key ? { [`alarmkey:${FP}`]: JSON.stringify(key) } : {}),
    JWT_SECRET: "phone-share-test-secret",
    WORKER_ENV: "staging",
    ...over,
  } as unknown as Env;
}

const mint = (env: Env, role: string, sub = `alarm:${FP}`, devDevice?: boolean) =>
  mintDeviceJwt(env, { device_id: sub, tenant_id: TENANT, role }, now(), 60, { devDevice });

const exchange = (env: Env, token?: string) =>
  handleDevicePhoneShareToken(
    new Request("https://auth.test.example/device/phone-share-token", {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }),
    env,
  );

describe("handleDevicePhoneShareToken", () => {
  it("★ 機体の鍵を 1 時間の一時鍵に引き換える。端末の ID とテナント・開発用の印は引き継ぐ", async () => {
    const env = makeEnv();
    for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
      const res = await exchange(env, await mint(env, role, undefined, true));
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      const body = (await res.json()) as { access_token: string; expires_in: number };
      expect(body.expires_in).toBe(PHONE_SHARE_TOKEN_TTL_SECONDS);
      const claims = await verifyDeviceJwt(env, body.access_token);
      expect(claims).toMatchObject({ sub: `alarm:${FP}`, tenant_id: TENANT, role: DEVICE_ROLE_PHONE_SHARE, dev_device: true });
      expect(claims!.exp - claims!.iat).toBe(PHONE_SHARE_TOKEN_TTL_SECONDS);
    }
  });

  it("★ 一時鍵・ほかの種類の鍵からは作れない", async () => {
    const env = makeEnv();
    for (const role of [DEVICE_ROLE_PHONE_SHARE, DEVICE_ROLE_CAM_HOST, DEVICE_ROLE_HUB]) {
      expect((await exchange(env, await mint(env, role))).status).toBe(403);
    }
    expect((await exchange(env)).status).toBe(401);
    expect((await exchange(env, "x.y.z")).status).toBe(401);
  });

  it("★ 失効した・別テナントに移った・登録の無い鍵では、JWT が期限内でも出さない", async () => {
    for (const key of [{ tenant_id: TENANT, revoked_at: 1 }, { tenant_id: "other" }, null]) {
      const env = makeEnv(key);
      expect((await exchange(env, await mint(env, DEVICE_ROLE_KIOSK))).status).toBe(403);
    }
  });

  it("端末登録の鍵でも引き換えられ、取り消すと出さない", async () => {
    const env = makeEnv(null);
    const { record } = await createDeviceCredential(env, TENANT, "kiosk", now(), DEVICE_ROLE_KIOSK);
    const token = await mint(env, DEVICE_ROLE_KIOSK, record.device_id);
    expect((await exchange(env, token)).status).toBe(200);
    await revokeDeviceCredential(env, record.device_id);
    expect((await exchange(env, token)).status).toBe(403);
  });

  it("設定が無ければ 503", async () => {
    const env = makeEnv();
    const token = await mint(env, DEVICE_ROLE_KIOSK);
    expect((await exchange(makeEnv(null, { JWT_SECRET: undefined }), token)).status).toBe(503);
    expect((await exchange(makeEnv(null, { AUTH_CONFIG: undefined }), token)).status).toBe(503);
  });

  it("★ 一時鍵で通るのは、つないだ携帯 1 台の 3 口だけ", async () => {
    const env = makeEnv();
    const token = await mint(env, DEVICE_ROLE_PHONE_SHARE);
    const status = async (method: string, path: string) =>
      (await handleDeviceDataProxy(
        new Request(`https://auth.test.example/device-data-proxy${path}`, {
          method,
          headers: { Authorization: `Bearer ${token}` },
          body: method === "GET" ? undefined : "{}",
        }),
        env,
      )).status;
    // binding の無い env なので、許可表を通ると 404 (転送先なし)、通らなければ 403
    for (const [m, p] of [["POST", PHONE], ["GET", EVENTS], ["POST", EVENTS]]) expect(await status(m!, p!), `${m} ${p}`).toBe(404);
    for (const [m, p] of [["GET", PHONE], ["DELETE", EVENTS], ["GET", "/api/employees"], ["POST", "/api/measurements"], ["GET", "/api/device/printer"]]) {
      expect(await status(m!, p!), `${m} ${p}`).toBe(403);
    }
  });
});
