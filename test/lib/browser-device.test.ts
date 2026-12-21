import { describe, it, expect, vi, beforeEach } from "vitest";
vi.mock("../../src/lib/device-notify-send", async (orig) => {
  const real = await orig<typeof import("../../src/lib/device-notify-send")>();
  return { ...real, sendDeviceNotify: vi.fn() };
});

import {
  BROWSER_LABEL_MAX,
  browserPairingNotifyText,
  listBrowserDevices,
  notifyBrowserPairing,
  sanitizeBrowserLabel,
  takeBrowserPairingSlot,
  verifyBrowserDeviceToken,
} from "../../src/lib/browser-device";
import {
  DEVICE_ROLE,
  DEVICE_ROLE_BROWSER,
  createDeviceCredential,
  mintDeviceJwt,
  revokeDeviceCredential,
} from "../../src/lib/device";
import { sendDeviceNotify } from "../../src/lib/device-notify-send";
import { createMockKV } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";
import type { Env } from "../../src/index";

const SECRET = "browser-device-test-secret";
/** テスト固有のダミーの値 (本番の値ではない)。 */
const TENANT = "77777777-7777-7777-7777-777777777777";
const NOW = Math.floor(Date.now() / 1000);
const mockSend = vi.mocked(sendDeviceNotify);

function makeEnv(overrides: Record<string, unknown> = {}): Env {
  return { AUTH_CONFIG: createMockKV(), JWT_SECRET: SECRET, WORKER_ENV: "staging", ...overrides } as unknown as Env;
}

beforeEach(() => {
  mockSend.mockReset();
});

describe("sanitizeBrowserLabel", () => {
  it("制御文字と連続空白を 1 つの空白にし、前後を詰める", () => {
    expect(sanitizeBrowserLabel("  事務所PC\n\t仕事用  ")).toBe("事務所PC 仕事用");
  });
  it("空なら既定名", () => {
    expect(sanitizeBrowserLabel("\n ")).toBe("ブラウザ (名前なし)");
  });
  it("上限で切る", () => {
    expect(sanitizeBrowserLabel("あ".repeat(200))).toHaveLength(BROWSER_LABEL_MAX);
  });
});

describe("takeBrowserPairingSlot", () => {
  it("IP が無ければ抑えない", async () => {
    const env = makeEnv();
    expect(await takeBrowserPairingSlot(env, null)).toBe(true);
    expect(await takeBrowserPairingSlot(env, null)).toBe(true);
  });
  it("同じ IP の 2 回目は窓の間 false、別 IP は通る", async () => {
    const env = makeEnv();
    expect(await takeBrowserPairingSlot(env, "192.0.2.1")).toBe(true);
    expect(await takeBrowserPairingSlot(env, "192.0.2.1")).toBe(false);
    expect(await takeBrowserPairingSlot(env, "192.0.2.2")).toBe(true);
  });
});

describe("notifyBrowserPairing", () => {
  const URL_ = "https://auth.ippoan.org/device/pair/approve?user_code=ABCD-EFGH";

  it("本文に照合コード・端末名・URL・期限が入る", () => {
    const t = browserPairingNotifyText("ABCD-EFGH", "事務所PC", URL_);
    expect(t).toContain("ABCD-EFGH");
    expect(t).toContain("事務所PC");
    expect(t).toContain(URL_);
    expect(t).toContain("5 分");
  });

  it("宛先が無ければ送らず false", async () => {
    expect(await notifyBrowserPairing(makeEnv(), "ABCD-EFGH", "x", URL_)).toBe(false);
    expect(mockSend).not.toHaveBeenCalled();
  });

  it("宛先 device-browser へ送り、上流の ok を返す", async () => {
    const env = makeEnv();
    await env.AUTH_CONFIG.put("device-notify-targets", JSON.stringify({ [DEVICE_ROLE_BROWSER]: "rcpt-1" }));
    mockSend.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    expect(await notifyBrowserPairing(env, "ABCD-EFGH", "x", URL_)).toBe(true);
    expect(mockSend.mock.calls[0]![1]).toBe("rcpt-1");
    mockSend.mockResolvedValueOnce(new Response("{}", { status: 502 }));
    expect(await notifyBrowserPairing(env, "ABCD-EFGH", "x", URL_)).toBe(false);
  });

  it("送信が throw しても false (pairing は止めない)", async () => {
    const env = makeEnv();
    await env.AUTH_CONFIG.put("device-notify-targets", JSON.stringify({ [DEVICE_ROLE_BROWSER]: "rcpt-1" }));
    mockSend.mockRejectedValueOnce(new Error("boom"));
    expect(await notifyBrowserPairing(env, "A", "x", URL_)).toBe(false);
    mockSend.mockRejectedValueOnce("not-an-error");
    expect(await notifyBrowserPairing(env, "A", "x", URL_)).toBe(false);
  });
});

describe("verifyBrowserDeviceToken / listBrowserDevices", () => {
  async function issue(env: Env, role = DEVICE_ROLE_BROWSER) {
    const cred = await createDeviceCredential(env, TENANT, "事務所PC / 仕事用", NOW, role);
    const token = await mintDeviceJwt(env, cred.record, NOW);
    return { cred, token };
  }

  it("有効な端末なら device_id・tenant・label を返す", async () => {
    const env = makeEnv();
    const { cred, token } = await issue(env);
    expect(await verifyBrowserDeviceToken(env, token)).toEqual({
      device_id: cred.device_id,
      tenant_id: TENANT,
      label: "事務所PC / 仕事用",
    });
  });

  it("失効したらその場で null (JWT の残り時間を待たない)", async () => {
    const env = makeEnv();
    const { cred, token } = await issue(env);
    await revokeDeviceCredential(env, cred.device_id);
    expect(await verifyBrowserDeviceToken(env, token)).toBeNull();
  });

  it("別 role の device JWT は null", async () => {
    const env = makeEnv();
    const { token } = await issue(env, DEVICE_ROLE);
    expect(await verifyBrowserDeviceToken(env, token)).toBeNull();
  });

  it("空・壊れた token・secret 無しは null", async () => {
    const env = makeEnv();
    expect(await verifyBrowserDeviceToken(env, "")).toBeNull();
    expect(await verifyBrowserDeviceToken(env, "a.b.c")).toBeNull();
    const { token } = await issue(env);
    expect(await verifyBrowserDeviceToken(makeEnv({ JWT_SECRET: "", AUTH_CONFIG: env.AUTH_CONFIG }), token)).toBeNull();
  });

  it("aud が違う・sub が無い・record が無い token は null", async () => {
    const env = makeEnv();
    const base = { role: DEVICE_ROLE_BROWSER, env: "staging", exp: NOW + 600 };
    expect(await verifyBrowserDeviceToken(env, await signTestJwt({ ...base, aud: "hub", sub: "x" }, SECRET))).toBeNull();
    expect(await verifyBrowserDeviceToken(env, await signTestJwt({ ...base, aud: "device" }, SECRET))).toBeNull();
    expect(await verifyBrowserDeviceToken(env, await signTestJwt({ ...base, aud: "device", sub: "nope" }, SECRET))).toBeNull();
  });

  it("record の role が違えば null (role claim だけを信じない)", async () => {
    const env = makeEnv();
    const { cred } = await issue(env, DEVICE_ROLE);
    const forged = await signTestJwt(
      { role: DEVICE_ROLE_BROWSER, aud: "device", sub: cred.device_id, env: "staging", exp: NOW + 600 },
      SECRET,
    );
    expect(await verifyBrowserDeviceToken(env, forged)).toBeNull();
  });

  it("一覧はブラウザ端末だけ・失効済みも含む", async () => {
    const env = makeEnv();
    const a = await issue(env);
    await issue(env, DEVICE_ROLE);
    await revokeDeviceCredential(env, a.cred.device_id);
    const list = await listBrowserDevices(env, TENANT);
    expect(list.map((r) => [r.device_id, r.revoked])).toEqual([[a.cred.device_id, true]]);
  });
});
