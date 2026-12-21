import { describe, it, expect, vi, afterEach } from "vitest";
import { BrowserDeviceEntrypoint } from "../src/browser-device-entrypoint";
import * as lib from "../src/lib/browser-device";
import { DEVICE_ROLE_BROWSER, createDeviceCredential, mintDeviceJwt } from "../src/lib/device";
import { createMockKV } from "./helpers/mock-env";
import type { Env } from "../src/index";

function makeEnv(): Env {
  return { AUTH_CONFIG: createMockKV(), JWT_SECRET: "bd-entry-secret", WORKER_ENV: "staging" } as unknown as Env;
}
const rpc = (e: Env) => new BrowserDeviceEntrypoint({} as unknown as ExecutionContext, e);

afterEach(() => vi.restoreAllMocks());

describe("BrowserDeviceEntrypoint", () => {
  it("RPC で呼べるメソッドは verify だけ", () => {
    const own = Object.getOwnPropertyNames(BrowserDeviceEntrypoint.prototype).filter((n) => n !== "constructor");
    expect(own).toEqual(["verify"]);
  });

  it("有効な token は端末を返し、文字列以外は null", async () => {
    const env = makeEnv();
    const c = await createDeviceCredential(env, "t-1", "PC", Math.floor(Date.now() / 1000), DEVICE_ROLE_BROWSER);
    const token = await mintDeviceJwt(env, c.record, Math.floor(Date.now() / 1000));
    expect(await rpc(env).verify(token)).toMatchObject({ device_id: c.device_id, tenant_id: "t-1" });
    expect(await rpc(env).verify(5 as unknown as string)).toBeNull();
  });

  it("中で throw しても null", async () => {
    vi.spyOn(lib, "verifyBrowserDeviceToken").mockRejectedValueOnce(new Error("kv down"));
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await rpc(makeEnv()).verify("x")).toBeNull();
    vi.spyOn(lib, "verifyBrowserDeviceToken").mockRejectedValueOnce("str");
    expect(await rpc(makeEnv()).verify("x")).toBeNull();
  });
});
