import { describe, it, expect, vi } from "vitest";
import { handleCfFlickrCamWorkerProxy } from "../../src/handlers/cf-flickr-cam-worker-proxy";
import { createMockEnv } from "../helpers/mock-env";

const PREFIX = "https://auth.test.example/cf-flickr-cam-worker-proxy";

function setup() {
  const fetch = vi.fn(async (_url: string, _init?: RequestInit) => new Response("page"));
  return { fetch, env: createMockEnv({ CF_FLICKR_CAM_WORKER: { fetch } as unknown as Fetcher }) };
}

describe("handleCfFlickrCamWorkerProxy", () => {
  // CF Access は `<prefix>/*` だけを守る。スラッシュ無しで中身を返すと Access を素通りする
  it.each(["GET", "POST"])("never forwards the bare prefix (%s), and redirects it under the Access path", async (method) => {
    const { env, fetch } = setup();
    const res = await handleCfFlickrCamWorkerProxy(new Request(`${PREFIX}?date=1`, { method }), env);
    expect(res.status).toBe(308);
    expect(res.headers.get("Location")).toBe(`${PREFIX}/?date=1`);
    expect(await res.text()).toBe("");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("forwards paths under the prefix", async () => {
    const { env, fetch } = setup();
    const res = await handleCfFlickrCamWorkerProxy(new Request(`${PREFIX}/images?date=1`), env);
    expect(await res.text()).toBe("page");
    expect(fetch.mock.calls[0]![0]).toBe("https://auth.test.example/images?date=1");
  });
});
