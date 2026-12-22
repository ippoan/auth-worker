import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMockEnv, createMockKV } from "./helpers/mock-env";
import type { Env } from "../src/index";
import { TimecardPdfWatchEntrypoint } from "../src/timecard-pdf-watch-entrypoint";

/** テスト固有のダミー UUID (本番の値ではない)。 */
const RECIPIENT = "66666666-6666-6666-6666-666666666666";
const OTHER = "77777777-7777-7777-7777-777777777777";

function setup(targets: Record<string, string>, res = new Response("{}", { status: 200 })) {
  const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => res);
  const env: Env = createMockEnv({
    ALC_LINEWORKS: { fetch: fetchMock } as unknown as Fetcher,
    AUTH_CONFIG: createMockKV({ "device-notify-targets": JSON.stringify(targets) }),
  });
  return { fetchMock, rpc: new TimecardPdfWatchEntrypoint({} as unknown as ExecutionContext, env) };
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

describe("TimecardPdfWatchEntrypoint#notify", () => {
  it("自分の key の宛先にだけ送る", async () => {
    const { fetchMock, rpc } = setup({ "smb-ingest": OTHER, "timecard-pdf-watch": RECIPIENT });
    expect((await rpc.notify("更新しました")).status).toBe(200);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://alc-lineworks/api/internal/lineworks/send");
    expect(JSON.parse(init?.body as string)).toEqual({ recipient_id: RECIPIENT, text: "更新しました" });
  });

  it("宛先が未登録なら 503 で、ほかの key の宛先には送らない", async () => {
    const { fetchMock, rpc } = setup({ "smb-ingest": OTHER });
    expect((await rpc.notify("x")).status).toBe(503);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([["空", ""], ["長すぎ", "あ".repeat(1001)], ["文字列でない", 1 as unknown as string]])(
    "text が%sなら 400 で送らない",
    async (_name, text) => {
      const { fetchMock, rpc } = setup({ "timecard-pdf-watch": RECIPIENT });
      expect((await rpc.notify(text)).status).toBe(400);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it("上流の失敗は 502 で、本文は返さない", async () => {
    const { rpc } = setup({ "timecard-pdf-watch": RECIPIENT }, new Response("secret detail", { status: 500 }));
    const out = await rpc.notify("x");
    expect(out.status).toBe(502);
    expect(out.body).not.toContain("secret detail");
  });
});
