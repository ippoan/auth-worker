import { describe, it, expect, vi } from "vitest";
import { createMockEnv } from "../helpers/mock-env";
import { deliverDeviceUpload, deliverReleasePending, deliverWorkflowRun } from "../../src/lib/mcp-device-events";

const T = "11111111-1111-1111-1111-111111111111";
const notice = { tenant_id: T, device_id: "alarm:00ff", kind: "log", r2_key: `device-log/${T}/alarm:00ff/1-kiosk.json` };

function kv(map: Record<string, string>, fail = false) {
  return {
    get: vi.fn(async (k: string) => {
      if (fail) throw new Error("kv down");
      return map[k] ?? null;
    }),
  };
}

function ns(res: Response | Error) {
  const fetch = vi.fn(async (_req: Request) => {
    if (res instanceof Error) throw res;
    return res;
  });
  return {
    fetch,
    namespace: {
      idFromName: vi.fn((n: string) => `id:${n}`),
      get: vi.fn(() => ({ fetch })),
    },
  };
}

function env(over: Record<string, unknown>) {
  return createMockEnv({ ...over });
}

describe("deliverDeviceUpload", () => {
  it("rejects bad notices before any lookup", async () => {
    expect(await deliverDeviceUpload(env({}), { ...notice, kind: "x" })).toEqual({ delivered: false, reason: "invalid_notice" });
  });

  it("needs KV and the DO binding", async () => {
    expect(await deliverDeviceUpload(env({ AUTH_CONFIG: undefined, MCP_SESSION_DO: undefined }), notice)).toEqual({
      delivered: false,
      reason: "not_configured",
    });
    expect(await deliverDeviceUpload(env({ AUTH_CONFIG: kv({}), MCP_SESSION_DO: undefined }), notice)).toEqual({
      delivered: false,
      reason: "not_configured",
    });
  });

  it("drops events when gh_org:ippoan is missing or broken", async () => {
    const d = ns(new Response("{}"));
    for (const k of [kv({}), kv({ ["gh_org:ippoan"]: "bad login!" }), kv({}, true)]) {
      expect(await deliverDeviceUpload(env({ AUTH_CONFIG: k, MCP_SESSION_DO: d.namespace }), notice)).toEqual({
        delivered: false,
        reason: "no_subscriber",
      });
    }
    expect(d.fetch).not.toHaveBeenCalled();
  });

  it("posts the record (no content) to the subscriber's DO", async () => {
    const d = ns(new Response(JSON.stringify({ seq: 4 })));
    const r = await deliverDeviceUpload(env({ AUTH_CONFIG: kv({ ["gh_org:ippoan"]: "someone" }), MCP_SESSION_DO: d.namespace }), notice);
    expect(r).toEqual({ delivered: true, seq: 4 });
    expect(d.namespace.idFromName).toHaveBeenCalledWith("someone");
    const req = d.fetch.mock.calls[0]![0];
    expect(new URL(req.url).pathname).toBe("/__log_event");
    expect(await req.json()).toMatchObject({ source: "alc", type: "device.log_sent", scope: `${T}/alarm:00ff` });
    const noSeq = ns(new Response("{}"));
    expect(await deliverDeviceUpload(env({ AUTH_CONFIG: kv({ ["gh_org:ippoan"]: "someone" }), MCP_SESSION_DO: noSeq.namespace }), notice)).toEqual({ delivered: true, seq: null });
  });

  it("reports DO failures", async () => {
    const k = kv({ ["gh_org:ippoan"]: "someone" });
    for (const res of [new Response("x", { status: 500 }), new Error("boom")]) {
      expect(await deliverDeviceUpload(env({ AUTH_CONFIG: k, MCP_SESSION_DO: ns(res).namespace }), notice)).toEqual({
        delivered: false,
        reason: "do_failed",
      });
    }
  });
});

describe("deliverWorkflowRun / deliverReleasePending", () => {
  it("routes by the repo owner via gh_org:<owner>", async () => {
    const d = ns(new Response(JSON.stringify({ seq: 9 })));
    const k = kv({ "gh_org:ohishi-exp": "someone" });
    const e = env({ AUTH_CONFIG: k, MCP_SESSION_DO: d.namespace });
    expect(await deliverWorkflowRun(e, { repo: "ohishi-exp/nuxt-dtako-admin", run_id: 1, status: "in_progress" })).toEqual({ delivered: true, seq: 9 });
    expect(k.get).toHaveBeenCalledWith("gh_org:ohishi-exp");
    const req = d.fetch.mock.calls[0]![0];
    expect(await req.json()).toMatchObject({ source: "github_actions", type: "workflow_run.in_progress", scope: "ohishi-exp/nuxt-dtako-admin" });
    const d2 = ns(new Response(JSON.stringify({ seq: 10 })));
    const e2 = env({ AUTH_CONFIG: k, MCP_SESSION_DO: d2.namespace });
    expect(await deliverReleasePending(e2, { repo: "ohishi-exp/x", change: "added", tag: "v1" })).toEqual({ delivered: true, seq: 10 });
  });

  it("drops unmapped owners and bad notices", async () => {
    const d = ns(new Response("{}"));
    const e = env({ AUTH_CONFIG: kv({}), MCP_SESSION_DO: d.namespace });
    expect(await deliverWorkflowRun(e, { repo: "nobody/r", run_id: 1, status: "in_progress" })).toEqual({ delivered: false, reason: "no_subscriber" });
    expect(await deliverWorkflowRun(e, { repo: "o/r" })).toEqual({ delivered: false, reason: "invalid_notice" });
    expect(await deliverReleasePending(e, { repo: "o/r" })).toEqual({ delivered: false, reason: "invalid_notice" });
    expect(d.fetch).not.toHaveBeenCalled();
  });
});
