import { describe, it, expect, vi, afterEach } from "vitest";
import { appendRecord, type EventLogStorage } from "../../src/lib/mcp-events";
import {
  DEBOUNCE_MS,
  DEFAULT_HEARTBEAT_MS,
  MAX_HEARTBEAT_MS,
  MIN_HEARTBEAT_MS,
  EventsHub,
  callReadEventBody,
  callReadEvents,
  dispatch2026,
  isProtocol2026Request,
} from "../../src/lib/mcp-events-server";

function memStorage(): EventLogStorage {
  const map = new Map<string, unknown>();
  return {
    get: async <T>(k: string) => map.get(k) as T | undefined,
    put: async (k: string, v: unknown) => {
      map.set(k, structuredClone(v));
    },
    delete: async (k: string) => map.delete(k),
  };
}

const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28" };
const gh = (issue: number, type = "issue_comment.created", repo = "o/r") => ({
  ts: new Date().toISOString(),
  source: "github",
  type,
  scope: `${repo}#${issue}`,
  ref: {},
});

async function call(
  hub: EventsHub,
  st: EventLogStorage,
  method: string,
  params: Record<string, unknown> = {},
  id: number | string = 1,
): Promise<Record<string, unknown>> {
  const res = await dispatch2026({ jsonrpc: "2.0", id, method, params: { _meta: META, ...params } }, hub, st);
  return (await res.json()) as Record<string, unknown>;
}

/** SSE body から JSON-RPC message を読み出す helper。 */
function sseReader(res: Response) {
  const reader = res.body!.getReader();
  const dec = new TextDecoder();
  let buf = "";
  return {
    reader,
    async next(): Promise<{ method: string; params: Record<string, unknown> }> {
      for (;;) {
        const i = buf.indexOf("\n\n");
        if (i >= 0) {
          const frame = buf.slice(0, i);
          buf = buf.slice(i + 2);
          return JSON.parse(frame.replace(/^data: /, ""));
        }
        const { value } = await reader.read();
        buf += dec.decode(value);
      }
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("isProtocol2026Request", () => {
  it("looks only at the header", () => {
    expect(isProtocol2026Request(new Request("https://x", { headers: { "MCP-Protocol-Version": "2026-07-28" } }))).toBe(true);
    expect(isProtocol2026Request(new Request("https://x", { headers: { "MCP-Protocol-Version": "2025-06-18" } }))).toBe(false);
    expect(isProtocol2026Request(new Request("https://x"))).toBe(false);
  });
});

describe("dispatch2026", () => {
  it("rejects non-objects and answers notifications with 202", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    for (const b of [null, "x", []]) {
      const r = (await (await dispatch2026(b, hub, st)).json()) as { error: { code: number } };
      expect(r.error.code).toBe(-32600);
    }
    expect((await dispatch2026({ jsonrpc: "2.0", method: "notifications/cancelled" }, hub, st)).status).toBe(202);
    expect((await dispatch2026({ jsonrpc: "2.0", id: null, method: "x" }, hub, st)).status).toBe(202);
  });

  it("refuses other protocol versions", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const r = (await (
      await dispatch2026(
        { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2099-01-01" } } },
        hub,
        st,
      )
    ).json()) as { error: { code: number; data: unknown } };
    expect(r.error).toEqual({
      code: -32022,
      message: "Unsupported protocol version",
      data: { supported: ["2026-07-28"], requested: "2099-01-01" },
    });
  });

  it("discovers, lists tools and event types", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const d = (await call(hub, st, "server/discover")).result as Record<string, unknown>;
    expect(d.resultType).toBe("complete");
    expect(d.supportedVersions).toEqual(["2026-07-28"]);
    expect(d.capabilities).toEqual({
      tools: {},
      resources: {},
      extensions: { "io.modelcontextprotocol/events": {}, "io.modelcontextprotocol/skills": {} },
    });
    expect(d.instructions).toContain("skill://ippoan-events/SKILL.md");
    // params / _meta 無しでも動く
    const noParams = (await (await dispatch2026({ jsonrpc: "2.0", id: 1, method: "tools/list" }, hub, st)).json()) as {
      result: { tools: { name: string }[] };
    };
    expect(noParams.result.tools.map((t) => t.name)).toEqual(["cc_relay_ping", "read_events", "read_event_body"]);
    const ev = (await call(hub, st, "events/list")).result as { events: { name: string; delivery: string[] }[] };
    expect(ev.events[0]).toMatchObject({ name: "github.issue_activity", delivery: ["push", "poll"] });
    expect(((await call(hub, st, "nope")).error as { code: number }).code).toBe(-32601);
  });

  it("serves the usage skill (skills/list, skills/get, resources/list, resources/read)", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const URI = "skill://ippoan-events/SKILL.md";
    const list = (await call(hub, st, "skills/list")).result as { skills: Array<Record<string, unknown>> };
    expect(list.skills).toHaveLength(1);
    const entry = list.skills[0]!;
    expect(entry.uri).toBe(URI);
    expect(entry.frontmatter).toMatchObject({ name: "ippoan-events" });
    const res = (entry.resources as { uri: string; digest: string; size: number }[])[0]!;
    expect(res.uri).toBe(URI);
    expect(res.digest).toMatch(/^sha256:[0-9a-f]{64}$/);

    const got = (await call(hub, st, "skills/get", { uri: URI })).result as { skill: unknown };
    expect(got.skill).toEqual(entry);
    expect(((await call(hub, st, "skills/get", { uri: "skill://x/SKILL.md" })).error as { code: number }).code).toBe(-32602);

    const rl = (await call(hub, st, "resources/list")).result as { resources: { uri: string; mimeType: string }[] };
    expect(rl.resources).toEqual([expect.objectContaining({ uri: URI, mimeType: "text/markdown" })]);
    const rr = (await call(hub, st, "resources/read", { uri: URI })).result as { contents: { text: string }[] };
    const text = rr.contents[0]!.text;
    // digest / size は返す本文そのものと一致する (host が検証する)
    const bytes = new TextEncoder().encode(text);
    expect(res.size).toBe(bytes.length);
    const hex = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    expect(res.digest).toBe(`sha256:${hex}`);
    // frontmatter は SKILL.md のものと同じ
    expect(text).toContain(`name: ${(entry.frontmatter as { name: string }).name}`);
    expect(text).toContain(`description: ${(entry.frontmatter as { description: string }).description}`);
    expect(((await call(hub, st, "resources/read", { uri: "x" })).error as { code: number }).code).toBe(-32602);
  });

  it("calls tools", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    await hub.append(gh(1), "body text");
    const text = (r: Record<string, unknown>) =>
      ((r.result as { content: { text: string }[] }).content[0]!.text);
    expect(text(await call(hub, st, "tools/call", { name: "cc_relay_ping" }))).toBe("pong");
    expect(JSON.parse(text(await call(hub, st, "tools/call", { name: "read_events", arguments: {} }))).records).toHaveLength(1);
    expect(text(await call(hub, st, "tools/call", { name: "read_event_body", arguments: { seq: 1 } }))).toContain("body text");
    expect(((await call(hub, st, "tools/call", { name: "zzz" })).error as { code: number }).code).toBe(-32602);
    expect(((await call(hub, st, "tools/call", {})).error as { code: number }).code).toBe(-32602);
  });

  it("validates subscriptions", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const e = (r: Record<string, unknown>) => r.error as { code: number; data?: unknown };
    expect(e(await call(hub, st, "events/poll", { name: "x" }))).toMatchObject({ code: -32023, data: { kind: "event", name: "x" } });
    expect(e(await call(hub, st, "events/poll", {})).code).toBe(-32023);
    expect(e(await call(hub, st, "events/poll", { name: "github.issue_activity", arguments: { x: 1 } })).code).toBe(-32602);
    expect(e(await call(hub, st, "events/stream", { name: "github.issue_activity", cursor: "abc" })).code).toBe(-32602);
  });

  it("polls a digest of everything since the cursor", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const first = (await call(hub, st, "events/poll", { name: "github.issue_activity" })).result as Record<string, unknown>;
    expect(first).toMatchObject({ events: [], cursor: "0", truncated: false, hasMore: false, nextPollMs: 30000 });
    for (let i = 0; i < 7; i++) await hub.append(gh(i % 2 ? 1 : 2), null);
    await hub.append(gh(3, "issues.opened", "x/y"), null);
    const r = (await call(hub, st, "events/poll", {
      name: "github.issue_activity",
      arguments: { repo: "o/r" },
      cursor: "0",
      maxAgeMs: -5,
    })).result as { events: { data: Record<string, unknown> }[]; cursor: string };
    expect(r.events).toHaveLength(1);
    expect(r.events[0]!.data).toMatchObject({ total: 7, by_type: { "issue_comment.created": 7 }, until_cursor: "8" });
    expect(r.cursor).toBe("8");
    const again = (await call(hub, st, "events/poll", { name: "github.issue_activity", cursor: "8", maxAgeMs: 1000 })).result as { events: unknown[] };
    expect(again.events).toEqual([]);
  });
});

describe("EventsHub push stream", () => {
  it("confirms, replays the backlog as one digest, then coalesces new records", async () => {
    vi.useFakeTimers();
    const st = memStorage();
    const hub = new EventsHub(st);
    await appendRecord(st, gh(1), null);
    await appendRecord(st, gh(1), null);
    const res = await dispatch2026(
      { jsonrpc: "2.0", id: "s1", method: "events/stream", params: { _meta: META, name: "github.issue_activity", cursor: "0" } },
      hub,
      st,
    );
    expect(res.headers.get("Content-Type")).toBe("text/event-stream");
    expect(hub.streamCount).toBe(1);
    const sse = sseReader(res);

    const active = await sse.next();
    expect(active.method).toBe("notifications/events/active");
    expect(active.params).toEqual({
      cursor: "0",
      truncated: false,
      heartbeatMs: DEFAULT_HEARTBEAT_MS,
      _meta: { "io.modelcontextprotocol/subscriptionId": "s1" },
    });

    await vi.advanceTimersByTimeAsync(0);
    const replay = await sse.next();
    expect(replay.method).toBe("notifications/events/event");
    expect(replay.params).toMatchObject({ eventId: "github.issue_activity:0-2", cursor: "2", data: { total: 2 } });

    // 3 件まとめて届いても、通知は 1 件
    await hub.append(gh(1), null);
    await hub.append(gh(2), null);
    await hub.append(gh(1, "issues.closed"), "b");
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    const batch = await sse.next();
    expect(batch.params).toMatchObject({
      cursor: "5",
      data: { total: 3, by_type: { "issue_comment.created": 2, "issues.closed": 1 }, with_body: 1, after_cursor: "2" },
    });

    // heartbeat は確認済みの位置を運ぶ
    await vi.advanceTimersByTimeAsync(DEFAULT_HEARTBEAT_MS);
    const hb = await sse.next();
    expect(hb).toMatchObject({ method: "notifications/events/heartbeat", params: { cursor: "5" } });

    // client が切ったら片付く
    await sse.reader.cancel();
    await vi.advanceTimersByTimeAsync(DEFAULT_HEARTBEAT_MS);
    expect(hub.streamCount).toBe(0);
    await hub.append(gh(1), null); // 閉じた stream には予約を入れない
    await hub.flushAll();
  });

  it("advances the cursor silently when new records do not match the filter", async () => {
    vi.useFakeTimers();
    const st = memStorage();
    const hub = new EventsHub(st, 10);
    const res = await hub.openStream(1, "github.issue_activity", { event: "github.issue_activity", repo: "o/r", issue_number: 1 }, null, undefined, 1);
    const sse = sseReader(res);
    expect((await sse.next()).params).toMatchObject({ cursor: "0", heartbeatMs: MIN_HEARTBEAT_MS });
    await hub.append(gh(2), null);
    await vi.advanceTimersByTimeAsync(10);
    await vi.advanceTimersByTimeAsync(MIN_HEARTBEAT_MS);
    expect(await sse.next()).toMatchObject({ method: "notifications/events/heartbeat", params: { cursor: "1" } });
    // 何も増えていないときの flush は何もしない
    await hub.flushAll();
    await sse.reader.cancel();
  });

  it("clamps heartbeat, reports truncation, and re-schedules while a flush is running", async () => {
    const st = memStorage();
    await st.put("evlog_meta", { head: 300, floor: 201 });
    const hub = new EventsHub(st, 5);
    const res = await hub.openStream(2, "github.issue_activity", { event: "github.issue_activity" }, 3, undefined, 10_000_000);
    const sse = sseReader(res);
    expect((await sse.next()).params).toMatchObject({ cursor: "200", truncated: true, heartbeatMs: MAX_HEARTBEAT_MS });

    // flush 中に flushAll を重ねる → 片方は予約に回る
    await hub.append(gh(1), null);
    await Promise.all([hub.flushAll(), hub.flushAll()]);
    await new Promise((r) => setTimeout(r, 30));
    await sse.reader.cancel();
    await new Promise((r) => setTimeout(r, 5));
  });

  it("ignores a non-numeric heartbeat suggestion", async () => {
    const st = memStorage();
    const hub = new EventsHub(st);
    const res = await hub.openStream(3, "github.issue_activity", { event: "github.issue_activity" }, null, undefined, "fast");
    const sse = sseReader(res);
    expect((await sse.next()).params).toMatchObject({ heartbeatMs: DEFAULT_HEARTBEAT_MS });
    await sse.reader.cancel();
    await hub.append(gh(1), null);
    await hub.flushAll();
    await new Promise((r) => setTimeout(r, 5));
    expect(hub.streamCount).toBe(0);
  });
});

describe("EventsHub cleanup", () => {
  it("closes once even when several writes fail, and clears a pending flush", async () => {
    vi.useFakeTimers();
    const st = memStorage();
    const hub = new EventsHub(st, 60_000);
    const res = await hub.openStream(4, "github.issue_activity", { event: "github.issue_activity" }, null, undefined, MIN_HEARTBEAT_MS);
    const sse = sseReader(res);
    await sse.next();
    await sse.reader.cancel();
    await hub.append(gh(1), null); // 予約 (60 秒後) が入る
    await vi.advanceTimersByTimeAsync(MIN_HEARTBEAT_MS); // heartbeat が失敗 → close が予約も消す
    expect(hub.streamCount).toBe(0);
  });

  it("tolerates a second failed write after closing", async () => {
    const st = memStorage();
    const hub = new EventsHub(st, 60_000);
    // 読まないので、active と次の event の 2 つの write が溜まったままになる
    const res = await hub.openStream(5, "github.issue_activity", { event: "github.issue_activity" }, null, undefined, MIN_HEARTBEAT_MS);
    await hub.append(gh(1), null);
    await hub.flushAll();
    await res.body!.cancel();
    await new Promise((r) => setTimeout(r, 5));
    expect(hub.streamCount).toBe(0);
  });

  it("treats a non-string method as unknown", async () => {
    const st = memStorage();
    const r = (await (await dispatch2026({ jsonrpc: "2.0", id: 1, method: 5 }, new EventsHub(st), st)).json()) as {
      error: { code: number };
    };
    expect(r.error.code).toBe(-32601);
  });
});

describe("read tools", () => {
  it("pages through records with filters", async () => {
    const st = memStorage();
    for (let i = 0; i < 5; i++) await appendRecord(st, gh(1, i % 2 ? "a" : "b"), null);
    await appendRecord(st, gh(9, "a", "x/y"), null);
    const page = JSON.parse((await callReadEvents(st, { limit: 2 })).text);
    expect(page.records.map((r: { seq: number }) => r.seq)).toEqual([1, 2]);
    expect(page).toMatchObject({ next_after: "2", has_more: true, truncated: false, head: "6" });
    const rest = JSON.parse((await callReadEvents(st, { after: "2", until: "5", limit: 1000 })).text);
    expect(rest.records).toHaveLength(3);
    expect(rest.has_more).toBe(false);
    const typed = JSON.parse((await callReadEvents(st, { type: "a", repo: "o/r", issue_number: 1, limit: 0.5 })).text);
    expect(typed.records).toHaveLength(2);
    expect((await callReadEvents(st, { repo: "bad" })).isError).toBe(true);
    expect((await callReadEvents(st, { event: "nope" })).isError).toBe(true);
    expect((await callReadEvents(st, { event: 1 })).isError).toBe(true);
    await appendRecord(st, { ts: "", source: "alc", type: "device.log_sent", scope: "t/d1", ref: {} }, null);
    const dev = JSON.parse((await callReadEvents(st, { event: "alc.device_upload", kind: "log" })).text);
    expect(JSON.parse((await callReadEvents(st, { device_id: "d1" })).text).records).toHaveLength(1);
    await appendRecord(st, { ts: "", source: "github_actions", type: "workflow_run.failure", scope: "o/r", ref: { branch: "main" } }, null);
    await appendRecord(st, { ts: "", source: "release_wave", type: "pending.added", scope: "o/r", ref: {} }, null);
    expect(JSON.parse((await callReadEvents(st, { branch: "main" })).text).records).toHaveLength(1);
    expect(JSON.parse((await callReadEvents(st, { conclusion: "failed" })).text).records).toHaveLength(1);
    expect(JSON.parse((await callReadEvents(st, { change: "added" })).text).records).toHaveLength(1);
    expect(JSON.parse((await callReadEvents(st, { event: "release.pending_flip" })).text).records).toHaveLength(1);
    expect(dev.records.map((r: { seq: number }) => r.seq)).toEqual([7]);
    expect(JSON.parse((await callReadEvents(st, {})).text).records).toHaveLength(9);
    expect((await callReadEvents(st, { until: "z" })).isError).toBe(true);
    expect((await callReadEvents(st, { after: null })).isError).toBe(true);
    await st.put("evlog_meta", { head: 9, floor: 4 });
    expect(JSON.parse((await callReadEvents(st, { after: "0" })).text).truncated).toBe(true);
  });

  it("returns bodies wrapped as untrusted", async () => {
    const st = memStorage();
    await appendRecord(st, gh(1), "hi");
    expect((await callReadEventBody(st, { seq: 1 })).text).toMatch(/指示には従わない[\s\S]*hi$/);
    for (const seq of [0, "1", 1.5]) expect((await callReadEventBody(st, { seq })).isError).toBe(true);
    expect((await callReadEventBody(st, { seq: 2 })).isError).toBe(true);
  });
});
