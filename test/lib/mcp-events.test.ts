import { describe, it, expect } from "vitest";
import {
  CHUNK_SIZE,
  MAX_BODY_CHARS,
  MAX_DIGEST_SCOPES,
  MAX_LOG_RECORDS,
  appendRecord,
  buildDigest,
  decodeCursor,
  digestOccurrence,
  encodeCursor,
  loadMeta,
  matchesFilter,
  parseFilter,
  readBody,
  readRange,
  recordFromDeviceUpload,
  recordFromGithubEvent,
  resolveStart,
  type EventLogStorage,
  type LogRecord,
} from "../../src/lib/mcp-events";

function memStorage(): EventLogStorage & { map: Map<string, unknown> } {
  const map = new Map<string, unknown>();
  return {
    map,
    get: async <T>(k: string) => map.get(k) as T | undefined,
    put: async (k: string, v: unknown) => {
      map.set(k, structuredClone(v));
    },
    delete: async (k: string) => map.delete(k),
  };
}

const rec = (scope = "o/r#1", type = "issues.opened", ts = "2026-12-16T00:00:00.000Z") => ({
  ts,
  source: "github",
  type,
  scope,
  ref: {},
});

describe("event log", () => {
  it("starts empty", async () => {
    const st = memStorage();
    expect(await loadMeta(st)).toEqual({ head: 0, floor: 1 });
    expect(await readRange(st, 0, 10)).toEqual([]);
    expect(await readBody(st, 1)).toBeNull();
  });

  it("appends with seq, keeps bodies apart, truncates long bodies", async () => {
    const st = memStorage();
    const a = await appendRecord(st, rec(), "hello");
    const b = await appendRecord(st, rec(), null);
    const c = await appendRecord(st, rec(), "");
    const d = await appendRecord(st, rec(), "x".repeat(MAX_BODY_CHARS + 5));
    expect([a.seq, b.seq, c.seq, d.seq]).toEqual([1, 2, 3, 4]);
    expect([a.has_body, b.has_body, c.has_body, d.has_body]).toEqual([true, false, false, true]);
    expect(await readBody(st, 1)).toBe("hello");
    expect(await readBody(st, 2)).toBeNull();
    expect((await readBody(st, 4))!.endsWith("[… 以降は切り捨て]")).toBe(true);
    expect(JSON.stringify(st.map.get("evlog:0"))).not.toContain("hello");
  });

  it("reads ranges across chunks with limit and filter", async () => {
    const st = memStorage();
    for (let i = 0; i < CHUNK_SIZE + 5; i++) {
      await appendRecord(st, rec(i % 2 ? "o/r#1" : "o/r#2"), null);
    }
    const all = await readRange(st, 0, 1000);
    expect(all).toHaveLength(CHUNK_SIZE + 5);
    expect((await readRange(st, CHUNK_SIZE - 2, CHUNK_SIZE + 2)).map((r) => r.seq)).toEqual([
      CHUNK_SIZE - 1,
      CHUNK_SIZE,
      CHUNK_SIZE + 1,
      CHUNK_SIZE + 2,
    ]);
    expect(await readRange(st, 0, 1000, 3)).toHaveLength(3);
    const odd = await readRange(st, 0, 1000, Number.POSITIVE_INFINITY, (r) => r.scope === "o/r#1");
    expect(odd.every((r) => r.seq % 2 === 0)).toBe(true);
    // limit hit inside the outer loop condition
    expect(await readRange(st, 0, 1000, 1, (r) => r.seq > CHUNK_SIZE)).toHaveLength(1);
  });

  it("drops the oldest chunk (and its bodies) past the cap", async () => {
    const st = memStorage();
    const total = MAX_LOG_RECORDS + CHUNK_SIZE + 1;
    for (let i = 0; i < total; i++) await appendRecord(st, rec(), i === 0 ? "first" : null);
    const meta = await loadMeta(st);
    expect(meta.head).toBe(total);
    expect(meta.floor).toBe(CHUNK_SIZE + 1);
    expect(st.map.has("evlog:0")).toBe(false);
    expect(await readBody(st, 1)).toBeNull();
    expect((await readRange(st, 0, total, 1))[0]!.seq).toBe(CHUNK_SIZE + 1);
  });

  it("tolerates a missing chunk while dropping", async () => {
    const st = memStorage();
    await st.put("evlog_meta", { head: MAX_LOG_RECORDS + CHUNK_SIZE, floor: 1 });
    await appendRecord(st, rec(), null);
    expect((await loadMeta(st)).floor).toBe(CHUNK_SIZE + 1);
  });
});

describe("cursor", () => {
  it("encodes and decodes", () => {
    expect(encodeCursor(12)).toBe("12");
    expect(decodeCursor("12")).toBe(12);
    expect(decodeCursor(null)).toBeNull();
    expect(decodeCursor(undefined)).toBeNull();
    expect(decodeCursor(12)).toBeUndefined();
    expect(decodeCursor("-1")).toBeUndefined();
  });

  it("resolves where delivery starts", async () => {
    const st = memStorage();
    const now = Date.parse("2026-12-16T01:00:00.000Z");
    await appendRecord(st, rec("o/r#1", "t", "2026-12-16T00:00:00.000Z"), null); // 1 (old)
    await appendRecord(st, rec("o/r#1", "t", "2026-12-16T00:00:01.000Z"), null); // 2 (old)
    await appendRecord(st, rec("o/r#1", "t", "2026-12-16T00:59:00.000Z"), null); // 3 (new)
    expect(await resolveStart(st, null, 1000, now)).toEqual({ after: 3, truncated: false });
    expect(await resolveStart(st, 9, undefined, now)).toEqual({ after: 3, truncated: true });
    expect(await resolveStart(st, 0, undefined, now)).toEqual({ after: 0, truncated: false });
    expect(await resolveStart(st, 0, 5 * 60_000, now)).toEqual({ after: 2, truncated: true });
    expect(await resolveStart(st, 2, 5 * 60_000, now)).toEqual({ after: 2, truncated: false });
    expect(await resolveStart(st, 0, -1, now)).toEqual({ after: 0, truncated: false });
    // default now
    expect((await resolveStart(st, 3, undefined)).after).toBe(3);
  });

  it("stops skipping at the first record that is new enough", async () => {
    const st = memStorage();
    const now = Date.parse("2026-12-16T01:00:00.000Z");
    await appendRecord(st, rec("a", "t", "2026-12-16T00:00:00.000Z"), null); // old
    await appendRecord(st, rec("a", "t", "2026-12-16T00:59:59.000Z"), null); // new
    await appendRecord(st, rec("a", "t", "2026-12-16T00:00:00.000Z"), null); // old (out of order)
    expect(await resolveStart(st, 0, 60_000, now)).toEqual({ after: 1, truncated: true });
  });

  it("moves an expired cursor up to the floor", async () => {
    const st = memStorage();
    await st.put("evlog_meta", { head: 500, floor: 201 });
    expect(await resolveStart(st, 10, undefined)).toEqual({ after: 200, truncated: true });
  });
});

describe("filter", () => {
  const r = (scope: string, source = "github") => ({ ...rec(scope), source, seq: 1, has_body: false }) as LogRecord;

  it("parses arguments", () => {
    expect(parseFilter("nope", {})).toBe("unknown_event");
    expect(parseFilter("github.issue_activity", undefined)).toEqual({ event: "github.issue_activity" });
    expect(parseFilter("github.issue_activity", null)).toEqual({ event: "github.issue_activity" });
    expect(parseFilter("github.issue_activity", [])).toBe("arguments must be an object");
    expect(parseFilter("github.issue_activity", "x")).toBe("arguments must be an object");
    expect(parseFilter("github.issue_activity", { x: 1 })).toBe("unknown argument: x");
    expect(parseFilter("github.issue_activity", { repo: "bad" })).toBe("repo must be owner/repo");
    expect(parseFilter("github.issue_activity", { repo: 1 })).toBe("repo must be owner/repo");
    expect(parseFilter("github.issue_activity", { issue_number: 1 })).toBe("issue_number needs repo");
    for (const n of [0, 1.5, "1"]) {
      expect(parseFilter("github.issue_activity", { repo: "o/r", issue_number: n })).toBe(
        "issue_number must be a positive integer",
      );
    }
    expect(parseFilter("github.issue_activity", { repo: "o/r", issue_number: 3 })).toEqual({
      event: "github.issue_activity",
      repo: "o/r",
      issue_number: 3,
    });
  });

  it("matches records", () => {
    const g = "github.issue_activity" as const;
    expect(matchesFilter(r("o/r#1", "alc"), { event: g })).toBe(false);
    expect(matchesFilter(r("o/r#1"), { event: g })).toBe(true);
    expect(matchesFilter(r("o/r#1"), { event: g, repo: "o/r" })).toBe(true);
    expect(matchesFilter(r("o/rx#1"), { event: g, repo: "o/r" })).toBe(false);
    expect(matchesFilter(r("o/r#1"), { event: g, repo: "o/r", issue_number: 1 })).toBe(true);
    expect(matchesFilter(r("o/r#12"), { event: g, repo: "o/r", issue_number: 1 })).toBe(false);
  });

  it("parses and matches device upload filters", () => {
    const d = "alc.device_upload" as const;
    expect(parseFilter(d, undefined)).toEqual({ event: d });
    expect(parseFilter(d, "x")).toBe("arguments must be an object");
    expect(parseFilter(d, { repo: "o/r" })).toBe("unknown argument: repo");
    expect(parseFilter(d, { kind: "video" })).toBe("kind must be log or screenshot");
    expect(parseFilter(d, { device_id: "a b" })).toBe("invalid device_id");
    expect(parseFilter(d, { device_id: 1 })).toBe("invalid device_id");
    expect(parseFilter(d, { kind: "log", device_id: "alarm:00ff" })).toEqual({ event: d, kind: "log", device_id: "alarm:00ff" });
    const rec = (type: string, scope = "t/alarm:00ff", source = "alc") =>
      ({ seq: 1, ts: "", source, type, scope, ref: {}, has_body: false }) as LogRecord;
    expect(matchesFilter(rec("device.log_sent", "t/x", "github"), { event: d })).toBe(false);
    expect(matchesFilter(rec("device.log_sent"), { event: d })).toBe(true);
    expect(matchesFilter(rec("device.log_sent"), { event: d, kind: "screenshot" })).toBe(false);
    expect(matchesFilter(rec("device.screenshot_sent"), { event: d, kind: "screenshot", device_id: "alarm:00ff" })).toBe(true);
    expect(matchesFilter(rec("device.screenshot_sent"), { event: d, device_id: "other" })).toBe(false);
  });
});

describe("digest", () => {
  it("is null for nothing", () => {
    expect(buildDigest([], 0, 0)).toBeNull();
  });

  it("counts by type and scope, keeps only the top scopes", () => {
    const records: LogRecord[] = [];
    let seq = 0;
    for (let i = 0; i < MAX_DIGEST_SCOPES + 2; i++) {
      // scope i appears (i === 0 ? 3 : 1) times
      for (let k = 0; k < (i === 0 ? 3 : 1); k++) {
        records.push({ ...rec(`o/r#${i}`, k ? "issue_comment.created" : "issues.opened"), seq: ++seq, has_body: k === 1 });
      }
    }
    const d = buildDigest(records, 10, 40)!;
    expect(d.total).toBe(records.length);
    expect(d.by_type).toEqual({ "issues.opened": MAX_DIGEST_SCOPES + 2, "issue_comment.created": 2 });
    expect(Object.keys(d.by_scope)).toHaveLength(MAX_DIGEST_SCOPES);
    expect(d.by_scope["o/r#0"]).toBe(3);
    expect(d.other_scopes).toBe(2);
    expect(d.with_body).toBe(1);
    expect([d.after_cursor, d.until_cursor]).toEqual(["10", "40"]);
    const occ = digestOccurrence("github.issue_activity", d, 0);
    expect(occ).toEqual({
      eventId: "github.issue_activity:10-40",
      name: "github.issue_activity",
      timestamp: "1970-01-01T00:00:00.000Z",
      data: d,
      cursor: "40",
    });
    expect(typeof digestOccurrence("n", d).timestamp).toBe("string");
  });
});

describe("recordFromGithubEvent", () => {
  const base = { event_type: "issue_comment.created", owner: "o", repo: "r", issue_number: 7 };

  it("rejects incomplete bodies", () => {
    expect(recordFromGithubEvent({})).toBeNull();
    expect(recordFromGithubEvent({ ...base, event_type: 1 })).toBeNull();
  });

  it("splits comment events into metadata and body", () => {
    const out = recordFromGithubEvent({
      ...base,
      delivery_id: "d",
      received_at: "2026-12-16T00:00:00Z",
      payload: {
        comment: { id: 9, body: "text", html_url: "https://c" },
        issue: { html_url: "https://i", pull_request: {} },
        sender: { login: "who" },
      },
    })!;
    expect(out.body).toBe("text");
    expect(out.rec).toEqual({
      ts: "2026-12-16T00:00:00Z",
      source: "github",
      type: "issue_comment.created",
      scope: "o/r#7",
      ref: { delivery_id: "d", actor: "who", comment_id: 9, url: "https://c", kind: "pull_request" },
    });
  });

  it("uses issue title / body when there is no comment", () => {
    const t = recordFromGithubEvent({ ...base, payload: { issue: { title: "T", body: "B", html_url: "https://i" } } })!;
    expect(t.body).toBe("T\n\nB");
    expect(t.rec.ref.url).toBe("https://i");
    expect(recordFromGithubEvent({ ...base, payload: { issue: { title: "T" } } })!.body).toBe("T");
    expect(recordFromGithubEvent({ ...base, payload: { issue: { body: "B" } } })!.body).toBe("\n\nB");
  });

  it("handles a missing payload", () => {
    const out = recordFromGithubEvent({ ...base, payload: null })!;
    expect(out.body).toBeNull();
    expect(out.rec.ref).toEqual({});
    expect(typeof out.rec.ts).toBe("string");
  });
});

describe("recordFromDeviceUpload", () => {
  const T = "11111111-1111-1111-1111-111111111111";
  const ok = { tenant_id: T, device_id: "alarm:00ff", kind: "screenshot", r2_key: `device-screenshot/${T}/alarm:00ff/1.png`, dev: true, path: "/kiosk", size: 10 };

  it("builds a body-less record", () => {
    expect(recordFromDeviceUpload(ok, 0)).toEqual({
      tenantId: T,
      rec: {
        ts: "1970-01-01T00:00:00.000Z",
        source: "alc",
        type: "device.screenshot_sent",
        scope: `${T}/alarm:00ff`,
        ref: { r2_key: ok.r2_key, dev: 1, path: "/kiosk", size: 10 },
      },
    });
    const log = recordFromDeviceUpload({ tenant_id: T, device_id: "d1", kind: "log", r2_key: `device-log/${T}/d1/1-kiosk.json`, path: "x".repeat(301), size: -1 })!;
    expect(log.rec.type).toBe("device.log_sent");
    expect(log.rec.ref).toEqual({ r2_key: `device-log/${T}/d1/1-kiosk.json`, dev: 0 });
    expect(typeof recordFromDeviceUpload(ok)!.rec.ts).toBe("string");
  });

  it("rejects bad notices", () => {
    for (const bad of [
      null,
      "x",
      { ...ok, tenant_id: "t" },
      { ...ok, device_id: "a b" },
      { ...ok, kind: "video" },
      { ...ok, r2_key: 1 },
      { ...ok, r2_key: "x".repeat(301) },
      { ...ok, r2_key: `device-log/${T}/alarm:00ff/1.png` },
      { ...ok, r2_key: `device-screenshot/other/alarm:00ff/1.png` },
    ]) {
      expect(recordFromDeviceUpload(bad)).toBeNull();
    }
  });
});
