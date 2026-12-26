import { describe, it, expect } from "vitest";
import config from "../../scripts/auth-checks.json";
// @ts-expect-error 型の無い CI 用の script
import { runChecks } from "../../scripts/auth-checks.mjs";

const hosts = { auth: "a" };
const run = (statuses: Record<string, number>, table: unknown, token?: string) =>
  runChecks(hosts, table, { token, sendFn: async (_h: string, _r: string, key: boolean | string) => statuses[String(key)] });

describe("scripts/auth-checks", () => {
  const refuse = { refuse: { auth: ["POST /x"] } };

  it("passes only when a bad key gets 401 and no key gets 401 or 400", async () => {
    expect((await run({ false: 401, true: 401 }, refuse)).failed).toEqual([]);
    expect((await run({ false: 400, true: 401 }, refuse)).failed).toEqual([]);
    for (const [none, bad] of [[404, 404], [200, 401], [401, 200], [401, 403], [0, 0]]) {
      expect((await run({ false: none!, true: bad! }, refuse)).failed).toHaveLength(1);
    }
  });

  it("checks a real read-only key only when one is given", async () => {
    const table = { accept: { auth: ["GET /r"] }, refuseWrite: { auth: ["POST /w"] } };
    expect((await run({}, table)).total).toBe(0);
    expect((await run({ t: 200 }, table, "t")).failed.map((f: { rule: string }) => f.rule)).toEqual(["refuseWrite"]);
    expect((await run({ t: 401 }, table, "t")).failed.map((f: { rule: string }) => f.rule)).toEqual(["accept"]);
  });

  it("skips services the environment does not have, and Japan-only hosts unless asked", async () => {
    const table = { refuse: { auth: ["GET /a/*"], elsewhere: ["GET /b"] }, refuseFromJapan: { auth: ["GET /c"] } };
    expect((await run({ false: 401, true: 401 }, table)).total).toBe(1);
    const all = await runChecks(hosts, table, { fromJapan: true, sendFn: async () => 401 });
    expect(all).toEqual({ total: 2, failed: [] });
  });

  it("never lists a route as both public and key-protected", () => {
    const keyed: Record<string, string[]> = { ...config.refuse, ...config.refuseFromJapan };
    for (const [service, routes] of Object.entries(config.public)) {
      expect(routes.filter((r) => keyed[service]?.includes(r))).toEqual([]);
    }
  });

  it("lists every route once, as METHOD /path", () => {
    const services = Object.values(config.hosts).flatMap((h) => Object.keys(h));
    for (const table of [config.refuse, config.refuseFromJapan, config.accept, config.refuseWrite, config.public]) {
      for (const [service, routes] of Object.entries(table)) {
        if (service !== "*") expect(services).toContain(service);
        expect(new Set(routes).size).toBe(routes.length);
        for (const r of routes) expect(r).toMatch(/^(GET|POST|PUT|DELETE|OPTIONS|WS) \/\S*$/);
      }
    }
  });
});
