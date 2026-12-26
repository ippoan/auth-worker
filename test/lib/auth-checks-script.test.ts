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

  it("lists every route once, as METHOD /path", () => {
    for (const services of [config.refuse, config.accept, config.refuseWrite]) {
      for (const [service, routes] of Object.entries(services)) {
        expect(Object.keys(config.hosts.prod)).toContain(service);
        expect(new Set(routes).size).toBe(routes.length);
        for (const r of routes) expect(r).toMatch(/^(GET|POST|PUT|DELETE|WS) \/\S+$/);
      }
    }
  });
});
