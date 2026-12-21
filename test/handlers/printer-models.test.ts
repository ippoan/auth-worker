import { describe, it, expect, vi, afterEach } from "vitest";
import {
  handleInternalPrinterModelGet,
  handleInternalPrinterModelPost,
  normalizePrinterModel,
} from "../../src/handlers/printer-models";
import { createMockEnv, createMockKV } from "../helpers/mock-env";
import type { Env } from "../../src/index";

const ORIGIN = "https://auth.test.example";
const SECRET = "test-internal-shared-secret-32chr";
const TENANT = "tenant-a";
const MODEL = "Example Printer X100";
const KEY = `printermodel:${TENANT}:${encodeURIComponent(MODEL)}`;

function makeEnv(overrides: Partial<Env> = {}): Env {
  return createMockEnv({ INTERNAL_SHARED_SECRET: SECRET, AUTH_CONFIG: createMockKV(), ...overrides });
}
const kvData = (env: Env) => (env.AUTH_CONFIG as unknown as { _data: Record<string, string> })._data;

function get(params: Record<string, string>, auth: string | null = SECRET): Request {
  const headers: Record<string, string> = {};
  if (auth !== null) headers.Authorization = auth;
  const q = new URLSearchParams(params).toString();
  return new Request(`${ORIGIN}/internal/printer-models?${q}`, { method: "GET", headers });
}

function post(body: unknown, auth: string | null = SECRET): Request {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (auth !== null) headers.Authorization = auth;
  return new Request(`${ORIGIN}/internal/printer-models`, {
    method: "POST",
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

const VALID = { tenant_id: TENANT, model: MODEL, protocol: "lpr", sides: "two-sided-long-edge", fit: false };

afterEach(() => {
  vi.useRealTimers();
});

describe("normalizePrinterModel", () => {
  it("前後の空白を落とし、連続する空白を 1 つにする。大文字小文字は保つ", () => {
    expect(normalizePrinterModel("  Example   Printer\t\nX100 ")).toBe("Example Printer X100");
    expect(normalizePrinterModel("abc DEF")).toBe("abc DEF");
  });

  it.each([
    ["文字列でない", 123],
    ["null", null],
    ["空", ""],
    ["空白だけ", "   "],
    ["129 文字", "a".repeat(129)],
  ])("%s → null", (_n, v) => {
    expect(normalizePrinterModel(v)).toBeNull();
  });

  it("ちょうど 128 文字は通る", () => {
    expect(normalizePrinterModel("a".repeat(128))).toBe("a".repeat(128));
  });
});

describe("/internal/printer-models — 認可 (他の内部口と同じ shared secret)", () => {
  it.each([
    ["secret 無し", null],
    ["secret 違い", "wrong-secret"],
  ])("%s → GET・POST とも 401 で、KV を書かない", async (_n, auth) => {
    const env = makeEnv();
    kvData(env)[KEY] = JSON.stringify({ model: MODEL, protocol: "ipp", sides: "one-sided", fit: true, updated_at: 1 });
    const g = await handleInternalPrinterModelGet(get({ tenant_id: TENANT, model: MODEL }, auth), env);
    expect(g.status).toBe(401);
    expect(await g.text()).not.toContain("one-sided");
    const p = await handleInternalPrinterModelPost(post(VALID, auth), env);
    expect(p.status).toBe(401);
    expect(JSON.parse(kvData(env)[KEY]!).protocol).toBe("ipp");
  });
});

describe("POST /internal/printer-models (Refs ippoan/alc-app#1191)", () => {
  it("正規化した機種名のキーに丸ごと保存し、GET で読める", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(1_700_000_000_000));
    const env = makeEnv();
    const res = await handleInternalPrinterModelPost(post({ ...VALID, model: "  Example  Printer X100 " }), env);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ ok: true });
    expect(JSON.parse(kvData(env)[KEY]!)).toEqual({
      model: MODEL,
      protocol: "lpr",
      sides: "two-sided-long-edge",
      fit: false,
      updated_at: 1_700_000_000,
    });

    const g = await handleInternalPrinterModelGet(get({ tenant_id: TENANT, model: "Example Printer  X100" }), env);
    expect(g.status).toBe(200);
    expect(g.headers.get("Cache-Control")).toBe("no-store");
    expect(await g.json()).toEqual({
      model: MODEL,
      setting: { protocol: "lpr", sides: "two-sided-long-edge", fit: false, updated_at: 1_700_000_000 },
    });
  });

  it("書き換えは上書き。別のテナント・大文字小文字の違う機種名は別のキー", async () => {
    const env = makeEnv();
    await handleInternalPrinterModelPost(post(VALID), env);
    await handleInternalPrinterModelPost(post({ ...VALID, protocol: "ipp", sides: "one-sided", fit: true }), env);
    expect(JSON.parse(kvData(env)[KEY]!)).toMatchObject({ protocol: "ipp", sides: "one-sided", fit: true });

    const other = await handleInternalPrinterModelGet(get({ tenant_id: "tenant-b", model: MODEL }), env);
    expect(await other.json()).toEqual({ model: MODEL, setting: null });
    const lower = await handleInternalPrinterModelGet(get({ tenant_id: TENANT, model: MODEL.toLowerCase() }), env);
    expect(await lower.json()).toEqual({ model: MODEL.toLowerCase(), setting: null });
  });

  it.each([
    ["tenant_id 無し", { ...VALID, tenant_id: undefined }, "tenant_id_required"],
    ["tenant_id 空", { ...VALID, tenant_id: "" }, "tenant_id_required"],
    ["tenant_id が文字列でない", { ...VALID, tenant_id: 1 }, "tenant_id_required"],
    ["model 無し", { ...VALID, model: undefined }, "invalid_model"],
    ["model 空白だけ", { ...VALID, model: "  " }, "invalid_model"],
    ["model 129 文字", { ...VALID, model: "a".repeat(129) }, "invalid_model"],
    ["model が KV のキーの上限を超える (非 ASCII)", { ...VALID, model: "機".repeat(128) }, "invalid_model"],
    ["protocol 不正", { ...VALID, protocol: "raw" }, "invalid_protocol"],
    ["protocol 無し", { ...VALID, protocol: undefined }, "invalid_protocol"],
    ["sides 不正", { ...VALID, sides: "two-sided" }, "invalid_sides"],
    ["fit が文字列", { ...VALID, fit: "true" }, "invalid_fit"],
    ["fit 無し", { ...VALID, fit: undefined }, "invalid_fit"],
  ])("%s → 400 %s で書かない", async (_n, body, error) => {
    const env = makeEnv();
    const res = await handleInternalPrinterModelPost(post(body), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error });
    expect(Object.keys(kvData(env)).filter((k) => k.startsWith("printermodel:"))).toEqual([]);
  });

  it.each([
    ["JSON でない body", "not-json"],
    ["JSON の null", "null"],
  ])("%s → 400 tenant_id_required", async (_n, body) => {
    const env = makeEnv();
    const res = await handleInternalPrinterModelPost(post(body), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "tenant_id_required" });
  });
});

describe("GET /internal/printer-models (Refs ippoan/alc-app#1191)", () => {
  it("保存が無ければ setting: null", async () => {
    const env = makeEnv();
    const res = await handleInternalPrinterModelGet(get({ tenant_id: TENANT, model: MODEL }), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ model: MODEL, setting: null });
  });

  it("保存の他の欄 (model) は setting に入れない", async () => {
    const env = makeEnv();
    kvData(env)[KEY] = JSON.stringify({ model: MODEL, protocol: "ipp", sides: "one-sided", fit: true, updated_at: 5 });
    const res = await handleInternalPrinterModelGet(get({ tenant_id: TENANT, model: MODEL }), env);
    expect(await res.json()).toEqual({
      model: MODEL,
      setting: { protocol: "ipp", sides: "one-sided", fit: true, updated_at: 5 },
    });
  });

  it.each([
    ["tenant_id 無し", { model: MODEL }, "tenant_id_required"],
    ["tenant_id 空", { tenant_id: "", model: MODEL }, "tenant_id_required"],
    ["model 無し", { tenant_id: TENANT }, "invalid_model"],
    ["model 129 文字", { tenant_id: TENANT, model: "a".repeat(129) }, "invalid_model"],
    ["model が KV のキーの上限を超える (非 ASCII)", { tenant_id: TENANT, model: "機".repeat(128) }, "invalid_model"],
  ])("%s → 400 %s", async (_n, params, error) => {
    const env = makeEnv();
    const res = await handleInternalPrinterModelGet(get(params as Record<string, string>), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error });
  });
});
