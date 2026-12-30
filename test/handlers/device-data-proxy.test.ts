import { describe, it, expect, vi, beforeEach, afterAll } from "vitest";
import { createMockEnv, createMockKV, TEST_JWT_SECRET } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";
import {
  DEVICE_ROLE,
  DEVICE_ROLE_DTAKO_INGEST,
  DEVICE_ROLE_DTAKO_RELAY,
  DEVICE_ROLE_CARINS_READER,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_TENKO_MANAGER,
  DEVICE_ROLE_BP_STATION,
  DEVICE_ROLE_CAM_HOST,
} from "../../src/lib/device";

// handler の flow (device JWT 検証 → role/path allowlist → binding へ forward) を固定する。
// 振り分け表は「どの path にも binding がある」fake に差し替える (W9 で Cloud Run 退避を撤去。
// 表に無い path が 404 になることは alc-binding-route.test.ts が本物の表で確認する)。
vi.mock("../../src/lib/alc-backend-route", async (orig) =>
  (await import("../helpers/fake-alc-route")).fakeAlcRouteFactory(await orig<object>()),
);

import { handleDeviceDataProxy } from "../../src/handlers/device-data-proxy";

const TENANT = "11111111-1111-1111-1111-111111111111";
const originalFetch = globalThis.fetch;
afterAll(() => {
  globalThis.fetch = originalFetch;
});

function env(overrides: Record<string, unknown> = {}) {
  return createMockEnv({
    ...overrides,
  });
}

async function deviceToken(claims: Record<string, unknown> = {}): Promise<string> {
  return signTestJwt(
    { sub: "device-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_INGEST, ...claims },
    TEST_JWT_SECRET,
  );
}

function req(path: string, init: RequestInit & { token?: string | null } = {}): Request {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  if (init.token !== null && init.token !== undefined) headers["Authorization"] = `Bearer ${init.token}`;
  return new Request(`https://auth.ippoan.org${path}`, {
    method: init.method ?? "POST",
    headers,
    body: init.body,
  });
}

describe("handleDeviceDataProxy (rust-alc-api#434 followup, browser-render-rust dtako ingest)", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("Authorization ヘッダー欠落は 401", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk"),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("不正な device JWT は 401", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", { token: "garbage" }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("JWT_SECRET 未 bind は 503", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", { token: await deviceToken() }),
      env({ JWT_SECRET: undefined }),
    );
    expect(res.status).toBe(503);
  });

  it("tenant_id クレーム欠落は 401", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", {
        token: await deviceToken({ tenant_id: undefined }),
      }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("role クレーム欠落は 401", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", { token: await deviceToken({ role: undefined }) }),
      env(),
    );
    expect(res.status).toBe(401);
  });

  it("allowlist に無い role は 403", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", {
        token: await deviceToken({ role: "unknown-role" }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
  });

  it("role は許可されているが path が allowlist に無い場合は 403 (盗難時の blast radius 限定)", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { token: await deviceToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });

  it("path 部分が空 (= プレフィックスのみ) は \"/\" として判定される", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy", { token: await deviceToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });

  it("正常: OIDC Bearer + device JWT 由来の X-Tenant-ID を付けて forward し、client からの X-Tenant-ID 詐称は無視する", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako-logs/bulk", {
        token: await deviceToken(),
        headers: {
          "content-type": "application/json",
          // 攻撃者/バグで混入しても、tenant は device JWT 由来のものだけを使う。
          "X-Tenant-ID": "99999999-9999-9999-9999-999999999999",
        },
        body: JSON.stringify([{ vehicle_cd: 1 }]),
      }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://alc-api.test.example/api/dtako-logs/bulk");
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["Authorization"]).toBeUndefined(); // Cloud Run 用 OIDC は付けない (W9)
    expect(h["X-Tenant-ID"]).toBe(TENANT);
    expect(h["Content-Type"]).toBe("application/json");
    expect((init as RequestInit).method).toBe("POST");
    expect((init as RequestInit).body).toBeDefined();
  });

  it("device-dtako-ingest role で /api/upload も forward できる (dtako-scraper 共用、Refs dtako-scraper#14)", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/upload", {
        token: await deviceToken(),
        headers: { "content-type": "multipart/form-data; boundary=x" },
        body: "dummy-multipart-body",
      }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://alc-api.test.example/api/upload");
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["Authorization"]).toBeUndefined(); // Cloud Run 用 OIDC は付けない (W9)
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });
});

describe("device-carins-reader role (nginx の ETC 引き継ぎ)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const PLATE = "/api/car-inspections/plate-history";

  async function tokenFor(role: string): Promise<string> {
    return signTestJwt({ sub: "device-nginx-1", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  }

  function okFetch() {
    const fetchMock = vi.fn(async (): Promise<Response> => new Response("ok", { status: 200 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  it("GET plate-history を query ごと forward する (tenant は device record 由来で、詐称は上書き)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${PLATE}?suffix=1234`, {
        method: "GET",
        token: await tokenFor(DEVICE_ROLE_CARINS_READER),
        headers: { "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
      }),
      env(),
    );
    expect(res.status).toBe(200);
    const [url, init] = fetchMock.mock.calls[0]! as unknown as [string, RequestInit];
    expect(String(url)).toBe(`https://alc-api.test.example${PLATE}?suffix=1234`);
    expect((init.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ 読み取りの 1 本以外は 403 (車検証の一覧・履歴・登録・照合を開けない)", async () => {
    const fetchMock = okFetch();
    for (const [method, p] of [
      ["GET", "/api/car-inspections/current"],
      ["GET", "/api/car-inspections/by-car/X/history"],
      ["POST", "/api/car-inspections/lookup"],
      ["GET", "/api/files"],
      ["POST", "/api/files"],
      ["GET", `${PLATE}/x`],
    ] as const) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${p}`, { method, token: await tokenFor(DEVICE_ROLE_CARINS_READER) }),
        env(),
      );
      expect(res.status, `${method} ${p}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ ほかの device role は plate-history を叩けない", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE, DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_DTAKO_RELAY, DEVICE_ROLE_KIOSK]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${PLATE}?suffix=1234`, { method: "GET", token: await tokenFor(role) }),
        env(),
      );
      expect(res.status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("device-dtako-relay role (ohishi-exp/nuxt-dtako-admin#931 / #933)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function relayToken(): Promise<string> {
    return signTestJwt(
      { sub: "device-relay-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_RELAY },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  // ★ #931 (書き) と #933 (読み) が同じ 1 行の allowlist で通ることを固定する。
  //   allowlist は method を見ないので、GET と POST の両方が同じ path で通る。
  for (const method of ["GET", "POST"]) {
    it(`${method} /api/scraper/history を forward する (tenant は device record 由来)`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req("/device-data-proxy/api/scraper/history?limit=20", {
          method,
          token: await relayToken(),
          ...(method === "POST"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({ a: 1 }) }
            : {}),
        }),
        env(),
      );
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      // query はそのまま forward される (allowlist は pathname だけ見る)。
      expect(String(url)).toBe("https://alc-api.test.example/api/scraper/history?limit=20");
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["Authorization"]).toBeUndefined(); // Cloud Run 用 OIDC は付けない (W9)
      // ★ 呼び手の申告ではなく device record の tenant が入る (詐称不能)。
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    });
  }

  it("GET /api/dtako/events/etags も forward する (#933 の fetchUnsplit)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/dtako/events/etags?date_from=2026-07-01&date_to=2026-07-31", {
        method: "GET",
        token: await relayToken(),
      }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(
      "https://alc-api.test.example/api/dtako/events/etags?date_from=2026-07-01&date_to=2026-07-31",
    );
  });

  it("★ 呼び手が X-Tenant-ID を詐称しても device record の tenant で上書きされる", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/scraper/history", {
        method: "POST",
        token: await relayToken(),
        headers: { "content-type": "application/json", "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
        body: "{}",
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ relay role は ingest の path を叩けない (最小権限 — 双方向に広げない)", async () => {
    const fetchMock = okFetch();
    for (const p of ["/device-data-proxy/api/upload", "/device-data-proxy/api/dtako-logs/bulk"]) {
      const res = await handleDeviceDataProxy(req(p, { token: await relayToken() }), env());
      expect(res.status, p).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ ingest role は履歴の path を叩けない (VPS 側に書き込み権限を渡さない)", async () => {
    const fetchMock = okFetch();
    for (const p of [
      "/device-data-proxy/api/scraper/history",
      "/device-data-proxy/api/dtako/events/etags",
    ]) {
      const res = await handleDeviceDataProxy(req(p, { token: await deviceToken() }), env());
      expect(res.status, p).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("allowlist 外は relay role でも 403", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { token: await relayToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });
});

describe("device-uploader role (carins の車検証 upload、Refs ippoan/nuxt-pwa-carins#54)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function uploaderToken(): Promise<string> {
    return signTestJwt(
      { sub: "device-carins-1", tenant_id: TENANT, role: DEVICE_ROLE },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  // ★ smb-watch (無人 box) の保存も、share_target 経由の人間操作も同じ 1 path に
  //   集まる。allowlist は method を見ないので GET (一覧) / POST (upload) の
  //   両方が通ることを固定する。
  for (const method of ["GET", "POST"]) {
    it(`${method} /api/files を forward する (tenant は device record 由来)`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req("/device-data-proxy/api/files", {
          method,
          token: await uploaderToken(),
          ...(method === "POST"
            ? { headers: { "content-type": "multipart/form-data; boundary=x" }, body: "dummy-multipart-body" }
            : {}),
        }),
        env(),
      );
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe("https://alc-api.test.example/api/files");
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["Authorization"]).toBeUndefined(); // Cloud Run 用 OIDC は付けない (W9)
      // ★ 呼び手の申告ではなく device record の tenant が入る (詐称不能)。
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    });
  }

  it("★ allowlist 外は uploader role でも 403 (盗難時も車検証 upload だけに限定)", async () => {
    const fetchMock = okFetch();
    for (const p of [
      "/device-data-proxy/api/employees",
      "/device-data-proxy/api/dtako-logs/bulk",
      "/device-data-proxy/api/scraper/history",
    ]) {
      const res = await handleDeviceDataProxy(req(p, { token: await uploaderToken() }), env());
      expect(res.status, p).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // AlcoholChecker の端末登録で出る鍵もこの role (Refs ippoan/alc-app#1340)
  const SETTINGS = "/api/devices/settings/0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  const REPORTS = ["register-fcm-token", "report-version", "report-watchdog", "seat-alarm-receipt"].map((n) => `/api/devices/${n}`);
  const OPEN = [...REPORTS.map((p) => ["PUT", p] as const), ["GET", SETTINGS] as const];

  it.each(OPEN)("AlcoholChecker の %s %s を forward する", async (method, path) => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${path}`, { method, token: await uploaderToken(), ...(method === "PUT" ? { body: "{}" } : {}) }),
      env(),
    );
    expect(res.status).toBe(200);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe(`https://alc-api.test.example${path}`);
    expect(init!.method).toBe(method);
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ 報告の口は PUT だけ、設定は UUID の GET だけ。ほかの端末の口は 403", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ...REPORTS.flatMap((p) => ["GET", "POST", "DELETE"].map((m) => [m, p] as const)),
      ["PUT", SETTINGS],
      ["GET", "/api/devices/settings/not-a-uuid"],
      ["GET", "/api/devices"],
      ["PUT", "/api/devices/update-last-login"],
      ["POST", "/api/devices/trigger-update"],
      ["GET", "/api/devices/seat-alarm-deliveries"],
      ["POST", "/api/devices/seat-alarm-notify"],
      ["POST", "/api/devices/seat-alarm-stop"],
    ] as const) {
      const res = await handleDeviceDataProxy(req(`/device-data-proxy${path}`, { method, token: await uploaderToken() }), env());
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 報告の口は、ほかの role の鍵では 403", async () => {
    const fetchMock = okFetch();
    for (const role of [
      DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION, DEVICE_ROLE_CAM_HOST,
      DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_DTAKO_RELAY, DEVICE_ROLE_CARINS_READER,
    ]) {
      for (const path of REPORTS) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "PUT", token: await deviceToken({ role }) }),
          env(),
        );
        expect(res.status, `${role} ${path}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 他 role は /api/files を叩けない (最小権限 — 双方向に広げない)", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/files", { token: await deviceToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });
});

describe("device-kiosk role (method + path 許可表、Refs ippoan/alc-app#227)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function kioskToken(): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  // ★ KIOSK_ROUTES の全行を method + path で固定する (表駆動)。
  const ALLOWED: ReadonlyArray<{ method: string; path: string }> = [
    { method: "GET", path: "/api/employees" },
    // 点検用の社員 (99999「点検用」。居なければ people-worker が作る)
    { method: "POST", path: "/api/employees/inspection" },
    { method: "POST", path: "/api/employees/lookup" },
    { method: "GET", path: "/api/employees/by-code/E001" },
    { method: "GET", path: "/api/employees/face-data" },
    { method: "PUT", path: "/api/employees/emp-1/face" },
    { method: "PUT", path: "/api/vein/templates/emp-1" },
    { method: "GET", path: "/api/vein/templates" },
    { method: "PUT", path: "/api/vein/templates/emp-1/module" },
    // ほかの端末で撮った記録の追加 (Refs ippoan/alc-app#558)。
    { method: "PUT", path: "/api/vein/templates/emp-1/module/devices" },
    // 照合が通った後の 1 本で一番古い 1 本を入れ替える。
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate" },
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check" },
    // 本人が決まった照合のあとの 1:1 の確かめ (Refs ippoan/alc-app-s3#352)。
    { method: "POST", path: "/api/vein/verify-shot" },
    { method: "GET", path: "/api/vein/module-templates" },
    // 運行管理者の照合による承認 (Refs ippoan/alc-app#436)。
    { method: "GET", path: "/api/vein/module-templates/pending" },
    { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee" },
    // 未承認の顔の承認と、承認する前に見る登録の顔写真 (Refs ippoan/alc-app#1033)
    { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
    { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
    { method: "POST", path: "/api/vein/identify" },
    // 登録がモジュールの重複検査で止まったときの管理者への通知 (Refs ippoan/alc-app#745)。
    { method: "POST", path: "/api/vein/enroll-collisions" },
    { method: "POST", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の登録の失敗の履歴 (読み取り。Refs ippoan/alc-app-s3#390)。
    { method: "GET", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の「結果を送信」(書くだけ。Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports" },
    // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports/replace" },
    { method: "POST", path: "/api/vein/device-sync-reports" },
    { method: "GET", path: "/api/employees/emp-1" },
    { method: "GET", path: "/api/timecard/punches" },
    { method: "GET", path: "/api/timecard/punches/csv" },
    { method: "GET", path: "/api/timecard/cards" },
    { method: "POST", path: "/api/timecard/cards" },
    { method: "DELETE", path: "/api/timecard/cards/card-1" },
    { method: "POST", path: "/api/measurements" },
    { method: "POST", path: "/api/measurements/start" },
    { method: "PUT", path: "/api/measurements/m-1" },
    { method: "POST", path: "/api/measurements/m-1/tenko" },
    { method: "GET", path: "/api/measurements" },
    { method: "GET", path: "/api/measurements/m-1" },
    { method: "GET", path: "/api/measurements/m-1/face-photo" },
    { method: "GET", path: "/api/measurements/m-1/video" },
    { method: "POST", path: "/api/upload/face-photo" },
    { method: "POST", path: "/api/upload/blow-video" },
    { method: "POST", path: "/api/upload/report-audio" },
    // 遠隔点呼の通話の録画を上げる (POST だけ。Refs ippoan/alc-app#870)
    { method: "POST", path: "/api/tenko-call-recordings/33333333-3333-3333-3333-333333333333" },
    { method: "GET", path: "/api/tenko/schedules/pending/emp-1" },
    // 携帯の橋渡しをつないだキオスクが着信を残す (書くだけ)
    { method: "PUT", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
    { method: "POST", path: "/api/tenko/phone-calls/history" },
    { method: "POST", path: "/api/tenko/sessions/start" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/medical" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/self-declaration" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/daily-inspection" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/instruction-confirm" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/report" },
    { method: "POST", path: "/api/company-phones" },
    { method: "GET", path: "/api/company-phones/33333333-3333-3333-3333-333333333333/events" },
    { method: "POST", path: "/api/company-phones/33333333-3333-3333-3333-333333333333/events" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/carrying-items" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/vehicle" },
    { method: "GET", path: "/api/tenko/sessions/s-1/vehicle-candidates" },
    // 端末の営業所の車両の登録番号 (通常点呼の印刷の表。Refs ippoan/alc-app#1191)
    { method: "GET", path: "/api/tenko/device-vehicles" },
    { method: "POST", path: "/api/tenko/sessions/s-1/cancel" },
    { method: "POST", path: "/api/tenko/equipment-failures" },
    { method: "GET", path: "/api/carrying-items" },
    { method: "GET", path: "/api/devices/settings/d-1" },
    { method: "PUT", path: "/api/devices/update-last-login" },
    { method: "GET", path: "/api/tenko/driver-info/emp-1" },
    { method: "GET", path: "/api/tenko/dashboard" },
    // 許容幅外の動きの設定を読む (Refs yhonda-ohishi-alc/alc-app#676。PUT は下で 403)
    { method: "GET", path: "/api/tenko/settings" },
    { method: "GET", path: "/api/tenko/sessions" },
    { method: "GET", path: "/api/tenko/sessions/s-1" },
    { method: "POST", path: "/api/tenko/sessions/s-1/interrupt" },
    { method: "POST", path: "/api/tenko/sessions/s-1/self-resume" },
    { method: "PUT", path: "/api/tenko/sessions/s-1/escalate-remote" },
    { method: "POST", path: "/api/car-inspections/lookup" },
    { method: "POST", path: "/api/timecard/cards/lookup" },
  ];

  // アルコールの段は測定の保存 (`PUT /api/measurements/{id}` の tenko_session_id) で進む。本文で結果を受ける口は通さない
  it("PUT /api/tenko/sessions/{id}/alcohol はキオスクの鍵でも 403", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/sessions/s-1/alcohol", {
        method: "PUT",
        token: await kioskToken(),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  for (const { method, path } of ALLOWED) {
    it(`${method} ${path} を forward する`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await kioskToken(),
          ...(method !== "GET"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, path).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe(`https://alc-api.test.example${path}`);
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    });
  }

  it("query は転送される (判定は pathname だけ)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees?active=true", {
        method: "GET",
        token: await kioskToken(),
      }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(
      "https://alc-api.test.example/api/employees?active=true",
    );
  });

  it("表にある path でも違う method は 403", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "DELETE", path: "/api/employees/emp-1" },
      // アルコール検知メールの宛先とテスト送信は運行管理者席の鍵だけ (キオスクには開けない)
      { method: "GET", path: "/api/notify/alert-mail" },
      { method: "POST", path: "/api/notify/alert-mail" },
      { method: "GET", path: "/api/notify/lineworks-notice" },
      { method: "PUT", path: "/api/notify/lineworks-notice" },
      { method: "GET", path: "/api/notify/lineworks-notice/candidates" },
      { method: "POST", path: "/api/measurements/alert-test" },
      // 社員の作成は開けない (点検用の 1 人だけ専用の口で作る)。点検の口も POST だけ
      { method: "POST", path: "/api/employees" },
      { method: "PUT", path: "/api/employees/inspection" },
      { method: "POST", path: "/api/employees/inspection/x" },
      { method: "PUT", path: "/api/tenko/dashboard" },
      // 点呼の設定は読むだけ。変更は運行管理者席の鍵だけ (Refs yhonda-ohishi-alc/alc-app#676)
      { method: "PUT", path: "/api/tenko/settings" },
      { method: "POST", path: "/api/tenko/settings" },
      { method: "GET", path: "/api/tenko/settings/x" },
      { method: "DELETE", path: "/api/tenko/sessions/s-1" },
      { method: "PUT", path: "/api/timecard/cards/card-1" },
      { method: "DELETE", path: "/api/timecard/cards" },
      { method: "DELETE", path: "/api/measurements/m-1" },
      { method: "POST", path: "/api/measurements/m-1/video" },
      { method: "PUT", path: "/api/measurements/m-1/face-photo" },
      { method: "GET", path: "/api/measurements/m-1/tenko" },
      { method: "PUT", path: "/api/measurements/m-1/tenko" },
      { method: "POST", path: "/api/measurements/m-1/tenko/x" },
      { method: "POST", path: "/api/measurements/tenko" },
      { method: "GET", path: "/api/car-inspections/lookup" },
      // 通話の録画の一覧・再生は運行管理者席の鍵だけ (キオスクは上げる POST だけ。Refs ippoan/alc-app#870)
      { method: "GET", path: "/api/tenko-call-recordings/33333333-3333-3333-3333-333333333333" },
      { method: "GET", path: "/api/tenko-call-recordings/33333333-3333-3333-3333-333333333333/driver-0001-1765330000000.webm" },
      { method: "POST", path: "/api/tenko-call-recordings/33333333-3333-3333-3333-333333333333/driver-0001-1765330000000.webm" },
      { method: "POST", path: "/api/tenko-call-recordings/not-a-uuid" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await kioskToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("表に無い path は 403 (resume・close-interrupted はキオスクの鍵では対象外のまま)", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: "/api/tenko/sessions/s-1/resume" },
      { method: "POST", path: "/api/tenko/sessions/s-1/close-interrupted" },
      // 着信履歴を読む・手で足す・書き直す・消す・電話帳は運行管理者席の鍵だけ
      { method: "GET", path: "/api/tenko/phone-calls" },
      { method: "POST", path: "/api/tenko/phone-calls" },
      { method: "PATCH", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
      { method: "DELETE", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
      { method: "GET", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/positions" },
      { method: "GET", path: "/api/tenko/phone-calls/phone-book" },
      { method: "PUT", path: "/api/tenko/phone-call-phones/02:00:00:00:00:0a" },
      // 着信の番号の持ち主を引く・社員と結び付けるのは運行管理者席の鍵だけ
      { method: "GET", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/lineworks-owner" },
      { method: "POST", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/link" },
      // 検知器の測定の印・車両は運行管理者席の鍵だけ
      { method: "PUT", path: "/api/tenko/measurement-marks" },
      { method: "POST", path: "/api/tenko/measurement-marks/lookup" },
      { method: "PUT", path: "/api/tenko/sheet-runs" },
      // 遠隔点呼の指示事項の登録は運行管理者席の鍵だけ
      { method: "GET", path: "/api/tenko/instruction-history" },
      { method: "GET", path: "/api/tenko/employee-instructions" },
      { method: "POST", path: "/api/tenko/employee-instructions" },
      { method: "DELETE", path: "/api/tenko/employee-instructions/11111111-2222-3333-4444-555555555555" },
      { method: "POST", path: "/api/tenko/sessions/22222222-2222-2222-2222-222222222222/close-interrupted" },
      // 会社の携帯の一覧 (電話番号が並ぶ) は端末に開けない
      { method: "GET", path: "/api/company-phones" },
      { method: "PUT", path: "/api/carrying-items/c-1" },
      { method: "GET", path: "/api/employees/emp-1/license" },
      { method: "GET", path: "/api/car-inspections/current" },
      // 指静脈: 削除口はキオスクに開けない (顔と同じ)。
      { method: "DELETE", path: "/api/vein/templates/emp-1" },
      { method: "GET", path: "/api/vein/templates/emp-1" },
      { method: "POST", path: "/api/vein/templates" },
      { method: "PUT", path: "/api/vein/identify" },
      // モジュール記録: 余計な path・別 method・別の語尾は 403。
      { method: "PUT", path: "/api/vein/templates/emp-1/module/extra" },
      { method: "POST", path: "/api/vein/templates/emp-1/module" },
      { method: "GET", path: "/api/vein/templates/emp-1/module" },
      // 端末で撮った記録の追加は PUT だけ。別 method・下位 path の余りは 403。
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices" },
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/dev-1" },
      // 入れ替えは POST だけ。別 method・語尾の余りは 403。
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate/extra" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/study-check" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check/extra" },
      { method: "GET", path: "/api/vein/verify-shot" },
      { method: "PUT", path: "/api/vein/verify-shot" },
      { method: "POST", path: "/api/vein/verify-shot/extra" },
      { method: "PUT", path: "/api/vein/module-templates" },
      { method: "POST", path: "/api/vein/module-templates" },
      { method: "GET", path: "/api/vein/module-templates/emp-1" },
      // 承認: 管理者のログインの口 (pending / approve) は端末に開けない。照合による承認は別 method・余りの path を 403。
      { method: "GET", path: "/api/vein/templates/pending" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve" },
      { method: "POST", path: "/api/vein/module-templates/pending" },
      { method: "GET", path: "/api/vein/templates/emp-1/approve-by-employee" },
      // 顔の承認は POST だけ・UUID の形だけ。却下・管理者の承認・写真の書き込みは開けない (Refs ippoan/alc-app#1033)
      { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/emp-1/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee/extra" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/reject" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
      { method: "GET", path: "/api/employees/emp-1/face-photo" },
      { method: "PUT", path: "/api/vein/templates/emp-1/approve-by-employee" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee/extra" },
      // 重複の通知は POST だけ。端末の一時除外 (管理者の口) は端末に開けない (Refs ippoan/alc-app#745)。
      { method: "GET", path: "/api/vein/enroll-collisions" },
      { method: "POST", path: "/api/vein/enroll-collisions/extra" },
      { method: "PUT", path: "/api/vein/enroll-reports" },
      { method: "GET", path: "/api/vein/enroll-reports/extra" },
      // 診断の結果の送信は POST だけ。GET (テナント全体の点数) は開発者の MCP 用で端末に開けない (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports" },
      { method: "PUT", path: "/api/vein/diagnosis-reports" },
      { method: "POST", path: "/api/vein/diagnosis-reports/extra" },
      // 記録の置き換えも POST だけ (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports/replace" },
      { method: "PUT", path: "/api/vein/diagnosis-reports/replace" },
      { method: "POST", path: "/api/vein/diagnosis-reports/replace/extra" },
      { method: "GET", path: "/api/vein/device-sync-reports" },
      { method: "POST", path: "/api/vein/enroll-reports/extra" },
      { method: "POST", path: "/api/vein/device-sync-reports/extra" },
      { method: "GET", path: "/api/vein/device-exclusions" },
      { method: "POST", path: "/api/vein/device-exclusions" },
      { method: "DELETE", path: "/api/vein/device-exclusions/ex-1" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await kioskToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("segment が 1 つ多い path は 403", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees/lookup/extra", {
        method: "POST",
        token: await kioskToken(),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 呼び手が X-Tenant-ID を詐称しても device record の tenant で上書きされる", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", {
        method: "GET",
        token: await kioskToken(),
        headers: { "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ 他 role は kiosk 用 path を叩けない (最小権限 — 双方向に広げない)", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { token: await deviceToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });
});

describe("X-Device-Bp-Bonded ヘッダ転送 (Refs #571)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function kioskToken(claims: Record<string, unknown> = {}): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, ...claims },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  it.each<[boolean, string]>([
    [true, "1"],
    [false, "0"],
  ])("JWT の bp_bonded=%s claim から X-Device-Bp-Bonded: %s を組み立てて転送する", async (bpBonded, want) => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", {
        method: "GET",
        token: await kioskToken({ bp_bonded: bpBonded }),
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Device-Bp-Bonded"]).toBe(want);
  });

  it("bp_bonded claim が無ければヘッダ自体を付けない (「不明」)", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { method: "GET", token: await kioskToken() }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h).not.toHaveProperty("X-Device-Bp-Bonded");
  });

  it("★ 呼び手が X-Device-Bp-Bonded ヘッダを付けて送っても、転送されるのは JWT claim 由来の値 (偽装不可)", async () => {
    const fetchMock = okFetch();
    // claim は false だが、client は true (1) を偽装して送る。
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", {
        method: "GET",
        token: await kioskToken({ bp_bonded: false }),
        headers: { "X-Device-Bp-Bonded": "1" },
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Device-Bp-Bonded"]).toBe("0");
  });

  it("★ claim が無いのに呼び手がヘッダを付けて送っても、転送側では付かない (偽装で「不明」を詐称できない)", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", {
        method: "GET",
        token: await kioskToken(),
        headers: { "X-Device-Bp-Bonded": "1" },
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h).not.toHaveProperty("X-Device-Bp-Bonded");
  });
});

describe("device-tenko-manager role (運行管理者席、Refs ippoan/alc-app#337)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function managerToken(): Promise<string> {
    return signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_TENKO_MANAGER },
      TEST_JWT_SECRET,
    );
  }

  async function kioskToken(): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  const MID = "22222222-2222-2222-2222-222222222222";
  // ★ TENKO_MANAGER_ROUTES の全行を method + path で固定する (表駆動)。
  const ALLOWED: ReadonlyArray<{ method: string; path: string }> = [
    { method: "GET", path: "/api/tenko/schedules" },
    { method: "POST", path: "/api/tenko/schedules" },
    { method: "POST", path: "/api/tenko/schedules/batch" },
    { method: "GET", path: "/api/tenko/schedules/sch-1" },
    { method: "PUT", path: "/api/tenko/schedules/sch-1" },
    { method: "DELETE", path: "/api/tenko/schedules/sch-1" },
    // 指静脈の照合データの読み取り (運行管理者の入口の指静脈ログイン)
    { method: "GET", path: "/api/vein/module-templates" },
    { method: "GET", path: "/api/vein/templates" },
    // 席の画面の「未承認の指静脈」(運行管理者の指で承認。オーナー決定 2026-12-02)
    { method: "GET", path: "/api/vein/module-templates/pending" },
    { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee" },
    // 未承認の顔の承認と、承認する前に見る登録の顔写真 (Refs ippoan/alc-app#1033)
    { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
    { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
    // 席の機体で撮った記録の追加 (Refs ippoan/alc-app#558)
    { method: "PUT", path: "/api/vein/templates/emp-1/module/devices" },
    // 照合が通った後の 1 本で一番古い 1 本を入れ替える。
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate" },
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check" },
    // 本人が決まった照合のあとの 1:1 の確かめ (Refs ippoan/alc-app-s3#352)。
    { method: "POST", path: "/api/vein/verify-shot" },
    // 席の画面の「指静脈の登録」(承認待ちとして預ける) と、NFC で乗務員を決める口 (オーナー決定 2026-11-06)
    { method: "PUT", path: "/api/vein/templates/emp-1" },
    { method: "PUT", path: "/api/vein/templates/emp-1/module" },
    // 登録がモジュールの重複検査で止まったときの管理者への通知 (Refs ippoan/alc-app#745)
    { method: "POST", path: "/api/vein/enroll-collisions" },
    { method: "POST", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の登録の失敗の履歴 (読み取り。Refs ippoan/alc-app-s3#390)。
    { method: "GET", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の「結果を送信」(書くだけ。Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports" },
    // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports/replace" },
    { method: "POST", path: "/api/vein/device-sync-reports" },
    { method: "POST", path: "/api/employees/lookup" },
    // 運行管理者のダッシュボードの読み取り専用の画面 (オーナー決定 2026-10-31)
    { method: "GET", path: "/api/tenko/dashboard" },
    { method: "GET", path: `/api/measurements/${MID}` },
    { method: "GET", path: `/api/measurements/${MID}/face-photo` },
    { method: "GET", path: `/api/measurements/${MID}/video` },
    // 遠隔点呼の通話の録画 (席の側が上げる・点呼の詳細の一覧と再生。Refs ippoan/alc-app#870)
    { method: "POST", path: `/api/tenko-call-recordings/${MID}` },
    { method: "GET", path: `/api/tenko-call-recordings/${MID}` },
    { method: "GET", path: `/api/tenko-call-recordings/${MID}/manager-0000-1765330000000.webm` },
    { method: "GET", path: `/api/tenko/identity-events/${MID}/face-photo` },
    // 業務後点呼の運行報告の音声と点呼記録の一覧 (Refs yhonda-ohishi-alc/alc-app#676)
    { method: "GET", path: `/api/tenko/sessions/${MID}/report-audio/vehicle_road` },
    { method: "GET", path: `/api/tenko/sessions/${MID}/report-audio/driver_alternation` },
    { method: "GET", path: "/api/tenko/records" },
    { method: "GET", path: "/api/tenko/records/csv" },
    { method: "GET", path: "/api/tenko/health-baselines" },
    { method: "GET", path: "/api/tenko/equipment-failures" },
    { method: "GET", path: "/api/tenko/equipment-failures/csv" },
    { method: "GET", path: `/api/tenko/equipment-failures/${MID}/history` },
    // 予定超過とする分数 (「予定管理」)
    { method: "GET", path: "/api/tenko/settings" },
    { method: "PUT", path: "/api/tenko/settings" },
    { method: "GET", path: "/api/carrying-items" },
    { method: "GET", path: "/api/car-inspections/vehicle-categories" },
    { method: "GET", path: "/api/drivers" },
    { method: "GET", path: "/api/daily-hours" },
    { method: "GET", path: "/api/timecard/cards" },
    { method: "GET", path: "/api/timecard/punches" },
    { method: "GET", path: "/api/timecard/punches/csv" },
    { method: "GET", path: "/api/devices" },
    { method: "GET", path: "/api/devices/pending" },
    // アルコール検知メールの宛先 (一覧・追加・グループの出し入れ) とテスト送信 (ユーザー決定 2026-12-05)
    { method: "GET", path: "/api/notify/alert-mail" },
    { method: "POST", path: "/api/notify/alert-mail" },
    { method: "PUT", path: `/api/notify/alert-mail/${MID}` },
    { method: "POST", path: "/api/measurements/alert-test" },
    // 名前の無い着信の LINE WORKS の知らせの宛先 (一覧・出し入れ・候補。ユーザー決定 2026-12-20)
    { method: "GET", path: "/api/notify/lineworks-notice" },
    { method: "PUT", path: "/api/notify/lineworks-notice" },
    { method: "GET", path: "/api/notify/lineworks-notice/candidates" },
  ];

  for (const { method, path } of ALLOWED) {
    it(`${method} ${path} を forward する (X-Tenant-ID は JWT の tenant)`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await managerToken(),
          ...(method !== "GET"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe(`https://alc-api.test.example${path}`);
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    });
  }

  it("★ lineworks-notice の group が 1 つでも bug-report なら 403 (不具合報告の宛先は席の鍵に開けない。Refs ippoan/alc-app#1182)", async () => {
    const fetchMock = okFetch();
    const queries = [
      "?group=bug-report",
      "?group=Bug-Report",
      "?group=BUG-REPORT",
      "?group=x&group=bug-report",
      "?group=bug-report&group=x",
      "?group=bug%2Dreport",
      "?group=%42ug-%52eport",
      "?group=%20bug-report%20",
      "?foo=1&group=bug-report",
    ];
    const paths = ["/api/notify/lineworks-notice", "/api/notify/lineworks-notice/candidates"];
    for (const q of queries) {
      for (const { method, path } of [
        { method: "GET", path: paths[0]! },
        { method: "PUT", path: paths[0]! },
        { method: "GET", path: paths[1]! },
      ]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}${q}`, {
            method,
            token: await managerToken(),
            ...(method !== "GET"
              ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
              : {}),
          }),
          env(),
        );
        expect(res.status, `${method} ${path}${q}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("lineworks-notice の group が bug-report でなければ今までどおり forward する (query もそのまま)", async () => {
    const fetchMock = okFetch();
    for (const q of ["?group=unnamed-call", "?group=bug-reports", "?group=bug_report", "?bug-report=1"]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy/api/notify/lineworks-notice${q}`, { method: "GET", token: await managerToken() }),
        env(),
      );
      expect(res.status, q).toBe(200);
    }
    expect(fetchMock.mock.calls.map(([url]) => String(url))).toEqual([
      "https://alc-api.test.example/api/notify/lineworks-notice?group=unnamed-call",
      "https://alc-api.test.example/api/notify/lineworks-notice?group=bug-reports",
      "https://alc-api.test.example/api/notify/lineworks-notice?group=bug_report",
      "https://alc-api.test.example/api/notify/lineworks-notice?bug-report=1",
    ]);
  });

  it("★ 予定・遠隔点呼モニターの口以外は 1 本も通らない (既定拒否 — kiosk の許可表を引き継がない)", async () => {
    const fetchMock = okFetch();
    // kiosk が通せる口を中心に、運行管理者タブの他タブが叩く経路まで並べる。
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      // 全員の顔の特徴量は GET だけ開く (alc-app#1015)。書き込みは閉じたまま
      { method: "PUT", path: "/api/employees/face-data" },
      // 顔の保存は {id} が UUID の形のときだけ (alc-app#975。下の「顔の登録」の describe)
      { method: "PUT", path: "/api/employees/emp-1/face" },
      { method: "POST", path: "/api/tenko/sessions/start" },
      { method: "PUT", path: "/api/tenko/sessions/s-1/alcohol" },
      { method: "GET", path: "/api/measurements" },
      { method: "POST", path: "/api/measurements" },
      { method: "POST", path: "/api/car-inspections/lookup" },
      { method: "GET", path: "/api/files" },
      { method: "POST", path: "/api/scraper/history" },
      { method: "POST", path: "/api/upload" },
      // 予定でも kiosk 側の口 (乗務員ごとの未実施一覧) は運行管理者の表に無い。
      { method: "GET", path: "/api/tenko/schedules/pending/emp-1" },
      // 指静脈は照合データの読み取り 2 本・登録の預け入れ・記録の追加・運行管理者の指での承認だけ。
      // 照合・管理者のログインの承認・1 件の読み取りは開けない
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices" },
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/dev-1" },
      // 入れ替えは POST だけ。別 method・語尾の余りは 403。
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate/extra" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/study-check" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check/extra" },
      { method: "GET", path: "/api/vein/verify-shot" },
      { method: "PUT", path: "/api/vein/verify-shot" },
      { method: "POST", path: "/api/vein/verify-shot/extra" },
      { method: "POST", path: "/api/vein/identify" },
      // 承認は運行管理者の指の 2 本だけ。別 method・語尾の余り・管理者のログインの承認は 403
      { method: "POST", path: "/api/vein/module-templates/pending" },
      { method: "GET", path: "/api/vein/templates/emp-1/approve-by-employee" },
      // 顔の承認は POST だけ・UUID の形だけ。却下・管理者の承認・写真の書き込みは開けない (Refs ippoan/alc-app#1033)
      { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/emp-1/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee/extra" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/reject" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
      { method: "GET", path: "/api/employees/emp-1/face-photo" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee/extra" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve" },
      { method: "GET", path: "/api/vein/templates/emp-1" },
      { method: "GET", path: "/api/vein/templates/pending" },
      // 重複の通知は POST だけ。端末の一時除外 (管理者の口) は端末に開けない (Refs ippoan/alc-app#745)。
      { method: "GET", path: "/api/vein/enroll-collisions" },
      { method: "POST", path: "/api/vein/enroll-collisions/extra" },
      { method: "PUT", path: "/api/vein/enroll-reports" },
      { method: "GET", path: "/api/vein/enroll-reports/extra" },
      // 診断の結果の送信は POST だけ。GET (テナント全体の点数) は開発者の MCP 用で端末に開けない (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports" },
      { method: "PUT", path: "/api/vein/diagnosis-reports" },
      { method: "POST", path: "/api/vein/diagnosis-reports/extra" },
      // 記録の置き換えも POST だけ (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports/replace" },
      { method: "PUT", path: "/api/vein/diagnosis-reports/replace" },
      { method: "POST", path: "/api/vein/diagnosis-reports/replace/extra" },
      { method: "GET", path: "/api/vein/device-sync-reports" },
      { method: "POST", path: "/api/vein/enroll-reports/extra" },
      { method: "POST", path: "/api/vein/device-sync-reports/extra" },
      { method: "GET", path: "/api/vein/device-exclusions" },
      { method: "POST", path: "/api/vein/device-exclusions" },
      { method: "DELETE", path: "/api/vein/device-exclusions/ex-1" },
      // 汎用の宛先・グループの口は開けない (アルコール検知メールの宛先は専用の口だけ)。専用の口も別 method・余りの path は 403
      { method: "GET", path: "/api/notify/recipients" },
      { method: "POST", path: "/api/notify/recipients" },
      { method: "GET", path: "/api/notify/groups" },
      { method: "POST", path: `/api/notify/groups/${MID}/members` },
      { method: "DELETE", path: `/api/notify/alert-mail/${MID}` },
      { method: "PUT", path: "/api/notify/alert-mail" },
      { method: "PUT", path: "/api/notify/alert-mail/not-a-uuid" },
      { method: "PUT", path: `/api/notify/alert-mail/${MID}/x` },
      { method: "POST", path: "/api/notify/lineworks-notice" },
      { method: "DELETE", path: "/api/notify/lineworks-notice" },
      { method: "PUT", path: `/api/notify/lineworks-notice/${MID}` },
      { method: "PUT", path: "/api/notify/lineworks-notice/candidates" },
      { method: "GET", path: "/api/notify/lineworks/users" },
      { method: "GET", path: "/api/measurements/alert-test" },
      { method: "POST", path: "/api/measurements/bp-report-test" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 読み取り専用の画面の口は GET だけ — 書き込み (POST/PUT/PATCH/DELETE) と近い path は 403", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      // 開けた path の書き込み
      { method: "POST", path: "/api/tenko/dashboard" },
      { method: "PUT", path: `/api/measurements/${MID}` },
      { method: "POST", path: `/api/measurements/${MID}` },
      { method: "DELETE", path: `/api/measurements/${MID}` },
      { method: "POST", path: `/api/measurements/${MID}/tenko` },
      { method: "POST", path: `/api/measurements/${MID}/face-photo` },
      { method: "DELETE", path: `/api/measurements/${MID}/video` },
      { method: "POST", path: "/api/tenko/records/csv" },
      { method: "POST", path: "/api/tenko/health-baselines" },
      { method: "PUT", path: `/api/tenko/health-baselines/${MID}` },
      { method: "DELETE", path: `/api/tenko/health-baselines/${MID}` },
      { method: "POST", path: "/api/tenko/equipment-failures" },
      { method: "PUT", path: `/api/tenko/equipment-failures/${MID}` },
      { method: "POST", path: "/api/carrying-items" },
      { method: "PUT", path: `/api/carrying-items/${MID}` },
      { method: "DELETE", path: `/api/carrying-items/${MID}` },
      { method: "POST", path: "/api/drivers" },
      { method: "PUT", path: "/api/daily-hours" },
      { method: "POST", path: "/api/timecard/cards" },
      { method: "DELETE", path: `/api/timecard/cards/${MID}` },
      { method: "POST", path: "/api/timecard/punch" },
      { method: "POST", path: "/api/timecard/punches" },
      { method: "POST", path: "/api/devices" },
      { method: "DELETE", path: `/api/devices/${MID}` },
      { method: "POST", path: `/api/devices/approve/${MID}` },
      { method: "POST", path: `/api/devices/reject/${MID}` },
      { method: "POST", path: "/api/devices/pending" },
      // 近い path (予約語・下位・UUID でない id・別の口)
      { method: "GET", path: "/api/measurements/start" },
      { method: "GET", path: "/api/measurements/alert-test" },
      { method: "GET", path: "/api/measurements/m-1" },
      { method: "GET", path: `/api/measurements/${MID}/tenko` },
      { method: "GET", path: `/api/measurements/${MID}/extra` },
      { method: "GET", path: `/api/tenko/health-baselines/${MID}` },
      { method: "GET", path: `/api/tenko/equipment-failures/${MID}` },
      { method: "GET", path: `/api/tenko/records/${MID}` },
      { method: "POST", path: "/api/tenko/records" },
      { method: "GET", path: `/api/tenko/sessions/${MID}/report-audio/video` },
      { method: "GET", path: `/api/tenko/sessions/${MID}/report-audio/vehicle_road/x` },
      { method: "GET", path: "/api/tenko/sessions/m-1/report-audio/vehicle_road" },
      { method: "POST", path: `/api/tenko/sessions/${MID}/report-audio/vehicle_road` },
      { method: "GET", path: "/api/tenko/webhooks" },
      { method: "GET", path: "/api/tenko/daily-health-status" },
      { method: "GET", path: "/api/carrying-items/x" },
      { method: "GET", path: "/api/car-inspections" },
      { method: "GET", path: "/api/car-inspections/vehicle-categories/x" },
      { method: "GET", path: "/api/daily-hours/x" },
      { method: "GET", path: `/api/daily-hours/${MID}/2026-10-01/segments` },
      { method: "GET", path: "/api/drivers/x" },
      { method: "GET", path: "/api/vehicles" },
      { method: "GET", path: `/api/timecard/cards/${MID}` },
      { method: "GET", path: "/api/timecard/punches/x" },
      { method: "GET", path: "/api/devices/settings/x" },
      { method: "GET", path: `/api/devices/${MID}` },
      { method: "GET", path: "/api/devices/pending/x" },
      { method: "GET", path: "/api/devicesx" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("表にある path でも違う method は 403", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "PUT", path: "/api/tenko/schedules" },
      { method: "DELETE", path: "/api/tenko/schedules" },
      { method: "POST", path: "/api/tenko/schedules/sch-1" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("batch は {id} の pattern にも当たるので GET/PUT/DELETE も通る (rust 側で 405)", async () => {
    const fetchMock = okFetch();
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await handleDeviceDataProxy(
        req("/device-data-proxy/api/tenko/schedules/batch", {
          method,
          token: await managerToken(),
        }),
        env(),
      );
      // `batch` を予約語として除外していない (negative lookahead を足すほどの実害が
      // 無い — 転送先は同じ予定リソースで、rust 側は batch に POST しか生やして
      // いないため 405 が返る)。意図した状態としてここで固定する。
      expect(res.status, method).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("segment が 1 つ多い path は 403", async () => {
    const fetchMock = okFetch();
    for (const path of ["/api/tenko/schedules/sch-1/extra", "/api/tenko/schedules/batch/extra"]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken() }),
        env(),
      );
      expect(res.status, path).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 呼び手が X-Tenant-ID を詐称しても JWT の tenant で上書きされる", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/schedules", {
        method: "GET",
        token: await managerToken(),
        headers: { "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ device-kiosk は予定の CRUD を叩けないまま (KIOSK_ROUTES を広げていない)", async () => {
    const fetchMock = okFetch();
    // 指静脈の照合データの読み取りは、もともと kiosk にも開いている口 (KIOSK_ROUTES と同じ行)
    for (const { method, path } of ALLOWED.filter(r => r.path.startsWith("/api/tenko/schedules"))) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await kioskToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 他 role は運行管理者の path を叩けない (最小権限 — 双方向に広げない)", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/schedules", { method: "GET", token: await deviceToken() }),
      env(),
    );
    expect(res.status).toBe(403);
  });

  it("role を持たない / 未知の role は何も転送できない (既定拒否)", async () => {
    const fetchMock = okFetch();
    const unknown = await signTestJwt(
      { sub: "x", tenant_id: TENANT, role: "device-unknown" },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/schedules", { method: "GET", token: unknown }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // ── 遠隔点呼モニターと IT点呼の受け画面の 7 本 (Refs ippoan/alc-app#387) ──────────
  const MONITOR_ROUTES: ReadonlyArray<{ method: string; path: string }> = [
    { method: "GET", path: "/api/employees" },
    { method: "GET", path: `/api/employees/${MID}` },
    { method: "GET", path: "/api/employees/by-code/E-001" },
    { method: "GET", path: "/api/tenko/sessions" },
    { method: "GET", path: `/api/tenko/sessions/${MID}` },
    { method: "GET", path: `/api/tenko/driver-info/${MID}` },
    { method: "POST", path: `/api/tenko/sessions/${MID}/judgment` },
    // 対面点呼に切り替えた点呼の判定の前の所属の照合
    { method: "GET", path: `/api/tenko/sessions/${MID}/in-person-scope` },
    // 運行管理者の点呼の一覧の取り消し・中断・再開・中断で終了
    { method: "POST", path: `/api/tenko/sessions/${MID}/cancel` },
    { method: "POST", path: `/api/tenko/sessions/${MID}/interrupt` },
    { method: "POST", path: `/api/tenko/sessions/${MID}/resume` },
    { method: "POST", path: `/api/tenko/sessions/${MID}/close-interrupted` },
    // 登録済みの携帯の全員分 (見るだけ)
    { method: "GET", path: "/api/employee-phones/overview" },
    // 席でかざした携帯で運行管理者を決める (値と検算)
    { method: "GET", path: "/api/phone-tenko/values" },
    { method: "POST", path: "/api/phone-tenko/verify" },
    // IT点呼の画面の遠隔点呼の試験が相手の営業所を選ぶ (一覧の GET だけ)
    { method: "GET", path: "/api/tenko/offices" },
    { method: "GET", path: "/api/tenko/phone-calls" },
    { method: "POST", path: "/api/tenko/phone-calls" },
    { method: "POST", path: "/api/tenko/phone-calls/history" },
    { method: "PUT", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
    { method: "PATCH", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
    { method: "DELETE", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555" },
    { method: "GET", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/positions" },
    { method: "GET", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/lineworks-owner" },
    { method: "POST", path: "/api/tenko/phone-calls/11111111-2222-3333-4444-555555555555/link" },
    { method: "GET", path: "/api/tenko/phone-calls/phone-book" },
    { method: "POST", path: "/api/tenko/phone-calls/phone-book" },
    { method: "DELETE", path: "/api/tenko/phone-calls/phone-book/11111111-2222-3333-4444-555555555555" },
    { method: "PUT", path: "/api/tenko/phone-call-phones/02:00:00:00:00:0a" },
    { method: "PUT", path: "/api/tenko/measurement-marks" },
    { method: "POST", path: "/api/tenko/measurement-marks/lookup" },
    { method: "GET", path: "/api/tenko/office-short-names" },
    { method: "PUT", path: "/api/tenko/office-short-names" },
    { method: "GET", path: "/api/tenko/sheet-runs" },
    { method: "PUT", path: "/api/tenko/sheet-runs" },
    { method: "GET", path: "/api/tenko/manager-short-names" },
    { method: "PUT", path: "/api/tenko/manager-short-names" },
    // 遠隔点呼の乗務員ごとの指示事項 (Refs ippoan/alc-app#1317)
    { method: "GET", path: "/api/tenko/instruction-history" },
    { method: "GET", path: "/api/tenko/employee-instructions" },
    { method: "POST", path: "/api/tenko/employee-instructions" },
    { method: "PUT", path: `/api/tenko/employee-instructions/${MID}` },
    { method: "DELETE", path: `/api/tenko/employee-instructions/${MID}` },
    // 運行管理者の勤務割 (Refs ippoan/alc-app#1196)
    { method: "GET", path: "/api/tenko/manager-shifts" },
    { method: "POST", path: "/api/tenko/manager-shifts" },
    { method: "PUT", path: `/api/tenko/manager-shifts/${MID}` },
    { method: "DELETE", path: `/api/tenko/manager-shifts/${MID}` },
    { method: "POST", path: "/api/tenko/manager-shift-groups" },
    { method: "PUT", path: `/api/tenko/manager-shift-groups/${MID}` },
    { method: "DELETE", path: `/api/tenko/manager-shift-groups/${MID}` },
    { method: "GET", path: "/api/tenko/manager-roster" },
    { method: "PUT", path: "/api/tenko/manager-roster" },
    // 運行の一覧 (点呼簿 (Excel) が運行の時間帯で車両の行を決める。Refs ippoan/alc-app#1214)
    { method: "GET", path: "/api/operations" },
    // 位置のログの読み取り 3 口 (点呼簿 (Excel) の車両の行に動態を出す。Refs ippoan/alc-app#1214)
    { method: "GET", path: "/api/dtako-logs/by-date-range" },
    { method: "GET", path: "/api/dtako-logs/current" },
    { method: "GET", path: "/api/dtako-logs/added" },
    // 運行管理者の点呼タブの表 (管理画面と同じ点呼の表。一覧の GET だけ)
    { method: "GET", path: "/api/hub/measurements" },
  ];

  for (const { method, path } of MONITOR_ROUTES) {
    it(`運行管理者の鍵: 遠隔点呼モニターの ${method} ${path} は backend へ転送される`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await managerToken(),
          ...(method !== "GET"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${path}`);
    });
  }

  it("運行管理者の鍵: GET /api/employees/face-data (全員の顔の特徴量) は 200 で転送される (alc-app#1015)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees/face-data", { method: "GET", token: await managerToken() }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]![0])).toBe("https://alc-api.test.example/api/employees/face-data");
  });

  it("運行管理者の鍵: /api/employees/face-data の書き込み (PUT/POST/DELETE) は 403", async () => {
    const fetchMock = okFetch();
    for (const method of ["PUT", "POST", "DELETE"]) {
      const res = await handleDeviceDataProxy(
        req("/device-data-proxy/api/employees/face-data", {
          method,
          token: await managerToken(),
          ...(method !== "DELETE"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, method).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵 (開発用でない): GET /api/tenko/sessions (一覧) は転送され、X-Device-Dev は付かない", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/sessions", { method: "GET", token: await managerToken() }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]![0])).toBe("https://alc-api.test.example/api/tenko/sessions");
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h).not.toHaveProperty("X-Device-Dev");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
  });

  it("運行管理者の鍵: GET /api/devices/settings/<id> は 403", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy/api/devices/settings/${MID}`, { method: "GET", token: await managerToken() }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵: 判定の path を GET で叩くと 403 (判定は POST だけ)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy/api/tenko/sessions/${MID}/judgment`, {
        method: "GET",
        token: await managerToken(),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵: 取り消し・中断・再開・中断で終了は UUID の {id} の POST だけ (自己再開・UUID でない id・GET は 403)", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ["POST", `/api/tenko/sessions/${MID}/self-resume`],
      ["PUT", `/api/tenko/sessions/${MID}/escalate-remote`],
      ["POST", "/api/tenko/sessions/not-a-uuid/cancel"],
      ["POST", `/api/tenko/sessions/${MID}/cancelx`],
      ["GET", `/api/tenko/sessions/${MID}/resume`],
      ["GET", `/api/tenko/sessions/${MID}/close-interrupted`],
      ["POST", "/api/tenko/sessions/not-a-uuid/close-interrupted"],
      ["POST", `/api/tenko/sessions/${MID}/close-interrupted/`],
    ] as const) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await managerToken(),
          ...(method === "POST"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵: 勤務割は表の method と UUID の {id} だけ (別 method・UUID でない id・余りの path は 403)", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ["DELETE", "/api/tenko/instruction-history"],
      ["PUT", "/api/tenko/employee-instructions"],
      ["GET", `/api/tenko/employee-instructions/${MID}`],
      ["DELETE", "/api/tenko/employee-instructions/not-a-uuid"],
      ["PUT", "/api/tenko/manager-shifts"],
      ["DELETE", "/api/tenko/manager-shifts"],
      ["GET", `/api/tenko/manager-shifts/${MID}`],
      ["POST", `/api/tenko/manager-shifts/${MID}`],
      ["PUT", "/api/tenko/manager-shifts/x"],
      ["DELETE", "/api/tenko/manager-shifts/not-a-uuid"],
      ["PUT", `/api/tenko/manager-shifts/${MID}/x`],
      ["PUT", `/api/tenko/manager-shifts/${MID}/`],
      ["GET", "/api/tenko/manager-shift-groups"],
      ["PUT", "/api/tenko/manager-shift-groups"],
      ["DELETE", "/api/tenko/manager-shift-groups"],
      ["GET", `/api/tenko/manager-shift-groups/${MID}`],
      ["POST", `/api/tenko/manager-shift-groups/${MID}`],
      ["PUT", "/api/tenko/manager-shift-groups/x"],
      ["DELETE", "/api/tenko/manager-shift-groups/not-a-uuid"],
      ["PUT", `/api/tenko/manager-shift-groups/${MID}/x`],
      ["PUT", `/api/tenko/manager-shift-groups/${MID}/`],
      ["POST", "/api/tenko/manager-roster"],
      ["DELETE", "/api/tenko/manager-roster"],
      ["GET", "/api/tenko/manager-roster/x"],
      ["POST", "/api/operations"],
      ["DELETE", "/api/operations"],
      ["GET", "/api/operations/2610010800000000001"],
      ["DELETE", "/api/operations/2610010800000000001"],
      ["GET", "/api/operations/calendar"],
      ["GET", "/api/operationsx"],
      ["POST", "/api/dtako-logs/by-date-range"],
      ["POST", "/api/dtako-logs/current"],
      ["GET", "/api/dtako-logs/current/select"],
      ["GET", "/api/dtako-logs/by-date"],
      ["POST", "/api/dtako-logs/bulk"],
      ["GET", "/api/dtako-logs/currentx"],
    ] as const) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await managerToken(),
          ...(method === "POST" || method === "PUT"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵: GET /api/tenko/manager-roster は query 付きのまま転送される", async () => {
    const fetchMock = okFetch();
    const path = "/api/tenko/manager-roster?from=2026-12-01&to=2026-12-31";
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken() }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${path}`);
  });

  it("運行管理者の鍵: UUID でない {id} (emp-1 / start 等) は 403、segment 過多も 403", async () => {
    const fetchMock = okFetch();
    for (const path of [
      "/api/employees/emp-1",
      "/api/tenko/sessions/start",
      `/api/employees/${MID}/face`,
      `/api/tenko/sessions/${MID}/extra`,
    ]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken() }),
        env(),
      );
      expect(res.status, path).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者の鍵 (dev_device: true): 記録簿の分岐は kiosk だけ (1 件は 403。一覧・csv は席の読み取りの表で通る)", async () => {
    const fetchMock = okFetch();
    const token = await signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_TENKO_MANAGER, dev_device: true },
      TEST_JWT_SECRET,
    );
    const one = await handleDeviceDataProxy(
      req(`/device-data-proxy/api/tenko/records/${MID}`, { method: "GET", token }),
      env(),
    );
    expect(one.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
    // csv (オーナー決定 2026-10-31) と一覧 (測定詳細の指示事項。Refs yhonda-ohishi-alc/alc-app#676) は
    // TENKO_MANAGER_ROUTES の読み取り専用の画面の口
    for (const path of ["/api/tenko/records/csv", "/api/tenko/records"]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token }),
        env(),
      );
      expect(res.status, path).toBe(200);
    }
  });
});

describe("dev キオスクの記録簿 GET (Refs ippoan/alc-app#387)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const RID = "33333333-3333-3333-3333-333333333333";
  const RECORD_PATHS = ["/api/tenko/records", "/api/tenko/records/csv", `/api/tenko/records/${RID}`];

  async function kioskToken(claims: Record<string, unknown> = {}): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, ...claims },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  for (const path of RECORD_PATHS) {
    it(`dev_device: true のキオスク: GET ${path} は通り、backend への要求に X-Device-Dev: 1 が付く`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await kioskToken({ dev_device: true }) }),
        env(),
      );
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${path}`);
      const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
      expect(h["X-Device-Dev"]).toBe("1");
      expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_KIOSK);
    });

    it(`dev_device なしのキオスク: GET ${path} は 403 (本番のキオスクには開かない)`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await kioskToken() }),
        env(),
      );
      expect(res.status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  const ADMIN_READ_PATHS = ["/api/hub/measurements", "/api/devices", "/api/devices/pending", "/api/tenko-call/drivers"];

  for (const path of ADMIN_READ_PATHS) {
    it(`dev_device: true のキオスク: GET ${path} は通り (query 付きでも)、X-Device-Dev: 1 が付く`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}?limit=5`, { method: "GET", token: await kioskToken({ dev_device: true }) }),
        env(),
      );
      expect(res.status).toBe(200);
      expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${path}?limit=5`);
      const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
      expect(h["X-Device-Dev"]).toBe("1");
    });

    it(`dev でないキオスクの鍵: GET ${path} は 403 のまま`, async () => {
      const fetchMock = okFetch();
      for (const claims of [{}, { dev_device: false }, { dev_device: "1" }]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "GET", token: await kioskToken(claims) }),
          env(),
        );
        expect(res.status, `${JSON.stringify(claims)} ${path}`).toBe(403);
      }
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it(`dev_device: true のキオスク: POST ${path} と ${path}/x は 403 (GET の完全一致だけ)`, async () => {
      const fetchMock = okFetch();
      const token = await kioskToken({ dev_device: true });
      const post = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "POST", token }),
        env(),
      );
      const deep = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}/x`, { method: "GET", token }),
        env(),
      );
      expect(post.status).toBe(403);
      expect(deep.status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("dev_device が false / 文字列 \"1\" のキオスク: 記録簿 GET は 403", async () => {
    const fetchMock = okFetch();
    for (const dev of [false, "1"]) {
      for (const path of RECORD_PATHS) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "GET", token: await kioskToken({ dev_device: dev }) }),
          env(),
        );
        expect(res.status, `${String(dev)} ${path}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("dev_device: true のキオスク: POST /api/tenko/records は 403 (記録簿は GET だけ)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/records", { method: "POST", token: await kioskToken({ dev_device: true }) }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("dev_device: true のキオスク: POST /api/tenko/sessions/<id>/judgment は 403 (キオスクに判定は開かない)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy/api/tenko/sessions/${RID}/judgment`, {
        method: "POST",
        token: await kioskToken({ dev_device: true }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("dev_device: true のキオスク: 記録簿以外の未許可 path (segment 過多) は 403", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy/api/tenko/records/${RID}/extra`, {
        method: "GET",
        token: await kioskToken({ dev_device: true }),
      }),
      env(),
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("既存の kiosk の口は dev_device の有無に関わらず従来どおり通る", async () => {
    const fetchMock = okFetch();
    for (const claims of [{}, { dev_device: true }]) {
      const res = await handleDeviceDataProxy(
        req("/device-data-proxy/api/employees", { method: "GET", token: await kioskToken(claims) }),
        env(),
      );
      expect(res.status).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});

describe("運行管理者の鍵のセッション一覧 GET (開発用の鍵に限らない、Refs ippoan/alc-app#387)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const SID = "22222222-2222-2222-2222-222222222222";
  const LIST = "/api/tenko/sessions";

  async function tokenFor(role: string, claims: Record<string, unknown> = {}): Promise<string> {
    return signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role, ...claims },
      TEST_JWT_SECRET,
    );
  }

  const managerToken = (claims: Record<string, unknown> = {}) => tokenFor(DEVICE_ROLE_TENKO_MANAGER, claims);

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  it("dev_device: true の運行管理者の鍵: GET /api/tenko/sessions は通り、X-Device-Dev: 1 と role が付く", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${LIST}`, { method: "GET", token: await managerToken({ dev_device: true }) }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${LIST}`);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Device-Dev"]).toBe("1");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("dev_device: true の運行管理者の鍵: query 付きでも通り、query はそのまま転送される", async () => {
    const fetchMock = okFetch();
    const query = "?tenko_method=it&judgment_pending=true";
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${LIST}${query}`, { method: "GET", token: await managerToken({ dev_device: true }) }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${LIST}${query}`);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Device-Dev"]).toBe("1");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
  });

  it("dev_device なしの運行管理者の鍵: GET /api/tenko/sessions は通る (query 付きでも)。X-Device-Dev は付かず、role と tenant が付く", async () => {
    const fetchMock = okFetch();
    for (const path of [LIST, `${LIST}?tenko_method=it&judgment_pending=true`]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken() }),
        env(),
      );
      expect(res.status, path).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(String(fetchMock.mock.calls[1]![0])).toBe(
      `https://alc-api.test.example${LIST}?tenko_method=it&judgment_pending=true`,
    );
    for (const call of fetchMock.mock.calls) {
      const h = (call[1] as RequestInit).headers as Record<string, string>;
      expect(h).not.toHaveProperty("X-Device-Dev");
      expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    }
  });

  it("dev_device が true 以外 (false / \"true\" / \"1\" / 1 / null) の運行管理者の鍵: 一覧は通るが X-Device-Dev は付かない", async () => {
    const fetchMock = okFetch();
    for (const dev of [false, "true", "1", 1, null]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${LIST}`, { method: "GET", token: await managerToken({ dev_device: dev }) }),
        env(),
      );
      expect(res.status, JSON.stringify(dev)).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(5);
    for (const call of fetchMock.mock.calls) {
      const h = (call[1] as RequestInit).headers as Record<string, string>;
      expect(h).not.toHaveProperty("X-Device-Dev");
    }
  });

  // 取り消し・中断・再開 (`…/cancel`・`…/interrupt`・`…/resume`) は運行管理者の点呼の一覧のために席の鍵すべてへ開けた
  // (範囲は alc-measurements-worker が判定と同じに絞る。2026-11-02 ユーザー決定)。自己再開は開けない
  it("★ 開発用でない運行管理者の鍵に増えた口は一覧の GET だけ (start / PUT / 自己再開 / 末尾スラッシュ / 記録簿の 1 件は 403)", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: LIST },
      { method: "PUT", path: LIST },
      { method: "DELETE", path: LIST },
      { method: "GET", path: `${LIST}/` },
      { method: "GET", path: `${LIST}/start` },
      { method: "POST", path: `${LIST}/start` },
      { method: "PUT", path: `${LIST}/${SID}/alcohol` },
      { method: "PUT", path: `${LIST}/${SID}/report` },
      { method: "POST", path: `${LIST}/${SID}/self-resume` },
      { method: "POST", path: "/api/tenko/dashboard" },
      { method: "GET", path: `/api/tenko/records/${SID}` },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 開発用でないキオスクの鍵に、開発用の記録の口 (/api/tenko/records…) は 403 のまま", async () => {
    const fetchMock = okFetch();
    for (const path of ["/api/tenko/records", "/api/tenko/records/csv", `/api/tenko/records/${SID}`]) {
      for (const claims of [{}, { dev_device: false }, { dev_device: "1" }]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "GET", token: await tokenFor(DEVICE_ROLE_KIOSK, claims) }),
          env(),
        );
        expect(res.status, `${path} ${JSON.stringify(claims)}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("dev_device: true の運行管理者の鍵でも、表に無い口は 403 (開くのは一覧の GET だけ)", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: LIST },
      { method: "PUT", path: LIST },
      { method: "DELETE", path: LIST },
      { method: "GET", path: `${LIST}/start` },
      { method: "POST", path: `${LIST}/start` },
      { method: "GET", path: `${LIST}/` },
      { method: "GET", path: `${LIST}/${SID}/extra` },
      { method: "POST", path: "/api/tenko/dashboard" },
      { method: "PUT", path: "/api/employees/face-data" },
      { method: "GET", path: `/api/devices/settings/${SID}` },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken({ dev_device: true }) }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("既存の運行管理者の口は dev_device の有無に関わらず従来どおり通る", async () => {
    const fetchMock = okFetch();
    for (const claims of [{}, { dev_device: true }]) {
      for (const path of ["/api/tenko/schedules", `${LIST}/${SID}`]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken(claims) }),
          env(),
        );
        expect(res.status, path).toBe(200);
      }
    }
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it("dev のキオスクの鍵の挙動は変わらない (記録簿 GET は通る、一覧は KIOSK_ROUTES で dev に関わらず通る)", async () => {
    const fetchMock = okFetch();
    const records = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/records", {
        method: "GET",
        token: await tokenFor(DEVICE_ROLE_KIOSK, { dev_device: true }),
      }),
      env(),
    );
    expect(records.status).toBe(200);
    for (const claims of [{}, { dev_device: true }]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${LIST}`, { method: "GET", token: await tokenFor(DEVICE_ROLE_KIOSK, claims) }),
        env(),
      );
      expect(res.status).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(3);
    // dev でないキオスクには記録簿を開かないまま。
    const closed = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/records", { method: "GET", token: await tokenFor(DEVICE_ROLE_KIOSK) }),
      env(),
    );
    expect(closed.status).toBe(403);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("dev_device: true でも、追加の表を持たない role (測定台 / dtako ingest) には一覧も記録簿も開かない", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_BP_STATION, DEVICE_ROLE_DTAKO_INGEST]) {
      for (const path of [LIST, "/api/tenko/records"]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method: "GET", token: await tokenFor(role, { dev_device: true }) }),
          env(),
        );
        expect(res.status, `${role} ${path}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("運行管理者の鍵のカード照会 POST /api/timecard/cards/lookup (Refs ippoan/alc-app#387)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const CID = "33333333-3333-3333-3333-333333333333";
  const LOOKUP = "/api/timecard/cards/lookup";
  const BODY = JSON.stringify({ card_id: "0123456789abcdef" });

  async function tokenFor(role: string, claims: Record<string, unknown> = {}): Promise<string> {
    return signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role, ...claims },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  function post(path: string, token: string): Request {
    return req(`/device-data-proxy${path}`, {
      method: "POST",
      token,
      headers: { "content-type": "application/json" },
      body: BODY,
    });
  }

  it("開発用でない運行管理者の鍵: 転送される (body・role・tenant が付き、X-Device-Dev は付かない)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(post(LOOKUP, await tokenFor(DEVICE_ROLE_TENKO_MANAGER)), env());
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe(`https://alc-api.test.example${LOOKUP}`);
    expect((init as RequestInit).method).toBe("POST");
    expect(await new Response((init as RequestInit).body).text()).toBe(BODY);
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
    expect(h["Content-Type"]).toBe("application/json");
    expect(h).not.toHaveProperty("X-Device-Dev");
  });

  it("開発用の運行管理者の鍵 (dev_device: true): 転送され、X-Device-Dev: 1 が付く", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      post(LOOKUP, await tokenFor(DEVICE_ROLE_TENKO_MANAGER, { dev_device: true })),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]![0])).toBe(`https://alc-api.test.example${LOOKUP}`);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Device-Dev"]).toBe("1");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ キオスクの鍵には開く: backend へ中継される (開発用でも。body・role・tenant が付く)", async () => {
    const fetchMock = okFetch();
    for (const claims of [{}, { dev_device: true }]) {
      fetchMock.mockClear();
      const res = await handleDeviceDataProxy(post(LOOKUP, await tokenFor(DEVICE_ROLE_KIOSK, claims)), env());
      expect(res.status, JSON.stringify(claims)).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe(`https://alc-api.test.example${LOOKUP}`);
      expect((init as RequestInit).method).toBe("POST");
      expect(await new Response((init as RequestInit).body).text()).toBe(BODY);
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["X-Tenant-ID"]).toBe(TENANT);
      expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_KIOSK);
    }
  });

  it("★ キオスクの鍵: 要求の X-Tenant-ID を信じず、JWT の claim の tenant が backend へ渡る", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${LOOKUP}`, {
        method: "POST",
        token: await tokenFor(DEVICE_ROLE_KIOSK),
        headers: { "content-type": "application/json", "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
        body: BODY,
      }),
      env(),
    );
    expect(res.status).toBe(200);
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });

  it("★ キオスクの鍵でも、lookup の別 method (GET・PUT)・末尾スラッシュ・余分な segment は 403", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "GET", path: LOOKUP },
      { method: "PUT", path: LOOKUP },
      { method: "POST", path: `${LOOKUP}/` },
      { method: "POST", path: `${LOOKUP}/${CID}` },
      { method: "POST", path: `/x${LOOKUP}` },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await tokenFor(DEVICE_ROLE_KIOSK) }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 測定台の鍵には開かない (開発用でも 403 のまま)", async () => {
    const fetchMock = okFetch();
    for (const claims of [{}, { dev_device: true }]) {
      const res = await handleDeviceDataProxy(post(LOOKUP, await tokenFor(DEVICE_ROLE_BP_STATION, claims)), env());
      expect(res.status, JSON.stringify(claims)).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ カードの書き込み・打刻の書き込み・lookup の GET/PUT/DELETE・末尾スラッシュは 403 のまま (台帳と打刻の GET は読み取り専用の画面の口)", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: "/api/timecard/cards" },
      { method: "POST", path: "/api/timecard/cards/bulk" },
      { method: "GET", path: `/api/timecard/cards/${CID}` },
      { method: "DELETE", path: `/api/timecard/cards/${CID}` },
      { method: "POST", path: "/api/timecard/punch" },
      { method: "POST", path: "/api/timecard/punches" },
      { method: "GET", path: LOOKUP },
      { method: "PUT", path: LOOKUP },
      { method: "DELETE", path: LOOKUP },
      { method: "POST", path: `${LOOKUP}/` },
      { method: "POST", path: `${LOOKUP}/${CID}` },
      { method: "POST", path: `/x${LOOKUP}` },
    ];
    for (const claims of [{}, { dev_device: true }]) {
      for (const { method, path } of cases) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method, token: await tokenFor(DEVICE_ROLE_TENKO_MANAGER, claims) }),
          env(),
        );
        expect(res.status, `${method} ${path} ${JSON.stringify(claims)}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("device-bp-station role (血圧測定台、Refs ippoan/alc-app#353)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function bpToken(): Promise<string> {
    return signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_BP_STATION },
      TEST_JWT_SECRET,
    );
  }

  async function kioskToken(): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
      TEST_JWT_SECRET,
    );
  }

  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  // ★ BP_STATION_ROUTES の全行を method + path で固定する (表駆動)。
  const ALLOWED: ReadonlyArray<{ method: string; path: string }> = [
    { method: "POST", path: "/api/employees/lookup" },
    // 指静脈の登録画面で、社員番号のキーパッドから乗務員を選ぶ (Refs ippoan/alc-app#436)。
    { method: "GET", path: "/api/employees/by-code/1234" },
    { method: "GET", path: "/api/employees/face-data" },
    { method: "POST", path: "/api/measurements/start" },
    // 静脈認証が通った直後の血圧の回数の問い合わせ (Refs ippoan/alc-app#676)。
    { method: "GET", path: "/api/measurements/bp-count" },
    { method: "PUT", path: "/api/measurements/m-1" },
    // 点呼の確定 (結果カードの IT点呼 / 終了)。測定台として登録した端末でも同じ画面になる (Refs ippoan/alc-app#436)。
    { method: "POST", path: "/api/measurements/m-1/tenko" },
    // 血圧測定タブの指静脈登録 (Refs ippoan/alc-app#437)。
    { method: "PUT", path: "/api/vein/templates/emp-1" },
    // 指静脈の登録・照合・同期は測定台も端末のモジュールで行う (Refs ippoan/alc-app#436)。
    { method: "PUT", path: "/api/vein/templates/emp-1/module" },
    // ほかの端末で撮った記録の追加 (Refs ippoan/alc-app#558)。
    { method: "PUT", path: "/api/vein/templates/emp-1/module/devices" },
    // 照合が通った後の 1 本で一番古い 1 本を入れ替える。
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate" },
    { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check" },
    // 本人が決まった照合のあとの 1:1 の確かめ (Refs ippoan/alc-app-s3#352)。
    { method: "POST", path: "/api/vein/verify-shot" },
    { method: "POST", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の登録の失敗の履歴 (読み取り。Refs ippoan/alc-app-s3#390)。
    { method: "GET", path: "/api/vein/enroll-reports" },
    // 指静脈の診断の「結果を送信」(書くだけ。Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports" },
    // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (Refs ippoan/alc-app-s3#390)。
    { method: "POST", path: "/api/vein/diagnosis-reports/replace" },
    { method: "POST", path: "/api/vein/device-sync-reports" },
    { method: "GET", path: "/api/vein/module-templates" },
    // 運行管理者の照合による承認 (Refs ippoan/alc-app#436)。
    { method: "GET", path: "/api/vein/module-templates/pending" },
    { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee" },
    // 未承認の顔の承認と、承認する前に見る登録の顔写真 (Refs ippoan/alc-app#1033)
    { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
    { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
    // 照合で当たった乗務員を引く。{id} は UUID の形だけ (下で UUID 以外は 403)。
    { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e" },
  ];

  for (const { method, path } of ALLOWED) {
    it(`${method} ${path} を forward する (X-Tenant-ID は JWT の tenant)`, async () => {
      const fetchMock = okFetch();
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await bpToken(),
          ...(method !== "GET"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe(`https://alc-api.test.example${path}`);
      const h = (init as RequestInit).headers as Record<string, string>;
      expect(h["X-Tenant-ID"]).toBe(TENANT);
    });
  }

  it("★ 表に無い method+path は 403 (既定拒否 — kiosk の許可表を引き継がない)", async () => {
    const fetchMock = okFetch();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      // 表にある path でも method 違い。
      { method: "GET", path: "/api/measurements/m-1" },
      { method: "DELETE", path: "/api/employees/lookup" },
      { method: "PUT", path: "/api/employees/face-data" },
      { method: "GET", path: "/api/measurements/start" },
      // 血圧の回数の問い合わせは GET だけ。下位 path の余りも 403。
      { method: "POST", path: "/api/measurements/bp-count" },
      { method: "GET", path: "/api/measurements/bp-count/x" },
      // 社員番号の照会は GET だけ。別 method・下位 path の余りは 403。
      { method: "POST", path: "/api/employees/by-code/1234" },
      { method: "PUT", path: "/api/employees/by-code/1234" },
      { method: "DELETE", path: "/api/employees/by-code/1234" },
      { method: "GET", path: "/api/employees/by-code" },
      { method: "GET", path: "/api/employees/by-code/1234/x" },
      // アルコール検知メールの宛先とテスト送信は運行管理者席の鍵だけ
      { method: "GET", path: "/api/notify/alert-mail" },
      { method: "GET", path: "/api/notify/lineworks-notice" },
      { method: "GET", path: "/api/notify/lineworks-notice/candidates" },
      { method: "POST", path: "/api/measurements/alert-test" },
      // kiosk が通せる他の口 (測定台には要らない)。
      { method: "GET", path: "/api/employees" },
      { method: "POST", path: "/api/employees/inspection" },
      { method: "GET", path: "/api/employees/emp-1" },
      { method: "GET", path: "/api/measurements" },
      { method: "POST", path: "/api/measurements" },
      // 点呼の確定は POST だけ。別 method・下位 path の余りは 403。
      { method: "GET", path: "/api/measurements/m-1/tenko" },
      { method: "PUT", path: "/api/measurements/m-1/tenko" },
      { method: "POST", path: "/api/measurements/m-1/tenko/x" },
      { method: "GET", path: "/api/tenko/dashboard" },
      { method: "GET", path: "/api/timecard/punches" },
      // 端末レコードを持たないので settings は呼ばれない口 (表に入れていない)。
      { method: "GET", path: "/api/devices/settings/dev-1" },
      // 乗務員の引き当ては UUID の形だけ。
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e" },
      { method: "DELETE", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e" },
      { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face" },
      // 指静脈: 登録 (PUT)・モジュール記録の 2 本以外は kiosk だけに開けた口か、どの端末にも無い口 (削除)。
      { method: "DELETE", path: "/api/vein/templates/emp-1" },
      { method: "GET", path: "/api/vein/templates/emp-1" },
      { method: "PUT", path: "/api/vein/templates" },
      { method: "PUT", path: "/api/vein/templates/emp-1/extra" },
      { method: "GET", path: "/api/vein/templates" },
      { method: "POST", path: "/api/vein/identify" },
      // モジュール記録は PUT / GET の 2 本だけ。別 method・下位 path の余りは 403。
      { method: "GET", path: "/api/vein/templates/emp-1/module" },
      { method: "POST", path: "/api/vein/templates/emp-1/module" },
      { method: "PUT", path: "/api/vein/templates/emp-1/module/extra" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices" },
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/dev-1" },
      // 入れ替えは POST だけ。別 method・語尾の余りは 403。
      { method: "PUT", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/rotate" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/rotate/extra" },
      { method: "GET", path: "/api/vein/templates/emp-1/module/devices/study-check" },
      { method: "POST", path: "/api/vein/templates/emp-1/module/devices/study-check/extra" },
      { method: "GET", path: "/api/vein/verify-shot" },
      { method: "PUT", path: "/api/vein/enroll-reports" },
      { method: "GET", path: "/api/vein/enroll-reports/extra" },
      // 診断の結果の送信は POST だけ。GET (テナント全体の点数) は開発者の MCP 用で端末に開けない (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports" },
      { method: "PUT", path: "/api/vein/diagnosis-reports" },
      { method: "POST", path: "/api/vein/diagnosis-reports/extra" },
      // 記録の置き換えも POST だけ (Refs ippoan/alc-app-s3#390)。
      { method: "GET", path: "/api/vein/diagnosis-reports/replace" },
      { method: "PUT", path: "/api/vein/diagnosis-reports/replace" },
      { method: "POST", path: "/api/vein/diagnosis-reports/replace/extra" },
      { method: "GET", path: "/api/vein/device-sync-reports" },
      { method: "PUT", path: "/api/vein/verify-shot" },
      { method: "POST", path: "/api/vein/verify-shot/extra" },
      { method: "POST", path: "/api/vein/module-templates" },
      { method: "GET", path: "/api/vein/module-templates/emp-1" },
      // 承認: 管理者のログインの口 (pending / approve) は端末に開けない。照合による承認は別 method・余りの path を 403。
      { method: "GET", path: "/api/vein/templates/pending" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve" },
      { method: "POST", path: "/api/vein/module-templates/pending" },
      { method: "GET", path: "/api/vein/templates/emp-1/approve-by-employee" },
      // 顔の承認は POST だけ・UUID の形だけ。却下・管理者の承認・写真の書き込みは開けない (Refs ippoan/alc-app#1033)
      { method: "GET", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/emp-1/face/approve-by-employee" },
      { method: "POST", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve-by-employee/extra" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/approve" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face/reject" },
      { method: "PUT", path: "/api/employees/0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e/face-photo" },
      { method: "GET", path: "/api/employees/emp-1/face-photo" },
      { method: "PUT", path: "/api/vein/templates/emp-1/approve-by-employee" },
      { method: "POST", path: "/api/vein/templates/emp-1/approve-by-employee/extra" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await bpToken() }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 指静脈の承認待ち一覧・承認はどの端末の鍵でも 403 (管理者のログインだけ、Refs ippoan/alc-app#436)", async () => {
    const fetchMock = okFetch();
    const tokens = [
      await bpToken(),
      await kioskToken(),
      await signTestJwt(
        { sub: "device-kiosk-dev", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, dev_device: true },
        TEST_JWT_SECRET,
      ),
      await signTestJwt(
        { sub: "alarm:cafebabecafebabe", tenant_id: TENANT, role: DEVICE_ROLE_TENKO_MANAGER },
        TEST_JWT_SECRET,
      ),
    ];
    for (const token of tokens) {
      for (const { method, path } of [
        { method: "GET", path: "/api/vein/templates/pending" },
        { method: "POST", path: "/api/vein/templates/emp-1/approve" },
      ]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, {
            method,
            token,
            ...(method !== "GET"
              ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
              : {}),
          }),
          env(),
        );
        expect(res.status, `${method} ${path}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("device-kiosk の許可表は BP_STATION_ROUTES 追加で変わらない (退行検知)", async () => {
    // BP_STATION_ROUTES の各行は KIOSK_ROUTES にも元から含まれる (両 role とも
    // 呼ぶ口)。ここでは KIOSK_ROUTES 側の table が新設した METHOD_ROUTE_TABLES
    // エントリの影響を受けず今までどおり通ることだけを固定する。
    const fetchMock = okFetch();
    for (const { method, path } of [
      { method: "POST", path: "/api/measurements/start" },
      { method: "PUT", path: "/api/measurements/m-1" },
    ]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, {
          method,
          token: await kioskToken(),
          ...(method !== "GET"
            ? { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }
            : {}),
        }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("★ 他 role は測定台の path を叩けない (最小権限 — 双方向に広げない)", async () => {
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees/lookup", {
        method: "POST",
        token: await deviceToken(),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      }),
      env(),
    );
    expect(res.status).toBe(403);
  });

  it("★ 呼び手が X-Tenant-ID を詐称しても JWT の tenant で上書きされる", async () => {
    const fetchMock = okFetch();
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees/face-data", {
        method: "GET",
        token: await bpToken(),
        headers: { "X-Tenant-ID": "99999999-9999-9999-9999-999999999999" },
      }),
      env(),
    );
    const h = (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
  });
});

describe("X-Device-Dev / X-Device-Role ヘッダ転送 (Refs ippoan/alc-app#387)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function kioskToken(claims: Record<string, unknown> = {}): Promise<string> {
    return signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, ...claims },
      TEST_JWT_SECRET,
    );
  }

  async function forwardedHeaders(
    token: string,
    headers?: Record<string, string>,
  ): Promise<Record<string, string>> {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { method: "GET", token, headers }),
      env(),
    );
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  it("dev_device claim ありなら X-Device-Dev: 1 と X-Device-Role (token の role) を付けて転送する", async () => {
    const h = await forwardedHeaders(await kioskToken({ dev_device: true }));
    expect(h["X-Device-Dev"]).toBe("1");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_KIOSK);
  });

  it("dev_device claim なしなら X-Device-Dev は付かず、X-Device-Role は付く", async () => {
    const h = await forwardedHeaders(await kioskToken());
    expect(h).not.toHaveProperty("X-Device-Dev");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_KIOSK);
  });

  it("dev_device claim が true 以外 (false / 文字列) なら X-Device-Dev は付かない", async () => {
    expect(await forwardedHeaders(await kioskToken({ dev_device: false }))).not.toHaveProperty("X-Device-Dev");
    expect(await forwardedHeaders(await kioskToken({ dev_device: "1" }))).not.toHaveProperty("X-Device-Dev");
  });

  it("★ client が X-Device-Dev: 1 と X-Device-Role: device-tenko-manager を付けても、claim の無い token なら X-Device-Dev は無く、X-Device-Role は token の role", async () => {
    const h = await forwardedHeaders(await kioskToken(), {
      "X-Device-Dev": "1",
      "X-Device-Role": DEVICE_ROLE_TENKO_MANAGER,
    });
    expect(h).not.toHaveProperty("X-Device-Dev");
    expect(h["X-Device-Role"]).toBe(DEVICE_ROLE_KIOSK);
  });
});

describe("X-Device-Id ヘッダ転送 (token の sub を下流へ渡す, Refs ippoan/alc-app#436)", () => {
  beforeEach(() => vi.restoreAllMocks());

  async function tokenWithSub(sub: unknown): Promise<string> {
    return signTestJwt(
      { ...(sub === undefined ? {} : { sub }), tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
      TEST_JWT_SECRET,
    );
  }

  // Cloud Run 経路 (GET /api/employees)
  async function cloudRunHeaders(token: string, headers?: Record<string, string>) {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("ok", { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/employees", { method: "GET", token, headers }),
      env(),
    );
    return (fetchMock.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  }

  // Service Binding 経路 (PUT /api/vein/templates/{id})
  async function bindingHeaders(token: string, headers?: Record<string, string>) {
    const binding = { fetch: vi.fn(async (): Promise<Response> => new Response("from-binding")) };
    await handleDeviceDataProxy(
      req("/device-data-proxy/api/vein/templates/emp-1", {
        method: "PUT",
        token,
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify({}),
      }),
      env({ ALC_VEIN: binding as unknown as Fetcher }),
    );
    expect(binding.fetch).toHaveBeenCalledTimes(1);
    const init = (binding.fetch.mock.calls[0] as unknown as [string, RequestInit])[1];
    return init.headers as Record<string, string>;
  }

  it("検証済み token の sub を X-Device-Id で付ける (Cloud Run / Service Binding)", async () => {
    expect((await cloudRunHeaders(await tokenWithSub("device-kiosk-1")))["X-Device-Id"]).toBe("device-kiosk-1");
    expect((await bindingHeaders(await tokenWithSub("device-kiosk-1")))["X-Device-Id"]).toBe("device-kiosk-1");
  });

  it("鍵で取った端末の sub (alarm:<16 hex>) もそのまま付く", async () => {
    const t = await tokenWithSub("alarm:deadbeefdeadbeef");
    expect((await cloudRunHeaders(t))["X-Device-Id"]).toBe("alarm:deadbeefdeadbeef");
    expect((await bindingHeaders(t))["X-Device-Id"]).toBe("alarm:deadbeefdeadbeef");
  });

  it("★ client が X-Device-Id を送っても claim の値で上書きされる (Cloud Run / Service Binding)", async () => {
    const t = await tokenWithSub("device-kiosk-1");
    const fake = { "X-Device-Id": "device-fake-9" };
    expect((await cloudRunHeaders(t, fake))["X-Device-Id"]).toBe("device-kiosk-1");
    expect((await bindingHeaders(t, fake))["X-Device-Id"]).toBe("device-kiosk-1");
  });

  it("★ sub が無い・空・文字列でないなら付けず、client の値も通さない (Cloud Run / Service Binding)", async () => {
    const fake = { "X-Device-Id": "device-fake-9" };
    for (const sub of [undefined, "", 123]) {
      const t = await tokenWithSub(sub);
      expect(await cloudRunHeaders(t, fake)).not.toHaveProperty("X-Device-Id");
      expect(await bindingHeaders(t, fake)).not.toHaveProperty("X-Device-Id");
    }
  });
});

describe("Service Binding へ振り分ける path の defense-in-depth (isUnsafeBackendPath)", () => {
  beforeEach(() => vi.restoreAllMocks());

  // `%2f` は pathname に残るので KIOSK_ROUTES の `[^/]+` には当たる。binding へ渡す前に 403 で止める。
  it("kiosk の PUT /api/vein/templates/%2e%2e%2fadmin は 403 で、binding にも Cloud Run にも届かない", async () => {
    const cloudRun = vi.fn(async (): Promise<Response> => new Response("ok", { status: 200 }));
    globalThis.fetch = cloudRun as unknown as typeof fetch;
    const binding = { fetch: vi.fn(async (): Promise<Response> => new Response("from-binding")) };
    const token = await signTestJwt(
      { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/vein/templates/%2e%2e%2fadmin", { method: "PUT", token }),
      env({ ALC_VEIN: binding as unknown as Fetcher }),
    );
    expect(res.status).toBe(403);
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  // 測定台にも指静脈の登録を開けた (Refs ippoan/alc-app#437) ので、同じ止め方が効くことを固定する。
  it("bp-station の PUT /api/vein/templates/%2e%2e%2fadmin も 403 で、binding にも Cloud Run にも届かない", async () => {
    const cloudRun = vi.fn(async (): Promise<Response> => new Response("ok", { status: 200 }));
    globalThis.fetch = cloudRun as unknown as typeof fetch;
    const binding = { fetch: vi.fn(async (): Promise<Response> => new Response("from-binding")) };
    const token = await signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_BP_STATION },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/vein/templates/%2e%2e%2fadmin", { method: "PUT", token }),
      env({ ALC_VEIN: binding as unknown as Fetcher }),
    );
    expect(res.status).toBe(403);
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("運行管理者席の鍵のカメラ一覧 GET /api/cam-clips/cameras → ALC_CAM_CLIPS (ippoan/alc-cam)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const CAMERAS = "/api/cam-clips/cameras";
  const CAMERA = "00000000-0000-4000-8000-0000000000aa";
  const CLIP_FILE = "20261023T125800_20261023T125930.mp4";
  const CLIP = `/api/cam-clips/clips/${TENANT}/${CAMERA}/${CLIP_FILE}`;

  function setupClips() {
    const clips = { fetch: vi.fn(async (): Promise<Response> => new Response("from-clips")) };
    const fetchMock = vi.fn(async (): Promise<Response> => new Response("from-cloud-run"));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return { clips, fetchMock, env: env({ ALC_CAM_CLIPS: clips as unknown as Fetcher }) };
  }

  const managerToken = (claims: Record<string, unknown> = {}) =>
    signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_TENKO_MANAGER, ...claims },
      TEST_JWT_SECRET,
    );

  it("席の鍵の GET は binding へ。ingest に付くのは X-Tenant-ID / X-Device-Role / X-Device-Id で、X-User-Role は付かない", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${CAMERAS}`, {
        method: "GET",
        token: await managerToken(),
        // client が名乗っても下流には届かない
        headers: { "X-User-Role": "admin", "X-Tenant-ID": "22222222-2222-2222-2222-222222222222" },
      }),
      e,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-clips");
    expect(fetchMock).not.toHaveBeenCalled();
    const [url, init] = clips.fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`https://alc-cam-sd-ingest${CAMERAS}`);
    expect(init.method).toBe("GET");
    expect(init.headers).toEqual({
      "X-Tenant-ID": TENANT,
      "X-Device-Role": DEVICE_ROLE_TENKO_MANAGER,
      "X-Device-Id": "alarm:deadbeefdeadbeef",
    });
  });

  it("席の鍵の録画の一覧 (GET /events、query ごと) と再生 (GET /clips/...) は binding へ", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    const events = `/api/cam-clips/events?camera_id=${CAMERA}&date=2026-10-23`;
    // 点呼の詳細の本人確認の録画 (Refs ippoan/alc-app#720)
    const identity = `/api/cam-clips/tenko-identity?session_id=${CAMERA}`;
    for (const path of [events, identity, CLIP]) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method: "GET", token: await managerToken() }),
        e,
      );
      expect(res.status, path).toBe(200);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    const urls = clips.fetch.mock.calls.map((c) => (c as unknown as [string])[0]);
    expect(urls).toEqual([
      `https://alc-cam-sd-ingest${events}`,
      `https://alc-cam-sd-ingest${identity}`,
      `https://alc-cam-sd-ingest${CLIP}`,
    ]);
  });

  it("開発用の席の鍵なら X-Device-Dev: 1 も付く", async () => {
    const { clips, env: e } = setupClips();
    await handleDeviceDataProxy(
      req(`/device-data-proxy${CAMERAS}`, { method: "GET", token: await managerToken({ dev_device: true }) }),
      e,
    );
    const init = (clips.fetch.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect((init.headers as Record<string, string>)["X-Device-Dev"]).toBe("1");
  });

  it("★ 席の鍵でも読み取りの 3 口 (cameras・events・clips の 1 本) 以外の cam-clips の口と、GET 以外の method は 403 (binding にも Cloud Run にも届かない)", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: CAMERAS },
      { method: "PUT", path: CAMERAS },
      { method: "PATCH", path: CAMERAS },
      { method: "DELETE", path: CAMERAS },
      { method: "GET", path: `${CAMERAS}/` },
      { method: "GET", path: `${CAMERAS}/TS-NS320W-55` },
      { method: "PATCH", path: `${CAMERAS}/TS-NS320W-55` },
      { method: "GET", path: "/api/cam-clips/clips" },
      { method: "POST", path: "/api/cam-clips/clips" },
      { method: "GET", path: "/api/cam-clips/clips/TS-NS320W-55/x.mp4" },
      { method: "GET", path: `/api/cam-clips/clips/${TENANT}/${CAMERA}/x.mp4` },
      { method: "GET", path: `/api/cam-clips/clips/${TENANT}/${CAMERA}/${CLIP_FILE}/` },
      { method: "GET", path: `/api/cam-clips/clips/${TENANT}/${CLIP_FILE}` },
      { method: "DELETE", path: CLIP },
      { method: "POST", path: "/api/cam-clips/events" },
      { method: "GET", path: "/api/cam-clips/events/x" },
      { method: "POST", path: "/api/cam-clips/tenko-identity" },
      { method: "GET", path: "/api/cam-clips/tenko-identity/x" },
      { method: "POST", path: "/api/cam-clips/auto-run" },
      { method: "GET", path: "/api/cam-clips/device-candidates" },
      { method: "GET", path: "/api/cam-clips/device-key-status" },
      { method: "GET", path: "/api/cam-clips/camerasx" },
    ];
    for (const { method, path } of cases) {
      const res = await handleDeviceDataProxy(
        req(`/device-data-proxy${path}`, { method, token: await managerToken() }),
        e,
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(clips.fetch).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 席の鍵以外の device 鍵は GET /cameras も 403", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    for (const role of [
      DEVICE_ROLE,
      DEVICE_ROLE_KIOSK,
      DEVICE_ROLE_BP_STATION,
      DEVICE_ROLE_CAM_HOST,
      DEVICE_ROLE_DTAKO_INGEST,
      DEVICE_ROLE_DTAKO_RELAY,
    ]) {
      for (const claims of [{}, { dev_device: true }]) {
        const token = await signTestJwt({ sub: "device-1", tenant_id: TENANT, role, ...claims }, TEST_JWT_SECRET);
        const res = await handleDeviceDataProxy(req(`/device-data-proxy${CAMERAS}`, { method: "GET", token }), e);
        expect(res.status, `${role} ${JSON.stringify(claims)}`).toBe(403);
      }
    }
    expect(clips.fetch).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("拠点 PC の拡張の鍵の担当カメラ GET /api/cam-clips/cameras/mine → ALC_CAM_CLIPS (device-cam-host)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const MINE = "/api/cam-clips/cameras/mine";

  function setupClips() {
    const clips = { fetch: vi.fn(async (): Promise<Response> => new Response("from-clips")) };
    const fetchMock = vi.fn(async (): Promise<Response> => new Response("from-cloud-run"));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return { clips, fetchMock, env: env({ ALC_CAM_CLIPS: clips as unknown as Fetcher }) };
  }

  const camHostToken = (claims: Record<string, unknown> = {}) =>
    signTestJwt(
      { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_CAM_HOST, ...claims },
      TEST_JWT_SECRET,
    );

  it("GET /cameras/mine は binding へ。X-Device-Id は sub (= cam_camera_devices の紐づけ ID)", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    const res = await handleDeviceDataProxy(
      req(`/device-data-proxy${MINE}`, {
        method: "GET",
        token: await camHostToken(),
        // client が名乗っても下流には届かない
        headers: { "X-Device-Id": "alarm:0000000000000000", "X-Tenant-ID": "22222222-2222-2222-2222-222222222222" },
      }),
      e,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-clips");
    expect(fetchMock).not.toHaveBeenCalled();
    const [url, init] = clips.fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`https://alc-cam-sd-ingest${MINE}`);
    expect(init.method).toBe("GET");
    expect(init.headers).toEqual({
      "X-Tenant-ID": TENANT,
      "X-Device-Role": DEVICE_ROLE_CAM_HOST,
      "X-Device-Id": "alarm:deadbeefdeadbeef",
    });
  });

  it("★ 拡張の鍵は /cameras/mine の GET 以外すべて 403 (他の cam-clips の口・他 method・点呼の口)", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    const cases: ReadonlyArray<{ method: string; path: string }> = [
      { method: "POST", path: MINE },
      { method: "PUT", path: MINE },
      { method: "PATCH", path: MINE },
      { method: "DELETE", path: MINE },
      { method: "GET", path: `${MINE}/` },
      { method: "GET", path: `${MINE}x` },
      { method: "GET", path: "/api/cam-clips/cameras" },
      { method: "GET", path: "/api/cam-clips/cameras/TS-NS320W-55" },
      { method: "GET", path: "/api/cam-clips/clips" },
      { method: "GET", path: "/api/cam-clips/device-candidates" },
      { method: "GET", path: "/api/employees/face-data" },
      { method: "POST", path: "/api/employees/lookup" },
      { method: "POST", path: "/api/measurements/start" },
      { method: "GET", path: "/api/tenko/schedules" },
    ];
    for (const { method, path } of cases) {
      for (const claims of [{}, { dev_device: true }]) {
        const res = await handleDeviceDataProxy(
          req(`/device-data-proxy${path}`, { method, token: await camHostToken(claims) }),
          e,
        );
        expect(res.status, `${method} ${path} ${JSON.stringify(claims)}`).toBe(403);
      }
    }
    expect(clips.fetch).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ 拡張の鍵以外の device 鍵 (kiosk / 運行管理者席 / 測定台 ほか) は /cameras/mine が 403", async () => {
    const { clips, fetchMock, env: e } = setupClips();
    for (const role of [
      DEVICE_ROLE,
      DEVICE_ROLE_KIOSK,
      DEVICE_ROLE_TENKO_MANAGER,
      DEVICE_ROLE_BP_STATION,
      DEVICE_ROLE_DTAKO_INGEST,
      DEVICE_ROLE_DTAKO_RELAY,
    ]) {
      for (const claims of [{}, { dev_device: true }]) {
        const token = await signTestJwt(
          { sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role, ...claims },
          TEST_JWT_SECRET,
        );
        const res = await handleDeviceDataProxy(req(`/device-data-proxy${MINE}`, { method: "GET", token }), e);
        expect(res.status, `${role} ${JSON.stringify(claims)}`).toBe(403);
      }
    }
    expect(clips.fetch).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("指静脈の認証ログ POST /api/vein/auth-shots・GET /api/vein/auth-log/enabled (Refs ippoan/alc-app-s3#352)", () => {
  beforeEach(() => vi.restoreAllMocks());

  // 合成値 (本番の識別子ではない)
  const OTHER_TENANT = "22222222-2222-2222-2222-222222222222";
  const SHOTS = "/device-data-proxy/api/vein/auth-shots";
  const ENABLED = "/device-data-proxy/api/vein/auth-log/enabled";
  const ROLES = [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION];

  const tokenFor = (role: string, tenant = TENANT) =>
    signTestJwt({ sub: "device-x", tenant_id: tenant, role }, TEST_JWT_SECRET);
  const envWithList = (value: string | undefined) =>
    env({
      AUTH_CONFIG: createMockKV(value === undefined ? {} : { vein_auth_log_tenants: value }),
    });
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ id: "s-1" }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const post = async (role: string, e: ReturnType<typeof env>, tenant = TENANT) =>
    handleDeviceDataProxy(
      req(SHOTS, {
        method: "POST",
        token: await tokenFor(role, tenant),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ employee_id: "emp-1" }),
      }),
      e,
    );
  const get = async (role: string, e: ReturnType<typeof env>, tenant = TENANT) =>
    handleDeviceDataProxy(req(ENABLED, { method: "GET", token: await tokenFor(role, tenant) }), e);

  for (const role of ROLES) {
    describe(role, () => {
      it("POST auth-shots: 一覧に載ったテナントは forward する (X-Tenant-ID・X-Device-Id 付き)", async () => {
        const fetchMock = okFetch();
        const res = await post(role, envWithList(JSON.stringify([OTHER_TENANT, TENANT.toUpperCase()])));
        expect(res.status).toBe(200);
        expect(fetchMock).toHaveBeenCalledTimes(1);
        const [url, init] = fetchMock.mock.calls[0]!;
        expect(String(url)).toBe("https://alc-api.test.example/api/vein/auth-shots");
        const h = (init as RequestInit).headers as Record<string, string>;
        expect(h["X-Tenant-ID"]).toBe(TENANT);
        expect(h["X-Device-Id"]).toBe("device-x");
      });

      it("POST auth-shots: 載っていないテナントは転送せず 204", async () => {
        const fetchMock = okFetch();
        const res = await post(role, envWithList(JSON.stringify([OTHER_TENANT])));
        expect(res.status).toBe(204);
        expect(await res.text()).toBe("");
        expect(fetchMock).not.toHaveBeenCalled();
      });

      for (const [label, value] of [
        ["KV に key が無い", undefined],
        ["KV が壊れた JSON", "{not json"],
        ["KV が配列でない", JSON.stringify({ tenants: [TENANT] })],
        ["KV が空配列", "[]"],
        ["KV の要素が UUID でない", JSON.stringify(["not-a-uuid"])],
      ] as const) {
        it(`POST auth-shots: ${label} は転送せず 204 (fail-closed)`, async () => {
          const fetchMock = okFetch();
          const res = await post(role, envWithList(value));
          expect(res.status).toBe(204);
          expect(fetchMock).not.toHaveBeenCalled();
        });
      }

      it("GET auth-log/enabled: 載っていれば {enabled:true}、転送しない", async () => {
        const fetchMock = okFetch();
        const res = await get(role, envWithList(JSON.stringify([TENANT])));
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({ enabled: true });
        expect(fetchMock).not.toHaveBeenCalled();
      });

      it("GET auth-log/enabled: 載っていない・KV 無し・壊れている は {enabled:false} (200)", async () => {
        const fetchMock = okFetch();
        for (const value of [JSON.stringify([OTHER_TENANT]), undefined, "garbage"]) {
          const res = await get(role, envWithList(value));
          expect(res.status).toBe(200);
          expect(await res.json()).toEqual({ enabled: false });
        }
        expect(fetchMock).not.toHaveBeenCalled();
      });

      it("別 method・語尾の余りは 403 (許可表のまま)", async () => {
        const fetchMock = okFetch();
        const e = envWithList(JSON.stringify([TENANT]));
        for (const [method, path] of [
          ["GET", SHOTS],
          ["PUT", SHOTS],
          ["POST", `${SHOTS}/rejudge`],
          ["POST", `${SHOTS}/extra`],
          ["POST", ENABLED],
          ["GET", `${ENABLED}/extra`],
        ] as const) {
          const res = await handleDeviceDataProxy(
            req(path, { method, token: await tokenFor(role), body: method === "GET" ? undefined : "{}" }),
            e,
          );
          expect(res.status, `${method} ${path}`).toBe(403);
        }
        expect(fetchMock).not.toHaveBeenCalled();
      });
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は auth-shots / enabled とも 403 (一覧に載っていても)", async () => {
    const fetchMock = okFetch();
    const e = envWithList(JSON.stringify([TENANT]));
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await post(role, e)).status, role).toBe(403);
      expect((await get(role, e)).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("鍵が無ければ 401 (KV を見る前)", async () => {
    const res = await handleDeviceDataProxy(req(ENABLED, { method: "GET" }), envWithList(JSON.stringify([TENANT])));
    expect(res.status).toBe(401);
  });
});

describe("認証の履歴 GET /api/vein/auth-log と写真 GET /api/auth-log/{vein|face}/{id}/photo は運行管理者席の鍵だけ (Refs yhonda-ohishi-alc/alc-app#676)", () => {
  beforeEach(() => vi.restoreAllMocks());

  const LOG = "/device-data-proxy/api/vein/auth-log";
  const tokenFor = (role: string) => signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ events: [], more: false }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }

  it("運行管理者席の鍵: GET は query ごと forward する (X-Tenant-ID・X-Device-Id 付き)", async () => {
    const fetchMock = okFetch();
    const res = await handleDeviceDataProxy(
      req(`${LOG}?day=2026-12-15`, { method: "GET", token: await tokenFor(DEVICE_ROLE_TENKO_MANAGER) }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://alc-api.test.example/api/vein/auth-log?day=2026-12-15");
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
    expect(h["X-Device-Id"]).toBe("device-x");
  });

  it("運行管理者席の鍵: method 違い・語尾の余りは 403", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ["POST", LOG],
      ["PUT", LOG],
      ["DELETE", LOG],
      ["GET", `${LOG}/extra`],
      ["GET", `${LOG}s`],
    ] as const) {
      const res = await handleDeviceDataProxy(
        req(path, { method, token: await tokenFor(DEVICE_ROLE_TENKO_MANAGER), body: method === "GET" || method === "DELETE" ? undefined : "{}" }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("キオスク・測定台・ほかの鍵は GET でも 403 (alc-vein-worker は端末なら通すので、絞るのはこの表だけ)", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_BP_STATION, DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      const res = await handleDeviceDataProxy(req(LOG, { method: "GET", token: await tokenFor(role) }), env());
      expect(res.status, role).toBe(403);
    }
    // dev のキオスクの鍵 (追加の GET を持つ) でも開かない
    const devKiosk = await signTestJwt(
      { sub: "device-x", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, dev_device: true },
      TEST_JWT_SECRET,
    );
    expect((await handleDeviceDataProxy(req(LOG, { method: "GET", token: devKiosk }), env())).status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // 履歴の 1 行の写真 (alc-measurements が置き場から返す)。合成の id
  const PHOTO_ID = "33333333-3333-4333-8333-333333333333";
  const photoPaths = ["vein", "face"].map((kind) => `/device-data-proxy/api/auth-log/${kind}/${PHOTO_ID}/photo`);

  it("写真: 運行管理者席の鍵の GET は forward する (vein・face とも)", async () => {
    const fetchMock = okFetch();
    for (const path of photoPaths) {
      const res = await handleDeviceDataProxy(req(path, { method: "GET", token: await tokenFor(DEVICE_ROLE_TENKO_MANAGER) }), env());
      expect(res.status, path).toBe(200);
    }
    expect(fetchMock.mock.calls.map(([u]) => String(u))).toEqual([
      `https://alc-api.test.example/api/auth-log/vein/${PHOTO_ID}/photo`,
      `https://alc-api.test.example/api/auth-log/face/${PHOTO_ID}/photo`,
    ]);
  });

  it("写真: 運行管理者席の鍵でも method 違い・id が UUID でない・別の種類・語尾の余りは 403", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ["POST", photoPaths[0]!],
      ["PUT", photoPaths[1]!],
      ["DELETE", photoPaths[0]!],
      ["GET", "/device-data-proxy/api/auth-log/vein/not-a-uuid/photo"],
      ["GET", `/device-data-proxy/api/auth-log/shot/${PHOTO_ID}/photo`],
      ["GET", `${photoPaths[0]!}/x`],
      ["GET", `/device-data-proxy/api/auth-log/vein/${PHOTO_ID}`],
    ] as const) {
      const res = await handleDeviceDataProxy(
        req(path, { method, token: await tokenFor(DEVICE_ROLE_TENKO_MANAGER), body: method === "GET" || method === "DELETE" ? undefined : "{}" }),
        env(),
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("写真: キオスク・測定台・ほかの鍵は GET でも 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_BP_STATION, DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      for (const path of photoPaths) {
        const res = await handleDeviceDataProxy(req(path, { method: "GET", token: await tokenFor(role) }), env());
        expect(res.status, `${role} ${path}`).toBe(403);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("指静脈の照合の結果 POST /api/vein/match-events (Refs ippoan/alc-app#813)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/match-events";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response("{}", { status: 201 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method = "POST") =>
    handleDeviceDataProxy(
      req(PATH, {
        method,
        token: await tokenFor(role),
        headers: { "content-type": "application/json" },
        body: method === "GET" ? undefined : JSON.stringify({ mode: "identify", result: "NOMATCH", fv_slot: 0, captured_at: "2026-12-10T00:00:00Z" }),
      }),
      env(),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: POST はテナントの一覧に関係なく alc-vein-worker 側の口へ forward する (X-Device-Id 付き)`, async () => {
      const fetchMock = okFetch();
      const res = await call(role);
      expect(res.status).toBe(201);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe("https://alc-api.test.example/api/vein/match-events");
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("X-Device-Id")).toBe("device-x");
    });
    it(`${role}: GET・PUT は通さない`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "GET")).status).toBe(403);
      expect((await call(role, "PUT")).status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await call(role)).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("顔認証の結果 POST /api/vein/face-events (Refs ippoan/alc-app#975)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/face-events";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ id: "x" }), { status: 201 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method = "POST") =>
    handleDeviceDataProxy(
      req(PATH, {
        method,
        token: await tokenFor(role),
        headers: { "content-type": "application/json" },
        body:
          method === "GET"
            ? undefined
            : JSON.stringify({ kind: "auth", result: "nomatch", reason: "low_similarity", captured_at: "2026-12-13T00:00:00Z" }),
      }),
      env(),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: POST は alc-vein-worker 側の口へ forward する (X-Device-Id 付き)`, async () => {
      const fetchMock = okFetch();
      const res = await call(role);
      expect(res.status).toBe(201);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe("https://alc-api.test.example/api/vein/face-events");
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("X-Device-Id")).toBe("device-x");
    });
    it(`${role}: GET・PUT は通さない`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "GET")).status).toBe(403);
      expect((await call(role, "PUT")).status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await call(role)).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("指静脈の 1:1 確かめ POST /api/vein/verify-shot (Refs ippoan/alc-app-s3#352)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/verify-shot";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ matched: true, rule: "A", scores: [1, 2, 3] }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method = "POST") =>
    handleDeviceDataProxy(
      req(PATH, {
        method,
        token: await tokenFor(role),
        headers: { "content-type": "application/json" },
        body: method === "GET" ? undefined : JSON.stringify({ employee_id: "emp-1", shot: "x" }),
      }),
      env(),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: POST は alc-vein-worker 側の口へ forward する`, async () => {
      const fetchMock = okFetch();
      const res = await call(role);
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe("https://alc-api.test.example/api/vein/verify-shot");
      expect(init?.method).toBe("POST");
    });
    it(`${role}: GET・PUT は通さない`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "GET")).status).toBe(403);
      expect((await call(role, "PUT")).status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await call(role)).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("端末でない token (role なし) は通さず、鍵が無ければ 401", async () => {
    const fetchMock = okFetch();
    const noRole = await signTestJwt({ sub: "u-1", tenant_id: TENANT }, TEST_JWT_SECRET);
    const res = await handleDeviceDataProxy(
      req(PATH, { method: "POST", token: noRole, headers: { "content-type": "application/json" }, body: "{}" }),
      env(),
    );
    expect(res.status).toBeGreaterThanOrEqual(401);
    expect(res.status).toBeLessThan(500);
    expect((await handleDeviceDataProxy(req(PATH, { method: "POST" }), env())).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("指静脈の診断の登録の失敗の履歴 GET /api/vein/enroll-reports (Refs ippoan/alc-app-s3#390)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/enroll-reports";
  const QUERY = "?employee_id=22222222-2222-2222-2222-222222222222&limit=10";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ reports: [] }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method = "GET", path = PATH + QUERY, envOverrides: Record<string, unknown> = {}) =>
    handleDeviceDataProxy(
      req(path, {
        method,
        token: await tokenFor(role),
        headers: { "content-type": "application/json" },
        body: method === "GET" ? undefined : JSON.stringify({ result: "failed" }),
      }),
      env(envOverrides),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: GET は query を付けたまま alc-vein-worker 側の口へ forward する`, async () => {
      const fetchMock = okFetch();
      const res = await call(role);
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe(`https://alc-api.test.example/api/vein/enroll-reports${QUERY}`);
      expect(init?.method).toBe("GET");
    });
    it(`${role}: 認証ログのテナントの一覧 (KV) に載っていなくても通す (どの会社でも)`, async () => {
      const fetchMock = okFetch();
      const kv = createMockKV({
        vein_auth_log_tenants: JSON.stringify(["99999999-9999-9999-9999-999999999999"]),
      });
      const res = await call(role, "GET", PATH + QUERY, { AUTH_CONFIG: kv });
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
    it(`${role}: POST (結果のメール) は今までどおり通す`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "POST", PATH)).status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock.mock.calls[0]![1]?.method).toBe("POST");
    });
    it(`${role}: PUT・DELETE・語尾の余りは通さない`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "PUT", PATH)).status).toBe(403);
      expect((await call(role, "DELETE", PATH)).status).toBe(403);
      expect((await call(role, "GET", `${PATH}/extra${QUERY}`)).status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await call(role)).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("鍵が無ければ 401", async () => {
    const fetchMock = okFetch();
    expect((await handleDeviceDataProxy(req(PATH + QUERY, { method: "GET" }), env())).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("指静脈の診断の結果の送信 POST /api/vein/diagnosis-reports (Refs ippoan/alc-app-s3#390)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/diagnosis-reports";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method: string, path = PATH) =>
    handleDeviceDataProxy(
      req(path, {
        method,
        token: await tokenFor(role),
        headers: { "content-type": "application/json" },
        body: method === "GET" ? undefined : JSON.stringify({ attempts: [] }),
      }),
      env(),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: POST は body を付けて alc-vein-worker 側の口へ forward する`, async () => {
      const fetchMock = okFetch();
      const res = await call(role, "POST");
      expect(res.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0]!;
      expect(String(url)).toBe("https://alc-api.test.example/api/vein/diagnosis-reports");
      expect(init?.method).toBe("POST");
    });
    it(`${role}: GET (テナント全体の点数) は端末の鍵に開けない。PUT・語尾の余りも通さない`, async () => {
      const fetchMock = okFetch();
      expect((await call(role, "GET")).status).toBe(403);
      expect((await call(role, "PUT")).status).toBe(403);
      expect((await call(role, "POST", `${PATH}/extra`)).status).toBe(403);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }
});

describe("指静脈の記録の置き換え POST /api/vein/diagnosis-reports/replace (Refs ippoan/alc-app-s3#390)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const PATH = "/device-data-proxy/api/vein/diagnosis-reports/replace";

  it("POST は body を付けて alc-vein-worker 側の口へ forward する", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const token = await signTestJwt({ sub: "device-x", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK }, TEST_JWT_SECRET);
    const body = JSON.stringify({ report_id: "r-1", execute: false });
    const res = await handleDeviceDataProxy(
      req(PATH, { method: "POST", token, headers: { "content-type": "application/json" }, body }),
      env(),
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://alc-api.test.example/api/vein/diagnosis-reports/replace");
    expect(init?.method).toBe("POST");
  });
});

describe("顔の登録 PUT /api/employees/{id}/face・POST /api/upload/face-photo を席と測定台の鍵にも開ける (alc-app#975)", () => {
  beforeEach(() => vi.restoreAllMocks());
  const EMP = "0b6f1c2e-3d4a-4b5c-8d9e-0f1a2b3c4d5e";
  const tokenFor = (role: string) =>
    signTestJwt({ sub: "device-x", tenant_id: TENANT, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const call = async (role: string, method: string, path: string) =>
    handleDeviceDataProxy(
      req(`/device-data-proxy${path}`, {
        method,
        token: await tokenFor(role),
        ...(method === "GET" || method === "DELETE"
          ? {}
          : { headers: { "content-type": "application/json" }, body: JSON.stringify({}) }),
      }),
      env(),
    );

  for (const role of [DEVICE_ROLE_KIOSK, DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    for (const { method, path } of [
      { method: "PUT", path: `/api/employees/${EMP}/face` },
      { method: "POST", path: "/api/upload/face-photo" },
    ]) {
      it(`${role}: ${method} ${path} は forward する`, async () => {
        const fetchMock = okFetch();
        const res = await call(role, method, path);
        expect(res.status).toBe(200);
        expect(fetchMock).toHaveBeenCalledTimes(1);
        const [url, init] = fetchMock.mock.calls[0]!;
        expect(String(url)).toBe(`https://alc-api.test.example${path}`);
        expect(init?.method).toBe(method);
      });
    }
  }

  for (const role of [DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
    it(`${role}: 関係ない口 (社員の削除・顔の削除/読み取り・UUID でない {id}・語尾の余り) は今どおり 403`, async () => {
      const fetchMock = okFetch();
      for (const { method, path } of [
        { method: "DELETE", path: `/api/employees/${EMP}` },
        { method: "DELETE", path: `/api/employees/${EMP}/face` },
        { method: "GET", path: `/api/employees/${EMP}/face` },
        { method: "POST", path: `/api/employees/${EMP}/face` },
        { method: "PUT", path: "/api/employees/emp-1/face" },
        { method: "PUT", path: `/api/employees/${EMP}/face/extra` },
        { method: "GET", path: "/api/upload/face-photo" },
        { method: "PUT", path: "/api/upload/face-photo" },
        { method: "POST", path: "/api/upload/face-photo/extra" },
        { method: "POST", path: "/api/upload/blow-video" },
      ]) {
        expect((await call(role, method, path)).status, `${method} ${path}`).toBe(403);
      }
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it("開けていない鍵 (dtako-ingest・cam-host) は 403", async () => {
    const fetchMock = okFetch();
    for (const role of [DEVICE_ROLE_DTAKO_INGEST, DEVICE_ROLE_CAM_HOST]) {
      expect((await call(role, "PUT", `/api/employees/${EMP}/face`)).status, role).toBe(403);
      expect((await call(role, "POST", "/api/upload/face-photo")).status, role).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("通常点呼の印刷の表 (Refs ippoan/alc-app#1191)", () => {
  beforeEach(() => vi.restoreAllMocks());

  // 合成値 (本番の識別子ではない)
  const OTHER_TENANT = "22222222-2222-2222-2222-222222222222";
  const FP = "0011223344556677";
  const OTHER_FP = "8899aabbccddeeff";
  const PRINTER = "/device-data-proxy/api/device/printer";

  const tokenFor = (role: string, sub = `alarm:${FP}`, tenant = TENANT) =>
    signTestJwt({ sub, tenant_id: tenant, role }, TEST_JWT_SECRET);
  function okFetch() {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => new Response("{}", { status: 200 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
  }
  const record = (over: Record<string, unknown> = {}) =>
    JSON.stringify({ pubkey: "x", tenant_id: TENANT, label: "k", usage: "kiosk", created_at: 1, ...over });
  const kvEnv = (data: Record<string, string>) => env({ AUTH_CONFIG: createMockKV(data) });
  const call = async (path: string, method: string, role: string, e = env(), sub?: string, tenant?: string) =>
    handleDeviceDataProxy(req(path, { method, token: await tokenFor(role, sub, tenant) }), e);

  it("キオスクの鍵: PDF の 2 口は forward する", async () => {
    const fetchMock = okFetch();
    for (const path of ["/api/dtako/print-docs/recent?minutes=60", "/api/dtako/print-docs/123/etc"]) {
      const res = await call(`/device-data-proxy${path}`, "GET", DEVICE_ROLE_KIOSK);
      expect(res.status, path).toBe(200);
    }
    expect(fetchMock.mock.calls.map((c) => String(c[0]))).toEqual([
      "https://alc-api.test.example/api/dtako/print-docs/recent?minutes=60",
      "https://alc-api.test.example/api/dtako/print-docs/123/etc",
    ]);
  });

  it("キオスクの鍵: GET /api/tenko/device-vehicles は ALC_MEASUREMENTS へ X-Device-Id (token の sub) 付きで回る", async () => {
    const fetchMock = okFetch();
    const measurements = { fetch: vi.fn(async (): Promise<Response> => new Response('{"registration_numbers":[]}')) };
    const e = env({ ALC_MEASUREMENTS: measurements as unknown as Fetcher });
    const res = await handleDeviceDataProxy(
      req("/device-data-proxy/api/tenko/device-vehicles", {
        method: "GET",
        token: await tokenFor(DEVICE_ROLE_KIOSK),
        headers: { "X-Device-Id": "device-fake-9" },
      }),
      e,
    );
    expect(res.status).toBe(200);
    expect(measurements.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = measurements.fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(new URL(String(url)).pathname).toBe("/api/tenko/device-vehicles");
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Device-Id"]).toBe(`alarm:${FP}`);
    expect(headers["X-Tenant-ID"]).toBe(TENANT);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ キオスクの鍵: GET /api/tenko/offices は 403 に戻る (画面が device-vehicles に移った)", async () => {
    const fetchMock = okFetch();
    expect((await call("/device-data-proxy/api/tenko/offices", "GET", DEVICE_ROLE_KIOSK)).status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ キオスクの鍵: device-vehicles の POST・offices の POST・PDF の口の POST・形の違う 1 件は 403", async () => {
    const fetchMock = okFetch();
    for (const [method, path] of [
      ["POST", "/api/tenko/device-vehicles"],
      ["PUT", "/api/tenko/device-vehicles"],
      ["GET", "/api/tenko/device-vehicles/extra"],
      ["POST", "/api/tenko/offices"],
      ["POST", "/api/dtako/print-docs"],
      ["POST", "/api/dtako/print-docs/recent"],
      ["DELETE", "/api/dtako/print-docs/123/daily"],
      ["GET", "/api/dtako/print-docs/abc/daily"],
      ["GET", "/api/dtako/print-docs/123/pdf"],
    ]) {
      const res = await call(`/device-data-proxy${path}`, method!, DEVICE_ROLE_KIOSK);
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("運行管理者席の鍵: GET /api/tenko/offices は従来どおり通り、device-vehicles・PDF の 2 口・プリンターは 403", async () => {
    const fetchMock = okFetch();
    expect((await call("/device-data-proxy/api/tenko/offices", "GET", DEVICE_ROLE_TENKO_MANAGER)).status).toBe(200);
    for (const path of [
      "/api/tenko/device-vehicles",
      "/api/dtako/print-docs/recent",
      "/api/dtako/print-docs/123/daily",
      "/api/device/printer",
    ]) {
      expect((await call(`/device-data-proxy${path}`, "GET", DEVICE_ROLE_TENKO_MANAGER)).status, path).toBe(403);
    }
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("GET /api/device/printer: 自分の鍵の記録の値を返し、転送しない", async () => {
    const fetchMock = okFetch();
    const e = kvEnv({
      [`alarmkey:${FP}`]: record({ printer: "192.168.1.20:631", printer_sides: "two-sided-short-edge", printer_fit: false, printer_auto: true }),
      [`alarmkey:${OTHER_FP}`]: record({ printer: "10.0.0.9:631", printer_sides: "two-sided-long-edge", printer_fit: false }),
    });
    const res = await call(PRINTER, "GET", DEVICE_ROLE_KIOSK, e);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ printer: "192.168.1.20:631", sides: "two-sided-short-edge", fit: false, auto: true, protocol: "ipp" });
    // 他の端末を指す引数は無い (query は無視して自分の値を返す)
    const withQuery = await handleDeviceDataProxy(
      req(`${PRINTER}?fingerprint=${OTHER_FP}`, { method: "GET", token: await tokenFor(DEVICE_ROLE_KIOSK) }),
      e,
    );
    expect(await withQuery.json()).toEqual({ printer: "192.168.1.20:631", sides: "two-sided-short-edge", fit: false, auto: true, protocol: "ipp" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ GET /api/device/printer: 未設定・記録無し・他テナント・失効済み・鍵でない sub は null", async () => {
    const fetchMock = okFetch();
    const cases: Array<[string, Record<string, string>, string | undefined, string | undefined]> = [
      ["未設定", { [`alarmkey:${FP}`]: record() }, undefined, undefined],
      ["null", { [`alarmkey:${FP}`]: record({ printer: null }) }, undefined, undefined],
      ["記録無し", {}, undefined, undefined],
      ["他テナントの記録", { [`alarmkey:${FP}`]: record({ tenant_id: OTHER_TENANT, printer: "10.0.0.1:631", printer_sides: "two-sided-long-edge", printer_fit: false, printer_auto: true, printer_protocol: "lpr" }) }, undefined, undefined],
      ["失効済み", { [`alarmkey:${FP}`]: record({ revoked_at: 2, printer: "10.0.0.1:631", printer_sides: "two-sided-long-edge", printer_fit: false, printer_auto: true, printer_protocol: "lpr" }) }, undefined, undefined],
      ["鍵でない sub", { [`alarmkey:${FP}`]: record({ printer: "10.0.0.1:631", printer_sides: "two-sided-long-edge", printer_fit: false, printer_auto: true, printer_protocol: "lpr" }) }, FP, undefined],
      ["sub が空", { [`alarmkey:${FP}`]: record({ printer: "10.0.0.1:631", printer_sides: "two-sided-long-edge", printer_fit: false, printer_auto: true, printer_protocol: "lpr" }) }, "", undefined],
      ["鍵のテナントと token のテナントが違う", { [`alarmkey:${FP}`]: record({ printer: "10.0.0.1:631", printer_sides: "two-sided-long-edge", printer_fit: false, printer_auto: true, printer_protocol: "lpr" }) }, undefined, OTHER_TENANT],
    ];
    for (const [label, data, sub, tenant] of cases) {
      const res = await call(PRINTER, "GET", DEVICE_ROLE_KIOSK, kvEnv(data), sub, tenant);
      expect(res.status, label).toBe(200);
      expect(await res.json(), label).toEqual({ printer: null, sides: "one-sided", fit: true, auto: false, protocol: "ipp" });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("GET /api/device/printer: fit は未設定なら true、記録の値を返す", async () => {
    const fetchMock = okFetch();
    for (const [stored, expected] of [[undefined, true], [true, true], [false, false]] as const) {
      const extra = stored === undefined ? {} : { printer_fit: stored };
      const res = await call(PRINTER, "GET", DEVICE_ROLE_KIOSK, kvEnv({ [`alarmkey:${FP}`]: record({ printer: "10.0.0.2:631", ...extra }) }));
      expect(await res.json(), String(stored)).toEqual({ printer: "10.0.0.2:631", sides: "one-sided", fit: expected, auto: false, protocol: "ipp" });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("GET /api/device/printer: auto は未設定なら false、記録の値を返す", async () => {
    const fetchMock = okFetch();
    for (const [stored, expected] of [[undefined, false], [false, false], [true, true]] as const) {
      const extra = stored === undefined ? {} : { printer_auto: stored };
      const res = await call(PRINTER, "GET", DEVICE_ROLE_KIOSK, kvEnv({ [`alarmkey:${FP}`]: record({ printer: "10.0.0.2:631", ...extra }) }));
      expect(await res.json(), String(stored)).toEqual({ printer: "10.0.0.2:631", sides: "one-sided", fit: true, auto: expected, protocol: "ipp" });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("GET /api/device/printer: protocol は未設定なら ipp、記録の値を返す", async () => {
    const fetchMock = okFetch();
    for (const [stored, expected] of [[undefined, "ipp"], ["ipp", "ipp"], ["lpr", "lpr"]] as const) {
      const extra = stored === undefined ? {} : { printer_protocol: stored };
      const res = await call(PRINTER, "GET", DEVICE_ROLE_KIOSK, kvEnv({ [`alarmkey:${FP}`]: record({ printer: "10.0.0.2:631", ...extra }) }));
      expect(await res.json(), String(stored)).toEqual({ printer: "10.0.0.2:631", sides: "one-sided", fit: true, auto: false, protocol: expected });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("★ POST /api/device/printer は 403 (端末からは書けない)", async () => {
    const res = await call(PRINTER, "POST", DEVICE_ROLE_KIOSK);
    expect(res.status).toBe(403);
  });
});
