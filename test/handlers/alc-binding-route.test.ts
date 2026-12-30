import { describe, it, expect, vi, beforeEach, afterAll } from "vitest";
import { createMockEnv, TEST_JWT_SECRET } from "../helpers/mock-env";
import { makeJwt } from "../helpers/live-env";
import { signTestJwt } from "../helpers/test-jwt";

vi.mock("../../src/lib/acl", () => ({
  checkOrgAccess: vi.fn(async () => true),
  checkAppTenant: vi.fn(() => true),
}));
vi.mock("../../src/lib/oidc", () => ({
  mintGoogleIdToken: vi.fn(async () => "fake-oidc-token"),
}));
vi.mock("../../src/lib/alc-internal", () => ({
  internalAuthToken: vi.fn(async () => "fake-internal-jwt"),
}));

import { handleAlcProxy } from "../../src/handlers/alc-proxy";
import { handleDeviceDataProxy } from "../../src/handlers/device-data-proxy";
import { handleAlcInternalProxy } from "../../src/handlers/alc-internal-proxy";
import { mintGoogleIdToken } from "../../src/lib/oidc";
import { ALC_BINDING_ROUTES, resolveAlcBinding } from "../../src/lib/alc-backend-route";
import {
  DEVICE_ROLE_BP_STATION,
  DEVICE_ROLE_DTAKO_INGEST,
  DEVICE_ROLE_DTAKO_RELAY,
  DEVICE_ROLE_CARINS_READER,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_TENKO_MANAGER,
  DEVICE_ROLES,
} from "../../src/lib/device";
import { internalAuthToken } from "../../src/lib/alc-internal";
import { sendDeviceNotify } from "../../src/lib/device-notify-send";
import { handleAdminNotifyApi } from "../../src/handlers/admin-notify-api";
import { handleLineUserDelete, handleLineUsersList } from "../../src/handlers/api-line-users";

const ORIGIN = "https://alc.ippoan.org";
const PROXY_SECRET = "test-internal-shared-secret-32!!";
const TENANT = "11111111-1111-1111-1111-111111111111";
const originalFetch = globalThis.fetch;
afterAll(() => {
  globalThis.fetch = originalFetch;
});

function makeBinding() {
  return {
    fetch: vi.fn(async (_url: string, _init?: RequestInit) => new Response("from-binding", { status: 200 })),
  };
}

function setup(overrides: Record<string, unknown> = {}) {
  const binding = makeBinding();
  const dtako = makeBinding();
  const leave = makeBinding();
  const lineworks = makeBinding();
  const notify = makeBinding();
  const cloudRun = vi.fn(async (_url: unknown, _init?: RequestInit) => new Response("from-cloud-run", { status: 200 }));
  globalThis.fetch = cloudRun as unknown as typeof fetch;
  const env = createMockEnv({
    ALC_API_PROXY_SA_KEY: "{}",
    INTERNAL_SHARED_SECRET: PROXY_SECRET,
    ALC_VEIN: binding as unknown as Fetcher,
    ALC_DTAKO: dtako as unknown as Fetcher,
    ALC_LEAVE: leave as unknown as Fetcher,
    ALC_LINEWORKS: lineworks as unknown as Fetcher,
    ALC_NOTIFY: notify as unknown as Fetcher,
    ...overrides,
  });
  return { binding, dtako, leave, lineworks, notify, cloudRun, env };
}

function alcReq(path: string, init: RequestInit & { token?: string } = {}) {
  return new Request(`https://auth.test.example${path}`, {
    method: init.method ?? "POST",
    headers: {
      Authorization: `Bearer ${init.token ?? makeJwt(TEST_JWT_SECRET)}`,
      "X-Alc-Proxy-Origin": ORIGIN,
      "X-Alc-Proxy-Secret": PROXY_SECRET,
      ...(init.headers as Record<string, string>),
    },
    body: init.body,
  });
}

async function kioskReq(path: string, method: string, headers: Record<string, string> = {}) {
  const token = await signTestJwt(
    { sub: "device-kiosk-1", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK },
    TEST_JWT_SECRET,
  );
  return new Request(`https://auth.test.example${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...headers },
    body: method === "GET" ? undefined : "{}",
  });
}

describe("resolveAlcBinding", () => {
  it("/api/vein 完全一致と /api/vein/ 始まりだけ一致、/api/vein-x は一致しない", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/vein", env, "browser")).not.toBeNull();
    expect(resolveAlcBinding("/api/vein/identify", env, "browser")).not.toBeNull();
    expect(resolveAlcBinding("/api/vein-x/identify", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/tenko/x", env, "browser")).toBeNull();
  });

  it("vein の行は画面用と端末用が引ける (内部用は引かない)。転送先は vein の binding と host", () => {
    const { binding, env } = setup();
    const target = { fetcher: binding, host: "alc-vein" };
    expect(resolveAlcBinding("/api/vein/identify", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/identify", env, "device")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/identify", env, "internal")).toBeNull();
  });

  it("重複の通知 (端末の口) と端末の一時除外 (管理者の口) は /api/vein/ の総括行で届く (Refs ippoan/alc-app#745)", () => {
    const { binding, env } = setup();
    const target = { fetcher: binding, host: "alc-vein" };
    expect(resolveAlcBinding("/api/vein/enroll-collisions", env, "device", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/enroll-collisions", env, "browser", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/device-exclusions", env, "browser", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/device-exclusions/ex-1", env, "browser", "DELETE")).toEqual(target);
  });

  it("vein の認証ログの開発者口は rpc に method を絞って開け、画面用・端末用は従来どおり引ける", () => {
    const { binding, env } = setup();
    const target = { fetcher: binding, host: "alc-vein" };
    expect(resolveAlcBinding("/api/vein/auth-shots", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/auth-shots", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/vein/auth-shots/rejudge", env, "rpc", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/auth-shots/rejudge", env, "rpc", "GET")).toBeNull();
    for (const path of ["/api/vein/auth-shots", "/api/vein/auth-shots/rejudge"]) {
      expect(resolveAlcBinding(path, env, "browser", "POST")).toEqual(target);
      expect(resolveAlcBinding(path, env, "device", "POST")).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal", "POST")).toBeNull();
    }
    // 自動承認の点検は rpc に GET だけ
    expect(resolveAlcBinding("/api/vein/devices/approval-check", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/devices/approval-check", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/vein/devices/approval-check", env, "internal", "GET")).toBeNull();
    // 日報は rpc に、見る = GET・テストで送る = POST だけ (Refs ippoan/alc-vein-worker#51)
    expect(resolveAlcBinding("/api/vein/daily-report", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/daily-report", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/vein/daily-report/send", env, "rpc", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/daily-report/send", env, "rpc", "GET")).toBeNull();
    for (const path of ["/api/vein/daily-report", "/api/vein/daily-report/send"]) {
      expect(resolveAlcBinding(path, env, "browser", "POST")).toEqual(target);
      expect(resolveAlcBinding(path, env, "device", "GET")).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal", "GET")).toBeNull();
    }
    // 端末ごとの認証の一覧は rpc に GET だけ (画面は prefix の行で届く)
    expect(resolveAlcBinding("/api/vein/auth-log", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/auth-log", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/vein/auth-log", env, "browser", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/auth-log", env, "internal", "GET")).toBeNull();
    // 診断の「結果を送信」の結果は rpc に GET だけ。端末の POST は届く (method は device-data-proxy の表で絞る)
    expect(resolveAlcBinding("/api/vein/diagnosis-reports", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/diagnosis-reports", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/vein/diagnosis-reports", env, "device", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/diagnosis-reports", env, "browser", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/diagnosis-reports", env, "internal", "POST")).toBeNull();
    // 記録の置き換えは exact 行に食われず (完全一致)、prefix 行で端末の POST が届く。rpc には開かない
    expect(resolveAlcBinding("/api/vein/diagnosis-reports/replace", env, "device", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/diagnosis-reports/replace", env, "browser", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/vein/diagnosis-reports/replace", env, "rpc", "POST")).toBeNull();
    // 他の vein の口は rpc に開けない
    expect(resolveAlcBinding("/api/vein/identify", env, "rpc", "POST")).toBeNull();
  });

  it("/api/leave/ は画面用だけ ALC_LEAVE へ解決され、端末用・内部用は null (Cloud Run のまま)", () => {
    const { leave, env } = setup();
    expect(resolveAlcBinding("/api/leave/settings", env, "browser")).toEqual({ fetcher: leave, host: "rust-leave" });
    expect(resolveAlcBinding("/api/leave/settings", env, "device")).toBeNull();
    expect(resolveAlcBinding("/api/leave/settings", env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/leave-x/settings", env, "browser")).toBeNull();
  });

  it("/api/leave/ は binding 未定義なら null (従来どおり Cloud Run)", () => {
    const { env } = setup({ ALC_LEAVE: undefined });
    expect(resolveAlcBinding("/api/leave/settings", env, "browser")).toBeNull();
  });

  it("/api/tenko-book/ は画面用だけ ALC_TENKO_BOOK へ解決され、端末用・内部用は null (Refs ohishi-exp/nuxt-tenko-book#1)", () => {
    const tenkoBook = makeBinding();
    const { env } = setup({ ALC_TENKO_BOOK: tenkoBook as unknown as Fetcher });
    expect(resolveAlcBinding("/api/tenko-book/records", env, "browser")).toEqual({ fetcher: tenkoBook, host: "rust-tenko-book" });
    expect(resolveAlcBinding("/api/tenko-book/records", env, "device")).toBeNull();
    expect(resolveAlcBinding("/api/tenko-book/records", env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/tenko-book-x/records", env, "browser")).toBeNull();
  });

  it("/api/tenko-book/ は binding 未定義なら null (画面用の proxy は 404)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/tenko-book/records", env, "browser")).toBeNull();
  });

  it("/api/fuel/ は画面用だけ FUEL_WORKER へ解決され、端末用・内部用は null (Refs yhonda-ohishi/nginx#814)", () => {
    const fuel = makeBinding();
    const { env } = setup({ FUEL_WORKER: fuel as unknown as Fetcher });
    expect(resolveAlcBinding("/api/fuel/intank", env, "browser")).toEqual({ fetcher: fuel, host: "rust-fuel-worker" });
    expect(resolveAlcBinding("/api/fuel/intank", env, "device")).toBeNull();
    expect(resolveAlcBinding("/api/fuel/intank", env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/fuel-x/intank", env, "browser")).toBeNull();
  });

  it("/api/fuel/ は binding 未定義なら null (staging は bind しないので Cloud Run のまま)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/fuel/intank", env, "browser")).toBeNull();
  });

  it("/api/upload は完全一致だけ。下位の path・末尾 / 付きは一致しない", () => {
    const { dtako, env } = setup();
    expect(resolveAlcBinding("/api/upload", env, "browser")).toEqual({ fetcher: dtako, host: "alc-dtako" });
    expect(resolveAlcBinding("/api/upload/", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/upload/face-photo", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/uploadsx", env, "browser")).toBeNull();
  });

  const READ_RERUN_PATHS = [
    "/api/uploads",
    "/api/internal/pending",
    "/api/internal/download/upload-1",
    "/api/internal/download",
    "/api/internal/rerun/upload-1",
    "/api/internal/rerun",
  ];

  it("履歴の読み取りとやり直しの口は画面用が引ける (一覧の 2 つは完全一致、id 付きの 2 つは prefix)", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const path of READ_RERUN_PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
    }
  });

  it("履歴の読み取りとやり直しの口は、内部用と端末用からは引かない", () => {
    const { env } = setup();
    for (const path of READ_RERUN_PATHS) {
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
    }
  });

  it("近い名前の別の path は一致しない", () => {
    const { env } = setup();
    for (const path of [
      "/api/internal/operations",
      "/api/internal/rls-check",
      "/api/internal/downloads",
      "/api/internal/reruns",
      "/api/internal",
      "/api/uploads/x",
      "/api/uploads/",
      "/api/upload/",
      "/api/internal/pending/x",
      "/api/internal/pending/",
    ]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  const RECALC_PATHS = ["/api/recalculate", "/api/recalculate-driver", "/api/recalculate-drivers"];

  it("再計算の 3 口は画面用が引ける (完全一致)", () => {
    const { dtako, env } = setup();
    for (const path of RECALC_PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual({ fetcher: dtako, host: "alc-dtako" });
    }
  });

  it("再計算の 3 口は、内部用と端末用からは引かない", () => {
    const { env } = setup();
    for (const path of RECALC_PATHS) {
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
    }
  });

  it("再計算の口に近い名前の別の path は一致しない", () => {
    const { env } = setup();
    for (const path of [
      "/api/recalculatex",
      "/api/recalculate/x",
      "/api/recalculate/",
      "/api/recalculate-driverx",
      "/api/recalculate-driver/",
      "/api/recalculate-driversx",
      "/api/recalculate-drivers/x",
    ]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("/api/recalculate-pending は画面用・内部用が引ける (完全一致)。端末用は引かない", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    expect(resolveAlcBinding("/api/recalculate-pending", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/recalculate-pending", env, "internal")).toEqual(target);
    expect(resolveAlcBinding("/api/recalculate-pending", env, "device")).toBeNull();
    for (const path of ["/api/recalculate-pending/", "/api/recalculate-pending/x", "/api/recalculate-pendingx"]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
    }
  });

  it("/api/upload は画面用・内部用・端末用のどれも引ける", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/upload", env, "browser")).not.toBeNull();
    expect(resolveAlcBinding("/api/upload", env, "internal")).not.toBeNull();
    expect(resolveAlcBinding("/api/upload", env, "device")).not.toBeNull();
  });

  it("/api/split-csv は末尾 / を外した完全一致と /api/split-csv/ 始まりが一致。/api/split-csv-all は完全一致だけ", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    expect(resolveAlcBinding("/api/split-csv", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/split-csv/upload-1", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/split-csv-all", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/split-csv-allx", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/split-csv-all/x", env, "browser")).toBeNull();
    // %2e%2e%2f を含む path も prefix には一致する (転送の手前で各 proxy が 403 にする)
    expect(resolveAlcBinding("/api/split-csv/%2e%2e%2fadmin", env, "browser")).toEqual(target);
  });

  it("分割の 2 口は画面用だけが引ける", () => {
    const { env } = setup();
    for (const path of ["/api/split-csv/x", "/api/split-csv-all"]) {
      expect(resolveAlcBinding(path, env, "internal")).toBeNull();
      expect(resolveAlcBinding(path, env, "device")).toBeNull();
    }
  });

  it("binding が未定義なら、どの行も null", () => {
    const { env } = setup({ ALC_VEIN: undefined, ALC_DTAKO: undefined });
    for (const proxy of ["browser", "internal", "device"] as const) {
      for (const path of ["/api/vein/identify", "/api/upload", "/api/split-csv/x", "/api/split-csv-all"]) {
        expect(resolveAlcBinding(path, env, proxy)).toBeNull();
      }
      for (const path of [...READ_RERUN_PATHS, ...RECALC_PATHS, "/api/recalculate-pending"]) {
        expect(resolveAlcBinding(path, env, proxy), path).toBeNull();
      }
    }
  });
});

describe("alc-proxy → ALC_VEIN binding", () => {
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("(a) /api/vein/identify は binding に届き Cloud Run / OIDC mint は呼ばれない", async () => {
    const { binding, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/vein/identify?x=1", { body: "{}" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(binding.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = binding.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-vein/api/vein/identify?x=1");
    expect(init!.redirect).toBe("manual");
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("Range は binding へ渡し、206 と Content-Range はそのまま返す (動画のシーク)", async () => {
    const clips = {
      fetch: vi.fn(
        async (_url: string, _init?: RequestInit) =>
          new Response("part", { status: 206, headers: { "Content-Range": "bytes 0-3/100", "Accept-Ranges": "bytes" } }),
      ),
    };
    const { env } = setup({ ALC_CAM_CLIPS: clips as unknown as Fetcher });
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/cam-clips/clips/c/x.mp4", { method: "GET", headers: { Range: "bytes=0-3" } }), env);
    expect(res.status).toBe(206);
    expect(res.headers.get("content-range")).toBe("bytes 0-3/100");
    const init = clips.fetch.mock.calls[0]![1] as RequestInit;
    expect((init.headers as Record<string, string>).Range).toBe("bytes=0-3");
  });

  it("表に無い path は Range 付きでも 404 (Cloud Run にも binding にも届かない)", async () => {
    const { binding, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/tenko/x", { method: "GET", headers: { Range: "bytes=5-" } }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら /api/vein/... は 404", async () => {
    const { binding, cloudRun, env } = setup({ ALC_VEIN: undefined });
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/vein/identify", { body: "{}" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(c) 表に無い /api/tenko/... は binding があっても 404", async () => {
    const { binding, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/tenko/x", { method: "GET" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(d) 未認証 / dev token の書き込み (#433) は binding に届かない", async () => {
    const { binding, env } = setup();
    const unauth = await handleAlcProxy(
      new Request("https://auth.test.example/alc-proxy/api/vein/identify", {
        method: "POST",
        headers: { "X-Alc-Proxy-Origin": ORIGIN, "X-Alc-Proxy-Secret": PROXY_SECRET },
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    const ro = await handleAlcProxy(
      alcReq("/alc-proxy/api/vein/identify", {
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
        body: "{}",
      }),
      env,
    );
    expect(ro.status).toBe(403);
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(e) client の X-Tenant-ID / X-User-ID は渡らず、付け直した値だけ。Authorization も渡らない", async () => {
    const { binding, env } = setup();
    await handleAlcProxy(
      alcReq("/alc-proxy/api/vein/identify", {
        body: "{}",
        headers: { "X-Tenant-ID": "evil-tenant", "X-User-ID": "evil-user", "X-User-Role": "root" },
      }),
      env,
    );
    const init = binding.fetch.mock.calls[0]![1]!;
    const h = init.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).not.toBe("evil-tenant");
    expect(h["X-Tenant-ID"]).toBeTruthy();
    expect(h["X-User-ID"]).not.toBe("evil-user");
    expect(h["X-User-Role"]).toBe("admin");
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
  });

  // `%2e%2e` 単独は URL パーサが dot segment として正規化して消える。`%2e%2e%2f` (encoded slash 込み) は
  // 正規化されず pathname に残るので、こちらが handler の `%` ガードの対象。
  it("(f) %2e%2e%2f を含む path は 403 で binding に届かない", async () => {
    const { binding, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/vein/%2e%2e%2fadmin", { body: "{}" }), env);
    expect(res.status).toBe(403);
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("OIDC mint が失敗しても binding 経路は 502 にならない", async () => {
    const { binding, env } = setup();
    vi.mocked(mintGoogleIdToken).mockRejectedValueOnce(new Error("boom"));
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/vein/identify", { body: "{}" }), env);
    expect(res.status).toBe(200);
    expect(binding.fetch).toHaveBeenCalledTimes(1);
  });
});

describe("device-data-proxy → ALC_VEIN binding", () => {
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("(a) kiosk の POST /api/vein/identify は binding へ (Authorization 無し・Cloud Run 不呼)", async () => {
    const { binding, cloudRun, env } = setup();
    const res = await handleDeviceDataProxy(
      await kioskReq("/device-data-proxy/api/vein/identify", "POST", {
        "X-Tenant-ID": "evil-tenant",
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = binding.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-vein/api/vein/identify");
    const h = init!.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら 404", async () => {
    const { binding, cloudRun, env } = setup({ ALC_VEIN: undefined });
    const res = await handleDeviceDataProxy(
      await kioskReq("/device-data-proxy/api/vein/identify", "POST"),
      env,
    );
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(d) 許可表に無い vein の DELETE / 未認証は binding に届かない", async () => {
    const { binding, env } = setup();
    const del = await handleDeviceDataProxy(
      await kioskReq("/device-data-proxy/api/vein/templates/emp-1", "DELETE"),
      env,
    );
    expect(del.status).toBe(403);
    const unauth = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/vein/identify", {
        method: "POST",
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    expect(binding.fetch).not.toHaveBeenCalled();
  });
});

describe("alc-proxy → ALC_DTAKO binding", () => {
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("(a) /api/upload は binding に届く (URL・付け直したヘッダ・body がそのまま)。Cloud Run / OIDC mint は呼ばれない", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const boundary = "----test";
    const multipart = `--${boundary}\r\ncontent\r\n--${boundary}--\r\n`;
    const res = await handleAlcProxy(
      alcReq("/alc-proxy/api/upload", {
        body: multipart,
        headers: { "content-type": `multipart/form-data; boundary=${boundary}`, "X-Tenant-ID": "evil-tenant" },
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    expect(dtako.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/upload");
    expect(init!.method).toBe("POST");
    expect(init!.redirect).toBe("manual");
    expect(new TextDecoder().decode(init!.body as ArrayBuffer)).toBe(multipart);
    const h = init!.headers as Record<string, string>;
    expect(Object.keys(h).sort()).toEqual(["Content-Type", "X-Tenant-ID", "X-User-Email", "X-User-ID", "X-User-Role"]);
    expect(h["Content-Type"]).toBe(`multipart/form-data; boundary=${boundary}`);
    expect(h["X-Tenant-ID"]).not.toBe("evil-tenant");
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("(a) 分割の 2 口も binding に届く", async () => {
    const { dtako, cloudRun, env } = setup();
    const one = await handleAlcProxy(
      alcReq("/alc-proxy/api/split-csv/upload-1", {}),
      env,
    );
    expect(await one.text()).toBe("from-binding");
    const all = await handleAlcProxy(alcReq("/alc-proxy/api/split-csv-all", {}), env);
    expect(await all.text()).toBe("from-binding");
    expect(dtako.fetch.mock.calls.map((c) => c[0])).toEqual([
      "https://alc-dtako/api/split-csv/upload-1",
      "https://alc-dtako/api/split-csv-all",
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら /api/upload・分割の 2 口も 404", async () => {
    const { dtako, cloudRun, env } = setup({ ALC_DTAKO: undefined });
    for (const path of ["/api/upload", "/api/split-csv/x", "/api/split-csv-all"]) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { body: "{}" }), env);
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).toBe('{"error":"not_found"}');
    }
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(c) /api/upload の下位の path は binding があっても 404", async () => {
    const { dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/upload/face-photo", { body: "{}" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(d) 未認証 / dev token の書き込み (#433) は binding に届かない", async () => {
    const { dtako, env } = setup();
    const unauth = await handleAlcProxy(
      new Request("https://auth.test.example/alc-proxy/api/upload", {
        method: "POST",
        headers: { "X-Alc-Proxy-Origin": ORIGIN, "X-Alc-Proxy-Secret": PROXY_SECRET },
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    for (const path of ["/api/upload", "/api/split-csv/x", "/api/split-csv-all"]) {
      const ro = await handleAlcProxy(
        alcReq(`/alc-proxy${path}`, { token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }), body: "{}" }),
        env,
      );
      expect(ro.status).toBe(403);
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(f) %2e%2e%2f を含む path は 403 で binding に届かない", async () => {
    const { dtako, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/split-csv/%2e%2e%2fadmin", { body: "{}" }), env);
    expect(res.status).toBe(403);
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(a) 履歴の読み取りの GET は binding に届く (付くヘッダは既存の dtako の行と同じ。body は付かない)", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const paths = ["/api/uploads", "/api/internal/pending", "/api/internal/download/upload-1"];
    for (const path of paths) {
      const res = await handleAlcProxy(
        alcReq(`/alc-proxy${path}`, { method: "GET", headers: { "X-Tenant-ID": "evil-tenant" } }),
        env,
      );
      expect(await res.text()).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => c[0])).toEqual(paths.map((p) => `https://alc-dtako${p}`));
    for (const [, init] of dtako.fetch.mock.calls) {
      expect(init!.method).toBe("GET");
      expect(init!.redirect).toBe("manual");
      expect(init!.body).toBeUndefined();
      const h = init!.headers as Record<string, string>;
      expect(Object.keys(h).sort()).toEqual(["X-Tenant-ID", "X-User-Email", "X-User-ID", "X-User-Role"]);
      expect(h["X-Tenant-ID"]).not.toBe("evil-tenant");
    }
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("(a) やり直しの POST は binding に届く", async () => {
    const { dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/internal/rerun/upload-1", {}), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/internal/rerun/upload-1");
    expect(init!.method).toBe("POST");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら履歴の読み取りとやり直しの口も 404", async () => {
    const { dtako, cloudRun, env } = setup({ ALC_DTAKO: undefined });
    const paths = ["/api/uploads", "/api/internal/pending", "/api/internal/download/upload-1"];
    for (const path of paths) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method: "GET" }), env);
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).toBe('{"error":"not_found"}');
    }
    const rerun = await handleAlcProxy(alcReq("/alc-proxy/api/internal/rerun/upload-1", {}), env);
    expect(rerun.status).toBe(404);
    expect(await rerun.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(d) 未認証 / dev token のやり直しの POST (#433) は binding に届かない", async () => {
    const { dtako, cloudRun, env } = setup();
    const unauth = await handleAlcProxy(
      new Request("https://auth.test.example/alc-proxy/api/uploads", {
        method: "GET",
        headers: { "X-Alc-Proxy-Origin": ORIGIN, "X-Alc-Proxy-Secret": PROXY_SECRET },
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    const ro = await handleAlcProxy(
      alcReq("/alc-proxy/api/internal/rerun/upload-1", {
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }),
      }),
      env,
    );
    expect(ro.status).toBe(403);
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(f) %2e%2e%2f を含むダウンロード・やり直しの path は 403 で binding に届かない", async () => {
    const { dtako, env } = setup();
    for (const path of ["/api/internal/download/%2e%2e%2fadmin", "/api/internal/rerun/%2e%2e%2fadmin"]) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method: "GET" }), env);
      expect(res.status, path).toBe(403);
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(a) 再計算の 3 つの POST は binding に届く (URL・method・body がそのまま。付くヘッダは既存の dtako の行と同じ)", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const bodies: Record<string, string> = {
      "/api/recalculate": "",
      "/api/recalculate-driver": "",
      "/api/recalculate-drivers": JSON.stringify({ driver_ids: ["driver-1", "driver-2"] }),
    };
    const search: Record<string, string> = {
      "/api/recalculate": "?year=2026&month=9",
      "/api/recalculate-driver": "?year=2026&month=9&driver_id=driver-1",
      "/api/recalculate-drivers": "?year=2026&month=9",
    };
    for (const [path, body] of Object.entries(bodies)) {
      const res = await handleAlcProxy(
        alcReq(`/alc-proxy${path}${search[path]}`, {
          body: body || undefined,
          headers: { "content-type": "application/json", "X-Tenant-ID": "evil-tenant" },
        }),
        env,
      );
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => c[0])).toEqual(
      Object.keys(bodies).map((p) => `https://alc-dtako${p}${search[p]}`),
    );
    for (const [i, [, init]] of dtako.fetch.mock.calls.entries()) {
      expect(init!.method).toBe("POST");
      expect(init!.redirect).toBe("manual");
      const h = init!.headers as Record<string, string>;
      expect(Object.keys(h).sort()).toEqual(["Content-Type", "X-Tenant-ID", "X-User-Email", "X-User-ID", "X-User-Role"]);
      expect(h["Content-Type"]).toBe("application/json");
      expect(h["X-Tenant-ID"]).not.toBe("evil-tenant");
      const sent = init!.body ? new TextDecoder().decode(init!.body as ArrayBuffer) : "";
      expect(sent).toBe(Object.values(bodies)[i]);
    }
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("(a) /api/recalculate-pending の POST は binding に届く (画面の JWT。X-Tenant-ID は JWT 由来に付け直す)", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(
      alcReq("/alc-proxy/api/recalculate-pending", { headers: { "X-Tenant-ID": "evil-tenant" } }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    expect(dtako.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/recalculate-pending");
    expect(init!.method).toBe("POST");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).not.toBe("evil-tenant");
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら再計算の 3 口も 404", async () => {
    const { dtako, cloudRun, env } = setup({ ALC_DTAKO: undefined });
    const paths = ["/api/recalculate", "/api/recalculate-driver", "/api/recalculate-drivers"];
    for (const path of paths) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { body: "{}" }), env);
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).toBe('{"error":"not_found"}');
    }
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(c) 再計算の口の下位の path は binding があっても 404", async () => {
    const { dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/recalculate/x", { body: "{}" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(d) 閲覧専用の token (dev) の再計算の POST (#433) は 403 で binding に届かない", async () => {
    const { dtako, cloudRun, env } = setup();
    for (const path of ["/api/recalculate", "/api/recalculate-driver", "/api/recalculate-drivers"]) {
      const ro = await handleAlcProxy(
        alcReq(`/alc-proxy${path}`, { token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev" }), body: "{}" }),
        env,
      );
      expect(ro.status, path).toBe(403);
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

function internalReq(path: string, headers: Record<string, string> = {}, body = "zip-bytes") {
  return new Request(`https://auth.test.example${path}`, {
    method: "POST",
    headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT, ...headers },
    body,
  });
}

describe("alc-internal-proxy → ALC_DTAKO binding", () => {
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("(a) /api/upload は binding に届き、ヘッダは X-Tenant-ID と Content-Type (と dev端末の印) だけ。token は作らない", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    // token を作る処理が失敗するようにしておく (binding 経路は呼ばないので 502 にならない)
    vi.mocked(mintGoogleIdToken).mockRejectedValue(new Error("boom"));
    const res = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/upload?x=1", {
        "content-type": "multipart/form-data; boundary=x",
        Authorization: "Bearer caller-token",
        "X-Device-Dev": "1",
        "X-User-Role": "admin",
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    expect(dtako.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/upload?x=1");
    expect(init!.method).toBe("POST");
    expect(init!.redirect).toBe("manual");
    expect(new TextDecoder().decode(init!.body as ArrayBuffer)).toBe("zip-bytes");
    expect(init!.headers).toEqual({
      "X-Tenant-ID": TENANT,
      "Content-Type": "multipart/form-data; boundary=x",
      "X-Device-Dev": "1",
    });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(a) dev端末の印は値がちょうど 1 のときだけ binding に渡す", async () => {
    for (const value of ["true", "0", ""]) {
      const { dtako, env } = setup();
      await handleAlcInternalProxy(internalReq("/alc-internal-proxy/api/upload", { "X-Device-Dev": value }), env);
      expect((dtako.fetch.mock.calls[0]![1]!.headers as Record<string, string>)["X-Device-Dev"], value).toBeUndefined();
    }
  });

  it("(a) Content-Type が無ければ X-Tenant-ID だけ。GET は body を付けない", async () => {
    const { dtako, env } = setup();
    await handleAlcInternalProxy(
      new Request("https://auth.test.example/alc-internal-proxy/api/upload", {
        method: "GET",
        headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT },
      }),
      env,
    );
    const init = dtako.fetch.mock.calls[0]![1]!;
    expect(init.headers).toEqual({ "X-Tenant-ID": TENANT });
    expect(init.method).toBe("GET");
    expect(init.body).toBeUndefined();
  });

  it("(b) binding 未定義なら 404", async () => {
    const { dtako, cloudRun, env } = setup({ ALC_DTAKO: undefined });
    const res = await handleAlcInternalProxy(internalReq("/alc-internal-proxy/api/upload"), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(c) 許可リストのほかの path は binding があっても 404", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const res = await handleAlcInternalProxy(internalReq("/alc-internal-proxy/api/hub/measurements"), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(d) secret の不一致・テナント無し・許可リストに無い path は binding に届かない", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const badSecret = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/upload", { "X-Alc-Proxy-Secret": "wrong" }),
      env,
    );
    expect(badSecret.status).toBe(401);
    const noTenant = await handleAlcInternalProxy(
      new Request("https://auth.test.example/alc-internal-proxy/api/upload", {
        method: "POST",
        headers: { "X-Alc-Proxy-Secret": PROXY_SECRET },
        body: "zip-bytes",
      }),
      env,
    );
    expect(noTenant.status).toBe(400);
    for (const path of [
      "/api/upload/face-photo",
      "/api/split-csv/x",
      "/api/split-csv-all",
      "/api/vein/identify",
      "/api/uploads",
      "/api/internal/pending",
      "/api/internal/download/upload-1",
      "/api/internal/rerun/upload-1",
      "/api/recalculate",
      "/api/recalculate-driver",
      "/api/recalculate-drivers",
    ]) {
      const res = await handleAlcInternalProxy(internalReq(`/alc-internal-proxy${path}`), env);
      expect(res.status, path).toBe(403);
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(e) /api/recalculate-pending は shared-secret + X-Tenant-ID で binding に届く。token は作らない", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    vi.mocked(mintGoogleIdToken).mockRejectedValue(new Error("boom"));
    const res = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/recalculate-pending", { "content-type": "application/json" }, "{}"),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/recalculate-pending");
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "X-Tenant-ID": TENANT, "Content-Type": "application/json" });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
  });

  it("(f) /api/recalculate-pending も secret 無し・不一致は 401、X-Tenant-ID 無しは 400、近い path は 403 で binding に届かない", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const path = "/alc-internal-proxy/api/recalculate-pending";
    const noSecret = await handleAlcInternalProxy(
      new Request(`https://auth.test.example${path}`, { method: "POST", headers: { "X-Tenant-ID": TENANT }, body: "{}" }),
      env,
    );
    expect(noSecret.status).toBe(401);
    const badSecret = await handleAlcInternalProxy(internalReq(path, { "X-Alc-Proxy-Secret": "wrong" }), env);
    expect(badSecret.status).toBe(401);
    const noTenant = await handleAlcInternalProxy(
      new Request(`https://auth.test.example${path}`, {
        method: "POST",
        headers: { "X-Alc-Proxy-Secret": PROXY_SECRET },
        body: "{}",
      }),
      env,
    );
    expect(noTenant.status).toBe(400);
    for (const p of ["/api/recalculate-pending/", "/api/recalculate-pending/x", "/api/recalculate-pendingx"]) {
      const res = await handleAlcInternalProxy(internalReq(`/alc-internal-proxy${p}`), env);
      expect(res.status, p).toBe(403);
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("device-data-proxy と ALC_DTAKO binding", () => {
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("端末用の /api/upload は ALC_DTAKO の binding へ (Cloud Run には行かない)", async () => {
    const { binding, dtako, cloudRun, env } = setup();
    const token = await signTestJwt(
      { sub: "device-ingest-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_INGEST },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/upload", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "content-type": "multipart/form-data; boundary=x" },
        body: "zip-bytes",
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    expect(dtako.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/upload");
    expect(init!.method).toBe("POST");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });
});

describe("LINE WORKS の送信の口 → ALC_LINEWORKS binding (Refs ohishi-exp/rust-leave-worker#1)", () => {
  const SEND = "/api/internal/lineworks/send";
  const FIRE = "/api/internal/trouble/schedules/11111111-2222-3333-4444-555555555555/fire";

  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
    vi.mocked(internalAuthToken).mockReset();
    vi.mocked(internalAuthToken).mockResolvedValue("fake-internal-jwt");
  });

  it("表の行は内部用だけ ALC_LINEWORKS へ (完全一致)。画面用・端末用・近い path は null", () => {
    const { lineworks, env } = setup();
    expect(resolveAlcBinding(SEND, env, "internal")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    expect(resolveAlcBinding(SEND, env, "browser")).toBeNull();
    expect(resolveAlcBinding(SEND, env, "device")).toBeNull();
    expect(resolveAlcBinding(`${SEND}/`, env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/internal/lineworks/token", env, "internal")).toBeNull();
    expect(resolveAlcBinding(SEND, setup({ ALC_LINEWORKS: undefined }).env, "internal")).toBeNull();
  });

  it("(a) alc-internal-proxy の internal-jwt の口は binding に届く。ヘッダは Content-Type だけ (X-Tenant-ID も渡さない)。token は作らない", async () => {
    const { lineworks, dtako, cloudRun, env } = setup();
    vi.mocked(internalAuthToken).mockRejectedValue(new Error("boom"));
    const body = JSON.stringify({ channel_id: "c1", text: "hi" });
    const res = await handleAlcInternalProxy(
      internalReq(
        `/alc-internal-proxy${SEND}`,
        { "content-type": "application/json", Authorization: "Bearer caller-token", "X-User-Role": "admin" },
        body,
      ),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    expect(lineworks.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = lineworks.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-lineworks${SEND}`);
    expect(init!.method).toBe("POST");
    expect(init!.redirect).toBe("manual");
    expect(new TextDecoder().decode(init!.body as ArrayBuffer)).toBe(body);
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(internalAuthToken).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("(b) binding 未定義なら 404", async () => {
    const { lineworks, cloudRun, env } = setup({ ALC_LINEWORKS: undefined });
    const res = await handleAlcInternalProxy(
      internalReq(`/alc-internal-proxy${SEND}`, { "content-type": "application/json" }, "{}"),
      env,
    );
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(lineworks.fetch).not.toHaveBeenCalled();
  });

  it("(c) GET・secret 不一致は binding に届かない。internal-jwt の別の口 (fire) は ALC_LINEWORKS へ行かない (ALC_TROUBLE 未定義なら 404)", async () => {
    const { lineworks, cloudRun, env } = setup();
    const get = await handleAlcInternalProxy(
      new Request(`https://auth.test.example/alc-internal-proxy${SEND}`, {
        method: "GET",
        headers: { "X-Alc-Proxy-Secret": PROXY_SECRET },
      }),
      env,
    );
    expect(get.status).toBe(403);
    const bad = await handleAlcInternalProxy(
      internalReq(`/alc-internal-proxy${SEND}`, { "X-Alc-Proxy-Secret": "wrong" }, "{}"),
      env,
    );
    expect(bad.status).toBe(401);
    expect(lineworks.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();

    const fire = await handleAlcInternalProxy(internalReq(`/alc-internal-proxy${FIRE}`, {}, "{}"), env);
    expect(fire.status).toBe(404);
    expect(await fire.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(lineworks.fetch).not.toHaveBeenCalled();
  });

  const DEPLOY_CHECK = "/api/lineworks/deploy-check";

  it("デプロイ確認の口 (exact) は画面用だけ ALC_LINEWORKS へ。内部用・端末用・管理画面用は null", () => {
    const { lineworks, env } = setup();
    expect(resolveAlcBinding(DEPLOY_CHECK, env, "browser")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    expect(resolveAlcBinding(DEPLOY_CHECK, env, "internal")).toBeNull();
    expect(resolveAlcBinding(DEPLOY_CHECK, env, "device")).toBeNull();
    expect(resolveAlcBinding(DEPLOY_CHECK, env, "admin")).toBeNull();
  });

  it("デプロイ確認の口は、末尾の余り・頭の余り・.. ・前方一致を拾わない", () => {
    const { env } = setup();
    for (const path of [
      `${DEPLOY_CHECK}/`,
      `${DEPLOY_CHECK}x`,
      `${DEPLOY_CHECK}/x`,
      `${DEPLOY_CHECK}/..`,
      `/x${DEPLOY_CHECK}`,
      "/api/lineworks/x/../deploy-check",
      "/api/lineworks/deploy",
      "/api/lineworks",
      "/api/lineworks/",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("デプロイ確認の口は binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_LINEWORKS: undefined });
    expect(resolveAlcBinding(DEPLOY_CHECK, env, "browser")).toBeNull();
  });

  it("(g) alc-proxy の GET /api/lineworks/deploy-check は binding に届く (付け直したヘッダだけ。Cloud Run / OIDC mint は呼ばれない)", async () => {
    const { lineworks, binding, cloudRun, env } = setup();
    const res = await handleAlcProxy(
      alcReq(`/alc-proxy${DEPLOY_CHECK}`, { method: "GET", headers: { "X-Tenant-ID": "evil-tenant" } }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    expect(lineworks.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = lineworks.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-lineworks${DEPLOY_CHECK}`);
    expect(init!.method).toBe("GET");
    expect(init!.redirect).toBe("manual");
    expect(init!.body).toBeUndefined();
    const h = init!.headers as Record<string, string>;
    expect(h.Authorization).toBeUndefined();
    expect(h["X-Tenant-ID"]).not.toBe("evil-tenant");
    expect(binding.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
  });

  it("(h) alc-proxy のデプロイ確認は binding 未定義なら 404。%2f%2e%2e を含む path は exact に一致せず binding に届かない", async () => {
    const off = setup({ ALC_LINEWORKS: undefined });
    const res = await handleAlcProxy(alcReq(`/alc-proxy${DEPLOY_CHECK}`, { method: "GET" }), off.env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(off.cloudRun).not.toHaveBeenCalled();

    const { lineworks, env } = setup();
    const unsafe = await handleAlcProxy(
      alcReq("/alc-proxy/api/lineworks/x%2f%2e%2e%2fdeploy-check", { method: "GET" }),
      env,
    );
    expect(await unsafe.text()).not.toBe("from-binding");
    expect(lineworks.fetch).not.toHaveBeenCalled();
  });

  it("(d) 端末通知 (sendDeviceNotify) も binding へ。{recipient_id, text} を Content-Type だけで送り、token は作らない", async () => {
    const { lineworks, cloudRun, env } = setup();
    const res = await sendDeviceNotify(env, "r1", "hello", { event: "t" });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = lineworks.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-lineworks${SEND}`);
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(JSON.parse(String(init!.body))).toEqual({ recipient_id: "r1", text: "hello" });
    expect(internalAuthToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(e) 端末通知は binding 未定義なら 404 (Cloud Run へは行かない)", async () => {
    const { cloudRun, env } = setup({ ALC_LINEWORKS: undefined });
    const res = await sendDeviceNotify(env, "r1", "hello", { event: "t" });
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(f) 端末通知の binding の失敗は今までどおり 502 (本文は返さない)", async () => {
    const { lineworks, env } = setup();
    lineworks.fetch.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "recipient_not_found" }), { status: 404 }),
    );
    const res = await sendDeviceNotify(env, "r1", "hello", { event: "t" });
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: "upstream error" });
  });
});

describe("notify の口 → ALC_NOTIFY binding (Refs ippoan/rust-alc-api#747)", () => {
  /** UUID の形 (8-4-4-4-12) を 1 文字の繰り返しで組み立てる。 */
  const uuidOf = (c: string) => [8, 4, 4, 4, 12].map((n) => c.repeat(n)).join("-");
  const DOC = uuidOf("a");
  const DISTRIBUTE = `/api/notify/documents/${DOC}/distribute`;
  const RID = uuidOf("2");
  /** worker (ippoan/alc-notify-worker の crates/notify) に在る口のうち、画面用と管理画面用の両方が引くもの。 */
  const SHARED_PATHS = [
    "/api/notify/recipients",
    "/api/notify/recipients/bulk",
    `/api/notify/recipients/${RID}`,
    "/api/notify/groups",
    `/api/notify/groups/${RID}`,
    `/api/notify/groups/${RID}/members`,
    `/api/notify/groups/${RID}/members/${RID}`,
    "/api/notify/lineworks/channels",
    `/api/notify/lineworks/channels/${RID}`,
    `/api/notify/lineworks/channels/${RID}/test-send`,
    "/api/notify/line-config",
    "/api/notify/lineworks/users",
    "/api/notify/lineworks/login-activity",
    "/api/notify/test-distribute",
    "/api/notify/employees",
    "/api/notify/recipients/link-employees-by-name",
  ];
  /** Cloud Run に残る notify の口と、近い名前の path (表が拾ってはいけない)。 */
  /** 文書とメールの閲覧 (W8c-1)。画面用の GET だけが worker へ (同じ path の DELETE・POST は Cloud Run)。 */
  const READ_PATHS = [
    "/api/notify/documents",
    `/api/notify/documents/${DOC}`,
    `/api/notify/documents/${DOC}/preview`,
    `/api/notify/documents/${DOC}/download`,
    `/api/notify/documents/${DOC.toUpperCase()}`,
    "/api/notify/emails",
    `/api/notify/emails/${RID}`,
  ];
  /** 文書の書きの口 (W8c-2)。画面用の決まった method だけが worker へ。 */
  const WRITE_ROUTES: [string, string][] = [
    ["DELETE", `/api/notify/documents/${DOC}`],
    ["DELETE", `/api/notify/documents/${DOC.toUpperCase()}`],
    ["POST", "/api/notify/documents/upload"],
    ["POST", `/api/notify/documents/${DOC}/redact-recompute`],
    ["POST", `/api/notify/documents/${DOC}/extract-recompute`],
  ];
  const CLOUD_RUN_PATHS = [
    "/api/notify/documents/search",
    "/api/notify/documents/upload/",
    "/api/notify/documents/uploadx",
    `/api/notify/documents/${DOC}/recompute`,
    `/api/notify/documents/${DOC}/redact-recompute/`,
    `/api/notify/documents/${DOC}/extract-recomputex`,
    `/api/notify/documents/not-a-uuid/redact-recompute`,
    "/api/notify/documents/not-a-uuid",
    `/api/notify/documents/${DOC}x`,
    `/api/notify/documents/${DOC}/`,
    `/api/notify/documents/${DOC}/previewx`,
    `/api/notify/documents/${DOC}/download/x`,
    "/api/notify/documents/",
    "/api/notify/emails/",
    "/api/notify/emails/not-a-uuid",
    `/api/notify/emails/${RID}/x`,
    "/api/notify/ingest",
    "/api/notify/line/webhook",
    "/api/notify/read/tok",
    "/api/notify/v/tok",
    "/api/notify/v/tok/file",
    "/api/notify/register-view",
    "/api/notify/test/redact-pdf",
    "/api/notify/lineworks",
    "/api/notify/lineworks/",
    "/api/notify/lineworks/users/x",
    "/api/notify/lineworks/login-activity/x",
    "/api/notify/line-config/x",
    "/api/notify/test-distribute/x",
    "/api/notify/recipientsx",
    "/api/notify/groupsx",
    "/api/notify/lineworks/channelsx",
    "/api/internal/lineworks/bot-secret",
    "/api/internal/lineworks/event",
  ];

  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("worker に在る口は、画面用と管理画面用が ALC_NOTIFY へ解決される。内部用・端末用は null", () => {
    const { notify, env } = setup();
    const target = { fetcher: notify, host: "alc-notify" };
    for (const path of SHARED_PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "admin"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
    }
  });

  it("アルコール検知メールの宛先の口は画面用・管理画面用・端末用 (運行管理者席) が ALC_NOTIFY へ。内部用は null。近い path は拾わない", () => {
    const { notify, env } = setup();
    const target = { fetcher: notify, host: "alc-notify" };
    for (const path of ["/api/notify/alert-mail", `/api/notify/alert-mail/${RID}`, `/api/notify/alert-mail/${RID.toUpperCase()}`]) {
      for (const proxy of ["browser", "admin", "device"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(target);
      }
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
    }
    for (const near of [
      "/api/notify/alert-mailx",
      "/api/notify/alert-mail/",
      "/api/notify/alert-mail/not-a-uuid",
      `/api/notify/alert-mail/${RID}/x`,
      `/api/notify/alert-mail/${RID}x`,
    ]) {
      expect(resolveAlcBinding(near, env, "device"), near).toBeNull();
    }
  });

  it("名前の無い着信の LINE WORKS の知らせの宛先の口は画面用・管理画面用・端末用が ALC_NOTIFY へ。内部用は null。近い path は拾わない", () => {
    const { notify, env } = setup();
    for (const path of ["/api/notify/lineworks-notice", "/api/notify/lineworks-notice/candidates"]) {
      for (const proxy of ["browser", "admin", "device"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual({ fetcher: notify, host: "alc-notify" });
      }
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
    }
    for (const near of [
      "/api/notify/lineworks-noticex",
      "/api/notify/lineworks-notice/",
      `/api/notify/lineworks-notice/${RID}`,
      "/api/notify/lineworks-notice/candidates/x",
    ]) {
      expect(resolveAlcBinding(near, env, "device"), near).toBeNull();
    }
  });

  it("文書の配信 (pattern) は画面用だけ。管理画面用・内部用・端末用は null", () => {
    const { notify, env } = setup();
    expect(resolveAlcBinding(DISTRIBUTE, env, "browser")).toEqual({ fetcher: notify, host: "alc-notify" });
    expect(resolveAlcBinding(DISTRIBUTE, env, "admin")).toBeNull();
    expect(resolveAlcBinding(DISTRIBUTE, env, "internal")).toBeNull();
    expect(resolveAlcBinding(DISTRIBUTE, env, "device")).toBeNull();
  });

  it("文書の配信の pattern は、UUID でない id・末尾の余り・頭の余り・.. を拾わない", () => {
    const { env } = setup();
    for (const path of [
      "/api/notify/documents/not-a-uuid/distribute",
      `/api/notify/documents/${DOC}x/distribute`,
      `/api/notify/documents/${DOC.toUpperCase()}/distribute`,
      `/api/notify/documents/${DOC}/distribute/`,
      `/api/notify/documents/${DOC}/distributex`,
      `/api/notify/documents/${DOC}/distribute/x`,
      `/x/api/notify/documents/${DOC}/distribute`,
      `/api/notify/documents/../${DOC.slice(3)}/distribute`,
      `/api/notify/documents/${DOC}/../distribute`,
      "/api/notify/documents//distribute",
    ]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("Cloud Run に残る notify の口 (search・ingest・viewer・webhook・既読・内部の LINE WORKS) と近い名前の path は回らない", () => {
    const { env } = setup();
    for (const path of CLOUD_RUN_PATHS) {
      for (const proxy of ["browser", "admin", "internal", "device"] as const) {
        for (const method of ["GET", "POST", "DELETE"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
  });

  it("文書とメールの閲覧 (W8c-1) は画面用の GET だけ ALC_NOTIFY へ。POST・PUT・ほかの proxy は null (= Cloud Run)", () => {
    const { notify, env } = setup();
    for (const path of READ_PATHS) {
      expect(resolveAlcBinding(path, env, "browser", "GET"), path).toEqual({ fetcher: notify, host: "alc-notify" });
      expect(resolveAlcBinding(path, env, "browser", "get"), path).toEqual({ fetcher: notify, host: "alc-notify" });
      // DELETE を受けるのは文書 1 件の path だけ (書きの口の検査)
      const deletable = /^\/api\/notify\/documents\/[0-9a-f-]{36}$/i.test(path);
      for (const method of deletable ? ["POST", "PUT", undefined] : ["DELETE", "POST", "PUT", undefined]) {
        expect(resolveAlcBinding(path, env, "browser", method), `${method} ${path}`).toBeNull();
      }
      for (const proxy of ["admin", "internal", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("文書の書きの口 (W8c-2) は画面用の決まった method だけ ALC_NOTIFY へ。ほかの method・proxy は null", () => {
    const { notify, env } = setup();
    for (const [method, path] of WRITE_ROUTES) {
      expect(resolveAlcBinding(path, env, "browser", method), `${method} ${path}`).toEqual({
        fetcher: notify,
        host: "alc-notify",
      });
      expect(resolveAlcBinding(path, env, "browser", method.toLowerCase()), path).toEqual({
        fetcher: notify,
        host: "alc-notify",
      });
      for (const proxy of ["admin", "internal", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${path}`).toBeNull();
      }
    }
    // upload と recompute は POST だけ
    for (const path of ["/api/notify/documents/upload", `/api/notify/documents/${DOC}/redact-recompute`]) {
      for (const method of ["GET", "DELETE", "PUT", undefined]) {
        expect(resolveAlcBinding(path, env, "browser", method), `${method} ${path}`).toBeNull();
      }
    }
  });

  it("メールの取り込み /api/notify/ingest は、どの proxy・method でも振り分けない (外からどの tenant にも書けないように)", () => {
    const { env } = setup();
    for (const path of ["/api/notify/ingest", "/api/notify/ingest/", "/api/notify/ingest?x=1", "/api/notify/INGEST"]) {
      for (const proxy of ["browser", "admin", "internal", "device", "rpc"] as const) {
        for (const method of ["GET", "POST", "PUT", "DELETE", undefined]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
    // 表のどの行も ingest を拾わない
    for (const route of ALC_BINDING_ROUTES) {
      const hit =
        route.match === "pattern"
          ? route.pattern.test("/api/notify/ingest")
          : route.match === "prefix"
            ? "/api/notify/ingest".startsWith(route.path)
            : route.path === "/api/notify/ingest";
      expect(hit, JSON.stringify(route.match === "pattern" ? String(route.pattern) : route.path)).toBe(false);
    }
  });

  it("notify の不具合報告の内部口 /api/internal/notify/bug-report は、どの proxy・method でも振り分けない (Service Binding 専用。Refs ippoan/alc-app#1182)", () => {
    const { env } = setup();
    const paths = [
      "/api/internal/notify/bug-report",
      "/api/internal/notify/bug-report/",
      "/api/internal/notify/bug-report?x=1",
      "/api/internal/notify/BUG-REPORT",
      "/api/internal/notify/",
    ];
    for (const path of paths) {
      for (const proxy of ["browser", "admin", "internal", "device", "rpc"] as const) {
        for (const method of ["GET", "POST", "PUT", "DELETE", undefined]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
    // 表のどの行も内部口を拾わない
    for (const route of ALC_BINDING_ROUTES) {
      const hit =
        route.match === "pattern"
          ? route.pattern.test("/api/internal/notify/bug-report")
          : route.match === "prefix"
            ? "/api/internal/notify/bug-report".startsWith(route.path)
            : route.path === "/api/internal/notify/bug-report";
      expect(hit, JSON.stringify(route.match === "pattern" ? String(route.pattern) : route.path)).toBe(false);
    }
  });

  it("notify の不具合報告の内部口は、画面用の alc-proxy から 404 (alc-notify へ届かない)", async () => {
    const { notify, cloudRun, env } = setup();
    for (const method of ["GET", "POST"]) {
      const res = await handleAlcProxy(alcReq("/alc-proxy/api/internal/notify/bug-report", { method }), env);
      expect(res.status, method).toBe(404);
    }
    expect(notify.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(h) alc-proxy の文書の GET・DELETE・upload・recompute は binding。upload の multipart の本文と Content-Type はそのまま", async () => {
    const { notify, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq(`/alc-proxy/api/notify/documents/${DOC}/preview?original=true`, { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(notify.fetch.mock.calls[0]![0]).toBe(`https://alc-notify/api/notify/documents/${DOC}/preview?original=true`);

    await handleAlcProxy(alcReq(`/alc-proxy/api/notify/documents/${DOC}`, { method: "DELETE" }), env);
    expect(notify.fetch.mock.calls[1]![0]).toBe(`https://alc-notify/api/notify/documents/${DOC}`);
    expect((notify.fetch.mock.calls[1]![1] as RequestInit).method).toBe("DELETE");

    const multipart = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\n\r\n%PDF\r\n--b--\r\n";
    await handleAlcProxy(
      alcReq("/alc-proxy/api/notify/documents/upload", {
        body: multipart,
        headers: { "Content-Type": "multipart/form-data; boundary=b" },
      }),
      env,
    );
    const [url, init] = notify.fetch.mock.calls[2]!;
    expect(url).toBe("https://alc-notify/api/notify/documents/upload");
    expect((init as RequestInit).method).toBe("POST");
    expect(((init as RequestInit).headers as Record<string, string>)["Content-Type"]).toBe(
      "multipart/form-data; boundary=b",
    );
    expect(new TextDecoder().decode((init as RequestInit).body as ArrayBuffer)).toBe(multipart);

    await handleAlcProxy(alcReq(`/alc-proxy/api/notify/documents/${DOC}/extract-recompute`, { body: "" }), env);
    expect(notify.fetch.mock.calls[3]![0]).toBe(`https://alc-notify/api/notify/documents/${DOC}/extract-recompute`);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("binding が未定義なら、どの行も null (= Cloud Run)", () => {
    const { env } = setup({ ALC_NOTIFY: undefined });
    for (const path of [...SHARED_PATHS, DISTRIBUTE]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "admin"), path).toBeNull();
    }
  });

  it("(a) alc-proxy の文書の配信は binding に届く (付け直したヘッダだけ。Authorization は渡さない)", async () => {
    const { notify, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq(`/alc-proxy${DISTRIBUTE}`, { body: "{}" }), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = notify.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-notify${DISTRIBUTE}`);
    const h = init!.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBeTruthy();
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(b) alc-proxy の表に無い口 (文書の search) は binding があっても 404", async () => {
    const { notify, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/notify/documents/search", { method: "GET" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(notify.fetch).not.toHaveBeenCalled();
  });

  it("(c) alc-proxy の %2e%2e%2f を含む notify の path は 403 で binding に届かない", async () => {
    const { notify, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/notify/recipients/%2e%2e%2fx", { method: "GET" }), env);
    expect(res.status).toBe(403);
    expect(notify.fetch).not.toHaveBeenCalled();
  });

  function adminReq(path: string, init: RequestInit = {}) {
    return new Request(`https://auth.test.example${path}`, {
      method: init.method ?? "GET",
      headers: { Authorization: `Bearer ${makeJwt(TEST_JWT_SECRET)}`, ...(init.headers as Record<string, string>) },
      body: init.body,
    });
  }

  it("(d) admin-notify-api は binding へ。X-Tenant-ID / X-User-* を付け、Cloud Run 用の Authorization は付けない", async () => {
    const { notify, cloudRun, env } = setup();
    const body = JSON.stringify({ name: "g" });
    const res = await handleAdminNotifyApi(
      adminReq("/admin/notify/api/notify/groups?x=1", {
        method: "POST",
        body,
        headers: { "Content-Type": "application/json" },
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = notify.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-notify/api/notify/groups?x=1");
    expect(init!.method).toBe("POST");
    expect(init!.redirect).toBe("manual");
    expect(init!.body).toBe(body);
    const h = init!.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBe(TENANT);
    expect(h["X-User-Role"]).toBe("admin");
    expect(h["X-User-ID"]).toBeTruthy();
    expect(h["Content-Type"]).toBe("application/json");
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(e) admin-notify-api の表に無い口・文書の配信 (画面用だけの行) は binding があっても 404", async () => {
    const { notify, cloudRun, env } = setup();
    for (const path of ["/api/notify/documents", DISTRIBUTE]) {
      const res = await handleAdminNotifyApi(adminReq(`/admin/notify${path}`, { method: "POST", body: "{}" }), env);
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).toBe('{"error":"not_found"}');
    }
    expect(notify.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(f) admin-notify-api は binding 未定義なら 404", async () => {
    const { notify, cloudRun, env } = setup({ ALC_NOTIFY: undefined });
    const res = await handleAdminNotifyApi(adminReq("/admin/notify/api/notify/lineworks/users"), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
    expect(notify.fetch).not.toHaveBeenCalled();
  });

  it("(g) admin-notify-api の %2e%2e%2f を含む path は 403 で binding に届かない", async () => {
    const { notify, cloudRun, env } = setup();
    const res = await handleAdminNotifyApi(adminReq("/admin/notify/api/notify/recipients/%2e%2e%2fx"), env);
    expect(res.status).toBe(403);
    expect(notify.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(h) api-line-users の一覧と削除は binding へ (X-Tenant-ID 付き・Authorization なし)", async () => {
    const { notify, cloudRun, env } = setup();
    notify.fetch.mockResolvedValueOnce(
      new Response(
        JSON.stringify([
          { id: "r1", name: "a", line_user_id: "U1", enabled: true },
          { id: "r2", name: "b", line_user_id: null, enabled: true },
        ]),
        { status: 200 },
      ),
    );
    const list = await handleLineUsersList(adminReq("/api/line-users/list", { method: "POST" }), env);
    expect(await list.json()).toEqual({ recipients: [{ id: "r1", name: "a", lineUserId: "U1", enabled: true }] });
    const del = await handleLineUserDelete(
      adminReq("/api/line-users/delete", { method: "POST", body: JSON.stringify({ id: RID }) }),
      env,
    );
    expect(await del.json()).toEqual({ success: true });

    expect(notify.fetch).toHaveBeenCalledTimes(2);
    const [listUrl, listInit] = notify.fetch.mock.calls[0]!;
    expect(listUrl).toBe("https://alc-notify/api/notify/recipients");
    expect(listInit!.method).toBe("GET");
    const [delUrl, delInit] = notify.fetch.mock.calls[1]!;
    expect(delUrl).toBe(`https://alc-notify/api/notify/recipients/${RID}`);
    expect(delInit!.method).toBe("DELETE");
    for (const init of [listInit, delInit]) {
      const h = init!.headers as Record<string, string>;
      expect(h["X-Tenant-ID"]).toBe(TENANT);
      expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    }
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(i) api-line-users は binding 未定義なら Cloud Run へ行かず notify binding にも届かない", async () => {
    const { notify, cloudRun, env } = setup({ ALC_NOTIFY: undefined });
    await handleLineUsersList(adminReq("/api/line-users/list", { method: "POST" }), env);
    await handleLineUserDelete(
      adminReq("/api/line-users/delete", { method: "POST", body: JSON.stringify({ id: RID }) }),
      env,
    );
    expect(cloudRun).not.toHaveBeenCalled();
    expect(notify.fetch).not.toHaveBeenCalled();
  });

  it("(j) api-line-users の削除で id が encode されて % を含む path は 403 で binding に届かない", async () => {
    const { notify, env } = setup();
    const res = await handleLineUserDelete(
      adminReq("/api/line-users/delete", { method: "POST", body: JSON.stringify({ id: "../x" }) }),
      env,
    );
    expect(res.status).toBe(403);
    expect(notify.fetch).not.toHaveBeenCalled();
  });
});

describe("trouble の口 → ALC_TROUBLE binding (Refs ippoan/rust-alc-api#747)", () => {
  /** UUID の形 (8-4-4-4-12) を 1 文字の繰り返しで組み立てる。 */
  const uuidOf = (c: string) => [8, 4, 4, 4, 12].map((n) => c.repeat(n)).join("-");
  const ID = uuidOf("b");
  const FIRE = `/api/internal/trouble/schedules/${ID}/fire`;
  /** worker (ippoan/alc-trouble-worker の crates/trouble) の router に在る口 (rust の trouble の口と同じ集合)。 */
  const TROUBLE_PATHS = [
    "/api/trouble",
    "/api/trouble/categories",
    `/api/trouble/categories/${ID}`,
    "/api/trouble/offices",
    `/api/trouble/offices/${ID}`,
    "/api/trouble/progress-statuses",
    `/api/trouble/progress-statuses/${ID}`,
    "/api/trouble/task-types",
    `/api/trouble/task-types/${ID}`,
    "/api/trouble/task-statuses",
    `/api/trouble/task-statuses/${ID}`,
    "/api/trouble/field-layout",
    "/api/trouble/notification-prefs",
    `/api/trouble/notification-prefs/${ID}`,
    "/api/trouble/tickets",
    "/api/trouble/tickets/csv",
    `/api/trouble/tickets/${ID}`,
    `/api/trouble/tickets/${ID}/transition`,
    `/api/trouble/tickets/${ID}/history`,
    `/api/trouble/tickets/${ID}/tasks`,
    `/api/trouble/tickets/${ID}/tasks/reorder`,
    `/api/trouble/tickets/${ID}/files`,
    `/api/trouble/tickets/${ID}/files/trash`,
    `/api/trouble/tickets/${ID}/schedules`,
    "/api/trouble/workflow/setup",
    "/api/trouble/workflow/states",
    `/api/trouble/workflow/states/${ID}`,
    "/api/trouble/workflow/transitions",
    `/api/trouble/workflow/transitions/${ID}`,
    "/api/trouble/tasks",
    `/api/trouble/tasks/${ID}`,
    `/api/trouble/tasks/${ID}/files`,
    `/api/trouble/files/${ID}`,
    `/api/trouble/files/${ID}/download`,
    `/api/trouble/files/${ID}/restore`,
    `/api/trouble/task-files/${ID}`,
    `/api/trouble/task-files/${ID}/download`,
    "/api/trouble/schedules",
    `/api/trouble/schedules/${ID}`,
    "/api/trouble/lineworks/members",
  ];

  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
    vi.mocked(internalAuthToken).mockReset();
    vi.mocked(internalAuthToken).mockResolvedValue("fake-internal-jwt");
  });

  function setupTrouble(overrides: Record<string, unknown> = {}) {
    const trouble = makeBinding();
    return { trouble, ...setup({ ALC_TROUBLE: trouble as unknown as Fetcher, ...overrides }) };
  }

  it("/api/trouble/ の口は画面用だけ ALC_TROUBLE へ。内部用・端末用・管理画面用は null", () => {
    const { trouble, env } = setupTrouble();
    const target = { fetcher: trouble, host: "alc-trouble" };
    for (const path of TROUBLE_PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "admin"), path).toBeNull();
    }
  });

  it("/api/trouble の近い名前 (/api/troublex・/api/trouble-x) は回らない", () => {
    const { env } = setupTrouble();
    for (const path of ["/api/troublex", "/api/trouble-x", "/api/troubles/tickets"]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("予約の発火 (pattern) は内部用だけ ALC_TROUBLE へ。大文字の UUID も内部用の分類と同じく拾う。画面用・端末用・管理画面用は null", () => {
    const { trouble, env } = setupTrouble();
    const target = { fetcher: trouble, host: "alc-trouble" };
    expect(resolveAlcBinding(FIRE, env, "internal")).toEqual(target);
    expect(resolveAlcBinding(FIRE.replace(ID, ID.toUpperCase()), env, "internal")).toEqual(target);
    expect(resolveAlcBinding(FIRE, env, "browser")).toBeNull();
    expect(resolveAlcBinding(FIRE, env, "device")).toBeNull();
    expect(resolveAlcBinding(FIRE, env, "admin")).toBeNull();
  });

  it("発火の pattern は、UUID でない id・末尾の余り・頭の余り・.. を拾わない", () => {
    const { env } = setupTrouble();
    for (const path of [
      "/api/internal/trouble/schedules/not-a-uuid/fire",
      `/api/internal/trouble/schedules/${ID}x/fire`,
      `/api/internal/trouble/schedules/${ID}/fire/`,
      `/api/internal/trouble/schedules/${ID}/firex`,
      `/api/internal/trouble/schedules/${ID}/fire/x`,
      `/x/api/internal/trouble/schedules/${ID}/fire`,
      `/api/internal/trouble/schedules/../${ID.slice(3)}/fire`,
      `/api/internal/trouble/schedules/${ID}/../fire`,
      "/api/internal/trouble/schedules//fire",
      `/api/internal/trouble/schedules/${ID}`,
      "/api/internal/trouble/schedules",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら、どの行も null (= Cloud Run)", () => {
    const { env } = setup();
    for (const path of TROUBLE_PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
    expect(resolveAlcBinding(FIRE, env, "internal")).toBeNull();
  });

  it("(a) alc-proxy の trouble の口は binding に届く (付け直したヘッダだけ。Authorization は渡さない)", async () => {
    const { trouble, cloudRun, env } = setupTrouble();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/trouble/tickets?status=open", { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = trouble.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-trouble/api/trouble/tickets?status=open");
    const h = init!.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBeTruthy();
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("(b) alc-proxy の %2e%2e%2f を含む trouble の path は 403 で binding に届かない", async () => {
    const { trouble, env } = setupTrouble();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/trouble/tickets/%2e%2e%2fx", { method: "GET" }), env);
    expect(res.status).toBe(403);
    expect(trouble.fetch).not.toHaveBeenCalled();
  });

  it("(c) alc-internal-proxy の発火は binding に届く。ALC_LINEWORKS へは行かず、token は作らない", async () => {
    const { trouble, lineworks, cloudRun, env } = setupTrouble();
    vi.mocked(internalAuthToken).mockRejectedValue(new Error("boom"));
    const res = await handleAlcInternalProxy(
      internalReq(`/alc-internal-proxy${FIRE}`, { "content-type": "application/json" }, "{}"),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = trouble.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-trouble${FIRE}`);
    expect(init!.method).toBe("POST");
    expect(init!.redirect).toBe("manual");
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(internalAuthToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
    expect(lineworks.fetch).not.toHaveBeenCalled();
  });

  it("(d) alc-internal-proxy の発火は binding 未定義なら 404", async () => {
    const { cloudRun, env } = setup();
    const res = await handleAlcInternalProxy(internalReq(`/alc-internal-proxy${FIRE}`, {}, "{}"), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("拠点カメラの切り出し → ALC_CAM_CLIPS binding (ippoan/alc-cam)", () => {
  it("/api/cam-clips/ は画面用と端末用が ALC_CAM_CLIPS へ。内部用・管理画面用と近い名前は null", () => {
    const clips = makeBinding();
    const { env } = setup({ ALC_CAM_CLIPS: clips as unknown as Fetcher });
    const target = { fetcher: clips, host: "alc-cam-sd-ingest" };
    // 端末用で通せる口は device-data-proxy の許可表 (運行管理者席の GET /cameras だけ) が絞る
    for (const path of [
      "/api/cam-clips/cameras",
      "/api/cam-clips/clips",
      "/api/cam-clips/clips/TS-NS320W-55/20261023T125800_20261023T125930.mp4",
    ]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "admin"), path).toBeNull();
    }
    expect(resolveAlcBinding("/api/cam-clipsx", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/cam-clipsx", env, "device")).toBeNull();
  });

  it("binding が無ければ null (= Cloud Run)", () => {
    const { env } = setup({});
    expect(resolveAlcBinding("/api/cam-clips/clips", env, "browser")).toBeNull();
  });
});

describe("測定の口 → ALC_MEASUREMENTS binding (Refs ippoan/alc-app#436)", () => {
  /** UUID の形 (8-4-4-4-12) を 1 文字の繰り返しで組み立てる。 */
  const uuidOf = (c: string) => [8, 4, 4, 4, 12].map((n) => c.repeat(n)).join("-");
  const ID = uuidOf("c");
  /** worker (ippoan/alc-measurements-worker) に在る 8 口: [method, path]。 */
  const MEASUREMENT_ROUTES: ReadonlyArray<readonly [string, string]> = [
    ["POST", "/api/measurements"],
    ["GET", "/api/measurements"],
    ["POST", "/api/measurements/start"],
    ["GET", `/api/measurements/${ID}`],
    ["PUT", `/api/measurements/${ID}`],
    ["GET", `/api/measurements/${ID}/face-photo`],
    ["GET", `/api/measurements/${ID}/video`],
    ["POST", `/api/measurements/${ID}/tenko`],
  ];

  function setupMeasurements() {
    const measurements = makeBinding();
    return { measurements, ...setup({ ALC_MEASUREMENTS: measurements as unknown as Fetcher }) };
  }

  it("8 口は画面用と端末用が ALC_MEASUREMENTS へ。内部用・管理画面用は null", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const [method, path] of MEASUREMENT_ROUTES) {
      expect(resolveAlcBinding(path, env, "browser"), `${method} ${path}`).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), `${method} ${path}`).toEqual(target);
      expect(resolveAlcBinding(path, env, "internal"), `${method} ${path}`).toBeNull();
      expect(resolveAlcBinding(path, env, "admin"), `${method} ${path}`).toBeNull();
    }
  });

  it("alert-test (受信者管理のテスト送信) は画面用・管理画面用・端末用 (運行管理者席) が ALC_MEASUREMENTS へ。内部用は null", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    const path = "/api/measurements/alert-test";
    expect(resolveAlcBinding(path, env, "browser")).toEqual(target);
    expect(resolveAlcBinding(path, env, "admin")).toEqual(target);
    expect(resolveAlcBinding(path, env, "device")).toEqual(target);
    expect(resolveAlcBinding(path, env, "internal")).toBeNull();
    for (const near of ["/api/measurements/alert-test/x", "/api/measurements/alert-testx"]) {
      expect(resolveAlcBinding(near, env, "browser"), near).toBeNull();
      expect(resolveAlcBinding(near, env, "admin"), near).toBeNull();
      expect(resolveAlcBinding(near, env, "device"), near).toBeNull();
    }
  });

  it("bp-count (血圧の回数の問い合わせ) は画面用と端末用が ALC_MEASUREMENTS へ。内部用・管理画面用は null (Refs ippoan/alc-app#676)", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    const path = "/api/measurements/bp-count";
    expect(resolveAlcBinding(path, env, "browser")).toEqual(target);
    expect(resolveAlcBinding(path, env, "device")).toEqual(target);
    expect(resolveAlcBinding(path, env, "internal")).toBeNull();
    expect(resolveAlcBinding(path, env, "admin")).toBeNull();
    for (const near of ["/api/measurements/bp-count/x", "/api/measurements/bp-countx"]) {
      expect(resolveAlcBinding(near, env, "browser"), near).toBeNull();
      expect(resolveAlcBinding(near, env, "device"), near).toBeNull();
    }
  });

  it("bp-report-test (血圧の日報のテスト送信) は画面用と管理画面用が ALC_MEASUREMENTS へ。端末用・内部用は null", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    const path = "/api/measurements/bp-report-test";
    expect(resolveAlcBinding(path, env, "browser")).toEqual(target);
    expect(resolveAlcBinding(path, env, "admin")).toEqual(target);
    expect(resolveAlcBinding(path, env, "device")).toBeNull();
    expect(resolveAlcBinding(path, env, "internal")).toBeNull();
    for (const near of ["/api/measurements/bp-report-test/x", "/api/measurements/bp-report-testx"]) {
      expect(resolveAlcBinding(near, env, "browser"), near).toBeNull();
      expect(resolveAlcBinding(near, env, "admin"), near).toBeNull();
    }
  });

  it("血圧の通知の設定 (/api/bp-notify/) は画面用だけが ALC_MEASUREMENTS へ。端末用・内部用・管理画面用は null", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const path of [
      "/api/bp-notify/settings",
      `/api/bp-notify/settings/${ID}`,
      "/api/bp-notify/lineworks-users",
      "/api/bp-notify/link-by-name",
    ]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "internal"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "admin"), path).toBeNull();
    }
    expect(resolveAlcBinding("/api/bp-notifyx", env, "browser")).toBeNull();
  });

  it("血圧を外す口 (POST /exclude-bp) は画面用の POST だけが ALC_MEASUREMENTS へ。端末用・内部用・管理画面用・他の method は null", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const path of [`/api/measurements/${ID}/exclude-bp`, `/api/measurements/${ID.toUpperCase()}/exclude-bp`]) {
      expect(resolveAlcBinding(path, env, "browser", "POST"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "browser", "post"), path).toEqual(target);
      for (const method of ["GET", "PUT", "DELETE"]) {
        expect(resolveAlcBinding(path, env, "browser", method), `${method} ${path}`).toBeNull();
      }
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
      for (const proxy of ["device", "internal", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "POST"), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const near of [`/api/measurements/${ID}/exclude-bp/x`, `/api/measurements/${ID}/exclude-bpx`, "/api/measurements/m-1/exclude-bp"]) {
      expect(resolveAlcBinding(near, env, "browser", "POST"), near).toBeNull();
    }
  });

  it("点呼の本人確認の顔写真 (GET /api/tenko/identity-events/{uuid}/face-photo) は画面用と端末用の GET だけが ALC_MEASUREMENTS へ (Refs ippoan/alc-app#720)", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const path of [`/api/tenko/identity-events/${ID}/face-photo`, `/api/tenko/identity-events/${ID.toUpperCase()}/face-photo`]) {
      for (const proxy of ["browser", "device"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toEqual(target);
        for (const method of ["POST", "PUT", "DELETE"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
      for (const proxy of ["internal", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const near of [`/api/tenko/identity-events/${ID}/face-photo/x`, `/api/tenko/identity-events/${ID}`, "/api/tenko/identity-events/x/face-photo"]) {
      expect(resolveAlcBinding(near, env, "browser", "GET"), near).toBeNull();
    }
  });

  it("認証の履歴の写真 (GET /api/auth-log/{vein|face}/{uuid}/photo) は画面用と端末用の GET だけが ALC_MEASUREMENTS へ。/api/vein/ の prefix には吸われない (Refs yhonda-ohishi-alc/alc-app#676)", () => {
    const measurements = makeBinding();
    const vein = makeBinding();
    const { env } = setup({ ALC_MEASUREMENTS: measurements as unknown as Fetcher, ALC_VEIN: vein as unknown as Fetcher });
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const kind of ["vein", "face"]) {
      for (const path of [`/api/auth-log/${kind}/${ID}/photo`, `/api/auth-log/${kind}/${ID.toUpperCase()}/photo`]) {
        for (const proxy of ["browser", "device"] as const) {
          expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toEqual(target);
          for (const method of ["POST", "PUT", "DELETE"]) {
            expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
          }
        }
        for (const proxy of ["internal", "admin", "rpc"] as const) {
          expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
        }
      }
    }
    for (const near of [
      `/api/auth-log/vein/${ID}/photo/x`,
      `/api/auth-log/vein/${ID}`,
      `/api/auth-log/shot/${ID}/photo`,
      "/api/auth-log/face/x/photo",
    ]) {
      expect(resolveAlcBinding(near, env, "browser", "GET"), near).toBeNull();
    }
    // 履歴の一覧そのものは今までどおり alc-vein へ
    expect(resolveAlcBinding("/api/vein/auth-log", env, "browser", "GET")).toEqual({ fetcher: vein, host: "alc-vein" });
  });

  it("業務後点呼の運行報告の音声 (GET /api/tenko/sessions/{uuid}/report-audio/{vehicle_road|driver_alternation}) は画面用と端末用の GET だけが ALC_MEASUREMENTS へ (Refs yhonda-ohishi-alc/alc-app#676)", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const id of [ID, ID.toUpperCase()]) {
      for (const kind of ["vehicle_road", "driver_alternation"]) {
        const path = `/api/tenko/sessions/${id}/report-audio/${kind}`;
        for (const proxy of ["browser", "device"] as const) {
          expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toEqual(target);
          for (const method of ["POST", "PUT", "DELETE"]) {
            expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
          }
        }
        for (const proxy of ["internal", "admin"] as const) {
          expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
        }
      }
    }
    for (const near of [
      `/api/tenko/sessions/${ID}/report-audio/video`,
      `/api/tenko/sessions/${ID}/report-audio/vehicle_road/x`,
      `/api/tenko/sessions/${ID}/report-audio`,
      "/api/tenko/sessions/x/report-audio/vehicle_road",
    ]) {
      expect(resolveAlcBinding(near, env, "browser", "GET"), near).toBeNull();
    }
  });

  it("社員の顔の登録の写真 (GET /api/employees/{uuid}/face-photo) は画面用と端末用の GET だけが ALC_MEASUREMENTS へ。社員のほかの口は alc-people のまま (Refs ippoan/alc-app#975 #1033)", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const path of [`/api/employees/${ID}/face-photo`, `/api/employees/${ID.toUpperCase()}/face-photo`]) {
      for (const proxy of ["browser", "device"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toEqual(target);
        for (const method of ["POST", "PUT", "DELETE"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
      for (const proxy of ["internal", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const near of [`/api/employees/${ID}/face-photo/x`, `/api/employees/${ID}/face`, "/api/employees/x/face-photo"]) {
      expect(resolveAlcBinding(near, env, "browser", "GET")?.host, near).not.toBe("alc-measurements");
    }
  });

  describe("遠隔点呼の通話の録画 /api/tenko-call-recordings (Refs ippoan/alc-app#870)", () => {
    const NAME = "driver-0001-1765330000000.webm";
    const PATHS = [
      `/api/tenko-call-recordings/${ID}`,
      `/api/tenko-call-recordings/${ID.toUpperCase()}`,
      `/api/tenko-call-recordings/${ID}/${NAME}`,
    ];

    async function deviceReq(path: string, method: string, role: string) {
      const token = await signTestJwt({ sub: "device-1", tenant_id: TENANT, role }, TEST_JWT_SECRET);
      return new Request(`https://auth.test.example/device-data-proxy${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}`, ...(method === "GET" ? {} : { "content-type": "video/webm" }) },
        ...(method === "GET" ? {} : { body: new Uint8Array([0x1a, 0x45, 0xdf, 0xa3]) }),
      });
    }

    it("3 本は画面用と端末用だけ ALC_MEASUREMENTS へ。uuid でない・name の形が違う・段の余りは回らない", () => {
      const { measurements, env } = setupMeasurements();
      const target = { fetcher: measurements, host: "alc-measurements" };
      for (const path of PATHS) {
        for (const proxy of ["browser", "device"] as const) {
          for (const method of ["GET", "POST"]) {
            expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toEqual(target);
          }
        }
        for (const proxy of ["internal", "admin", "rpc"] as const) {
          expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
        }
      }
      for (const near of [
        "/api/tenko-call-recordings",
        "/api/tenko-call-recordings/",
        "/api/tenko-call-recordings/x",
        `/api/tenko-call-recordings/${ID}/`,
        `/api/tenko-call-recordings/${ID}/a/b.webm`,
        `/api/tenko-call-recordings/${ID}/a_b.webm`,
        `/api/tenko-call-recordings/${ID}x`,
        `/api/tenko-call-recordingsx/${ID}`,
      ]) {
        expect(resolveAlcBinding(near, env, "browser", "GET"), near).toBeNull();
      }
    });

    it("キオスクの POST は query ごと binding に届く (Cloud Run を呼ばない)", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      const path = `/api/tenko-call-recordings/${ID}?side=driver&seq=1`;
      const res = await handleDeviceDataProxy(await deviceReq(path, "POST", DEVICE_ROLE_KIOSK), env);
      expect(await res.text()).toBe("from-binding");
      const [url, init] = measurements.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-measurements${path}`);
      expect(init!.method).toBe("POST");
      expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("キオスクの GET (一覧・再生) は 403 で、binding にも Cloud Run にも届かない", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      for (const path of [`/api/tenko-call-recordings/${ID}`, `/api/tenko-call-recordings/${ID}/${NAME}`]) {
        const res = await handleDeviceDataProxy(await deviceReq(path, "GET", DEVICE_ROLE_KIOSK), env);
        expect(res.status, path).toBe(403);
      }
      const res = await handleDeviceDataProxy(await deviceReq(`/api/tenko-call-recordings/${ID}/${NAME}`, "POST", DEVICE_ROLE_KIOSK), env);
      expect(res.status).toBe(403);
      expect(measurements.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("運行管理者席は POST・一覧・再生の 3 本とも binding に届く", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      for (const [method, path] of [
        ["POST", `/api/tenko-call-recordings/${ID}?side=manager&seq=0`],
        ["GET", `/api/tenko-call-recordings/${ID}`],
        ["GET", `/api/tenko-call-recordings/${ID}/${NAME}`],
      ] as const) {
        measurements.fetch.mockClear();
        const res = await handleDeviceDataProxy(await deviceReq(path, method, DEVICE_ROLE_TENKO_MANAGER), env);
        expect(await res.text(), `${method} ${path}`).toBe("from-binding");
        const [url, init] = measurements.fetch.mock.calls[0]!;
        expect(url).toBe(`https://alc-measurements${path}`);
        expect(init!.method).toBe(method);
      }
      expect(cloudRun).not.toHaveBeenCalled();
    });
  });

  it("大文字の UUID でも ALC_MEASUREMENTS へ行く", () => {
    const { measurements, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    const upper = ID.toUpperCase();
    for (const path of [`/api/measurements/${upper}`, `/api/measurements/${upper}/face-photo`, `/api/measurements/${upper}/video`, `/api/measurements/${upper}/tenko`]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toEqual(target);
    }
  });

  it("UUID でない path・下位の余り・近い名前は null (= Cloud Run)", () => {
    const { env } = setupMeasurements();
    for (const path of [
      "/api/measurements/m-1",
      `/api/measurements/${ID}/other`,
      `/api/measurements/${ID}/face-photo/x`,
      `/api/measurements/${ID}/video/x`,
      `/api/measurements/${ID}/tenko/x`,
      `/api/measurements/${ID}/tenkox`,
      "/api/measurements/m-1/tenko",
      `/api/measurements/${ID}/`,
      `/api/measurements/${ID}x`,
      "/api/measurements/start/x",
      "/api/measurements/",
      "/api/measurementsx",
      `/x/api/measurements/${ID}`,
    ]) {
      for (const proxy of ["browser", "device"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  describe("端末の POST /api/measurements/{uuid}/tenko (点呼の確定)", () => {
    async function deviceReq(path: string, method: string, role: string = DEVICE_ROLE_KIOSK, claims: Record<string, unknown> = {}) {
      const token = await signTestJwt({ sub: "device-1", tenant_id: TENANT, role, ...claims }, TEST_JWT_SECRET);
      return new Request(`https://auth.test.example/device-data-proxy${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
        ...(method === "GET" ? {} : { body: JSON.stringify({ tenko_method: "IT点呼" }) }),
      });
    }

    it("kiosk の要求は ALC_MEASUREMENTS の binding へ。tenant は JWT から、Cloud Run には行かない", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      const res = await handleDeviceDataProxy(
        await deviceReq(`/api/measurements/${ID}/tenko`, "POST"),
        env,
      );
      expect(await res.text()).toBe("from-binding");
      const [url, init] = measurements.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-measurements/api/measurements/${ID}/tenko`);
      expect(init!.method).toBe("POST");
      expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("dev の鍵なら PUT /api/measurements/{uuid} と同じ X-Device-Dev の印が付く", async () => {
      const { measurements, env } = setupMeasurements();
      for (const [method, path] of [["PUT", `/api/measurements/${ID}`], ["POST", `/api/measurements/${ID}/tenko`]] as const) {
        measurements.fetch.mockClear();
        const res = await handleDeviceDataProxy(await deviceReq(path, method, DEVICE_ROLE_KIOSK, { dev_device: true }), env);
        expect(res.status, path).toBe(200);
        const h = measurements.fetch.mock.calls[0]![1]!.headers as Record<string, string>;
        expect(h["X-Device-Dev"], path).toBe("1");
        expect(h["X-Device-Role"], path).toBe(DEVICE_ROLE_KIOSK);
      }
    });

    it("GET・別 method・別の下位 path・uuid でない path は 403 で、binding にも Cloud Run にも届かない", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      for (const [method, path] of [
        ["GET", `/api/measurements/${ID}/tenko`],
        ["PUT", `/api/measurements/${ID}/tenko`],
        ["DELETE", `/api/measurements/${ID}/tenko`],
        ["POST", `/api/measurements/${ID}/tenko/x`],
        ["POST", `/api/measurements/${ID}/tenkox`],
        ["POST", `/api/measurements/${ID}/other`],
        ["POST", "/api/measurements/tenko"],
        ["POST", "/api/measurements//tenko"],
      ] as const) {
        const res = await handleDeviceDataProxy(await deviceReq(path, method), env);
        expect(res.status, `${method} ${path}`).toBe(403);
      }
      expect(measurements.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("uuid でない path (m-1・%2e%2e%2fadmin) は許可表は通る (既存の PUT と同じ) が binding へは行かず 404", async () => {
      for (const path of ["/api/measurements/m-1/tenko", "/api/measurements/%2e%2e%2fadmin/tenko"]) {
        const { measurements, cloudRun, env } = setupMeasurements();
        const res = await handleDeviceDataProxy(await deviceReq(path, "POST"), env);
        expect(res.status, path).toBe(404);
        expect(await res.text(), path).toBe('{"error":"not_found"}');
        expect(measurements.fetch, path).not.toHaveBeenCalled();
        expect(cloudRun, path).not.toHaveBeenCalled();
      }
    });

    it("血圧測定台 (device-bp-station) の role でも通り、ALC_MEASUREMENTS へ回る (Cloud Run には行かない)", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      const res = await handleDeviceDataProxy(
        await deviceReq(`/api/measurements/${ID}/tenko`, "POST", DEVICE_ROLE_BP_STATION),
        env,
      );
      expect(await res.text()).toBe("from-binding");
      const [url, init] = measurements.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-measurements/api/measurements/${ID}/tenko`);
      expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("血圧測定台でも GET・PUT・下位 path の余りは 403", async () => {
      const { measurements, cloudRun, env } = setupMeasurements();
      for (const [method, path] of [
        ["GET", `/api/measurements/${ID}/tenko`],
        ["PUT", `/api/measurements/${ID}/tenko`],
        ["POST", `/api/measurements/${ID}/tenko/x`],
      ] as const) {
        const res = await handleDeviceDataProxy(await deviceReq(path, method, DEVICE_ROLE_BP_STATION), env);
        expect(res.status, `${method} ${path}`).toBe(403);
      }
      expect(measurements.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });
  });

  it("binding が未定義なら、どの口も null (= Cloud Run)", () => {
    const { env } = setup();
    for (const [, path] of MEASUREMENT_ROUTES) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
      expect(resolveAlcBinding(path, env, "device"), path).toBeNull();
    }
  });
});

describe("Bot 設定の口 → ALC_LINEWORKS binding (Refs ippoan/rust-alc-api#680)", () => {
  const BOT = "/api/admin/bot/configs";
  const ID = "0f0e0d0c-0b0a-4908-8706-050403020100";

  it("一覧・保存・削除の口 (exact) は画面用と管理画面用が ALC_LINEWORKS へ。内部用・端末用は null", () => {
    const { lineworks, env } = setup();
    expect(resolveAlcBinding(BOT, env, "browser")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    expect(resolveAlcBinding(BOT, env, "admin")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    expect(resolveAlcBinding(BOT, env, "internal")).toBeNull();
    expect(resolveAlcBinding(BOT, env, "device")).toBeNull();
  });

  it("id 付きの削除 (UUID) は画面用だけ。UUID でない・余りは拾わない", () => {
    const { lineworks, env } = setup();
    expect(resolveAlcBinding(`${BOT}/${ID}`, env, "browser")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    expect(resolveAlcBinding(`${BOT}/${ID.toUpperCase()}`, env, "browser")).not.toBeNull();
    expect(resolveAlcBinding(`${BOT}/${ID}`, env, "admin")).toBeNull();
    for (const path of [
      `${BOT}/x`,
      `${BOT}/export/`,
      `${BOT}/exportx`,
      `${BOT}/${ID}/secrets`,
      `${BOT}/${ID}x`,
      `${BOT}/`,
      `${BOT}x`,
      `/x${BOT}`,
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_LINEWORKS: undefined });
    expect(resolveAlcBinding(BOT, env, "browser")).toBeNull();
    expect(resolveAlcBinding(BOT, env, "admin")).toBeNull();
  });

  it("開発者だけの export は auth-worker 自身 (admin proxy) からだけ ALC_LINEWORKS へ。画面用・内部用・端末用からは届かない (W9)", () => {
    const { lineworks, env } = setup();
    expect(resolveAlcBinding(`${BOT}/export`, env, "admin", "GET")).toEqual({ fetcher: lineworks, host: "alc-lineworks" });
    for (const proxy of ["browser", "internal", "device", "rpc"] as const) {
      expect(resolveAlcBinding(`${BOT}/export`, env, proxy, "GET"), proxy).toBeNull();
    }
  });

  it("alc-proxy の DELETE /api/admin/bot/configs/{id} は binding に届く (Cloud Run は呼ばれない)", async () => {
    const { lineworks, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq(`/alc-proxy${BOT}/${ID}`, { method: "DELETE" }), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = lineworks.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-lineworks${BOT}/${ID}`);
    expect(init!.method).toBe("DELETE");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("車検証・車両整備の口 → ALC_CARINS binding (Refs ippoan/rust-alc-api#680)", () => {
  const uuidOf = (c: string) => [8, 4, 4, 4, 12].map((n) => c.repeat(n)).join("-");
  const ID = uuidOf("c");
  /** worker (ippoan/alc-carins-worker の crates/carins) の router に在る口のうち、画面用だけが使うもの */
  const BROWSER_ONLY = [
    "/api/files/recent",
    "/api/files/verify",
    `/api/files/${ID}/download`,
    `/api/files/${ID.toUpperCase()}/download`,
    "/api/nfc-tags",
    "/api/nfc-tags/search",
    "/api/nfc-tags/04a1b2",
    "/api/maintenance/vehicles",
    `/api/maintenance/vehicles/${ID}/carins`,
    "/api/maintenance/vehicles/carins-import",
    "/api/maintenance/categories",
    `/api/maintenance/records/${ID}/files`,
    `/api/maintenance/files/${ID}/download`,
  ];
  /** 画面用と端末用 (端末で通せる口は device-data-proxy の role の表で絞る) */
  const BROWSER_AND_DEVICE = [
    "/api/car-inspections/current",
    "/api/car-inspections/expired",
    "/api/car-inspections/vehicle-categories",
    "/api/car-inspections/by-car/CARID000000001/history",
    "/api/car-inspections/plate-history",
    "/api/car-inspections/lookup",
  ];
  /** worker に無い (rust にだけ在る) 下位の口と、近い名前は Cloud Run に残る */
  const STAYS_ON_CLOUD_RUN = [
    "/api/files/not-attached",
    `/api/files/${ID}`,
    `/api/files/${ID}/delete`,
    `/api/files/${ID}/restore`,
    "/api/files/x/download",
    `/api/files/${ID}/download/x`,
    "/api/car-inspection-files/current",
    "/api/filesx",
    "/api/maintenancex",
  ];

  function setupCarins() {
    const carins = makeBinding();
    return { carins, ...setup({ ALC_CARINS: carins as unknown as Fetcher }) };
  }

  it("表の行と proxy の組み合わせ (/api/files は画面用・端末用・RPC、照合などは画面用・端末用、ほかは画面用だけ)", () => {
    const { carins, env } = setupCarins();
    const target = { fetcher: carins, host: "alc-carins" };
    expect(resolveAlcBinding("/api/files", env, "browser")).toEqual(target);
    expect(resolveAlcBinding("/api/files", env, "device")).toEqual(target);
    expect(resolveAlcBinding("/api/files", env, "rpc")).toEqual(target);
    expect(resolveAlcBinding("/api/files", env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/files", env, "admin")).toBeNull();
    // 車検証の現行一覧だけ rpc に GET で開ける (週 1 の車両点検メール)。画面用・端末用は method を絞らない
    expect(resolveAlcBinding("/api/car-inspections/current", env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding("/api/car-inspections/current", env, "rpc", "POST")).toBeNull();
    expect(resolveAlcBinding("/api/car-inspections/current", env, "browser", "POST")).toEqual(target);
    expect(resolveAlcBinding("/api/car-inspections/current", env, "device", "GET")).toEqual(target);
    for (const path of BROWSER_AND_DEVICE.filter((p) => p !== "/api/car-inspections/current")) {
      expect(resolveAlcBinding(path, env, "rpc", "GET"), `rpc GET ${path}`).toBeNull();
    }
    for (const path of BROWSER_AND_DEVICE) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toEqual(target);
      for (const proxy of ["internal", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of BROWSER_ONLY) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      for (const proxy of ["internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of STAYS_ON_CLOUD_RUN) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/files", env, "rpc")).toBeNull();
    expect(resolveAlcBinding("/api/maintenance/vehicles", env, "browser")).toBeNull();
  });

  it("alc-proxy の整備の口は binding に届く (付け直したヘッダだけ。Authorization は渡さない)", async () => {
    const { carins, cloudRun, env } = setupCarins();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/maintenance/records?page=2", { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = carins.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-carins/api/maintenance/records?page=2");
    const h = init!.headers as Record<string, string>;
    expect(h["X-Tenant-ID"]).toBeTruthy();
    expect(Object.keys(h).map((k) => k.toLowerCase())).not.toContain("authorization");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy の nginx の鍵のナンバー履歴は binding に届く (query もそのまま)", async () => {
    const { carins, cloudRun, env } = setupCarins();
    const token = await signTestJwt(
      { sub: "device-nginx-1", tenant_id: TENANT, role: DEVICE_ROLE_CARINS_READER },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/car-inspections/plate-history?suffix=1234", {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = carins.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-carins/api/car-inspections/plate-history?suffix=1234");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy のキオスクの車検期限の照合は binding に届く", async () => {
    const { carins, cloudRun, env } = setupCarins();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/car-inspections/lookup", "POST"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = carins.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-carins/api/car-inspections/lookup");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("upload の 3 口 → ALC_MEASUREMENTS binding (Refs ippoan/rust-alc-api#680)", () => {
  const UPLOADS = ["/api/upload/face-photo", "/api/upload/blow-video", "/api/upload/report-audio"];

  function setupMeasurements() {
    const measurements = makeBinding();
    return { measurements, ...setup({ ALC_MEASUREMENTS: measurements as unknown as Fetcher }) };
  }

  it("3 口は画面用と端末用だけ ALC_MEASUREMENTS へ。/api/upload (dtako の取り込み) と近い名前は回らない", () => {
    const { measurements, dtako, env } = setupMeasurements();
    const target = { fetcher: measurements, host: "alc-measurements" };
    for (const path of UPLOADS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toEqual(target);
      for (const proxy of ["internal", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    expect(resolveAlcBinding("/api/upload", env, "browser")).toEqual({ fetcher: dtako, host: "alc-dtako" });
    for (const path of ["/api/upload/face-photo/x", "/api/upload/other", "/api/upload/"]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("device-data-proxy のキオスクの吹きかけ動画の upload は binding に届く (Cloud Run を呼ばない)", async () => {
    const { measurements, cloudRun, env } = setupMeasurements();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/upload/blow-video", "POST"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = measurements.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-measurements/api/upload/blow-video");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の顔写真の upload は binding に届く", async () => {
    const { measurements, cloudRun, env } = setupMeasurements();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/upload/face-photo"), env);
    expect(await res.text()).toBe("from-binding");
    expect(measurements.fetch.mock.calls[0]![0]).toBe("https://alc-measurements/api/upload/face-photo");
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("物品・携行品・伝達事項・指導記録の口 → ALC_RECORDS binding (Refs ippoan/rust-alc-api#680)", () => {
  const uuidOf = (c: string) => [8, 4, 4, 4, 12].map((n) => c.repeat(n)).join("-");
  const ID = uuidOf("d");
  /** worker (ippoan/alc-records-worker の crates/records) の router に在る口 (rust の口と同じ集合) */
  const BROWSER_ONLY = [
    "/api/items",
    "/api/items/search",
    `/api/items/${ID}`,
    `/api/items/${ID}/move`,
    `/api/items/${ID}/ownership`,
    `/api/items/${ID}/convert`,
    "/api/item-files",
    `/api/item-files/${ID}`,
    "/api/communication-items",
    "/api/communication-items/active",
    `/api/communication-items/${ID}`,
    "/api/guidance-records",
    `/api/guidance-records/${ID}`,
    `/api/guidance-records/${ID}/attachments`,
    `/api/guidance-records/${ID}/attachments/${ID}`,
  ];
  const BROWSER_AND_DEVICE = ["/api/carrying-items", `/api/carrying-items/${ID}`];

  function setupRecords() {
    const records = makeBinding();
    return { records, ...setup({ ALC_RECORDS: records as unknown as Fetcher }) };
  }

  it("表の行と proxy の組み合わせ (携行品だけ端末用も)。近い名前は回らない", () => {
    const { records, env } = setupRecords();
    const target = { fetcher: records, host: "alc-records" };
    for (const path of BROWSER_ONLY) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      for (const proxy of ["internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of BROWSER_AND_DEVICE) {
      expect(resolveAlcBinding(path, env, "browser"), path).toEqual(target);
      expect(resolveAlcBinding(path, env, "device"), path).toEqual(target);
      for (const proxy of ["internal", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of ["/api/itemsx", "/api/item-filesx", "/api/carrying-itemsx", "/api/guidance-recordsx"]) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/items", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/carrying-items", env, "device")).toBeNull();
  });

  it("device-data-proxy のキオスクの携行品の一覧は binding に届く", async () => {
    const { records, cloudRun, env } = setupRecords();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/carrying-items", "GET"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = records.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-records/api/carrying-items");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の物品の一覧は binding に届く", async () => {
    const { records, cloudRun, env } = setupRecords();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/items?owner_type=org", { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(records.fetch.mock.calls[0]![0]).toBe("https://alc-records/api/items?owner_type=org");
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("タイムカードの口 → ALC_PEOPLE binding (W4d-a、Refs ippoan/rust-alc-api#680)", () => {
  const ID = [8, 4, 4, 4, 12].map((n) => "e".repeat(n)).join("-");
  /** worker (ippoan/alc-people-worker の crates/people) の router に在る口 (rust の口と同じ集合) */
  const PATHS = [
    "/api/timecard/cards",
    `/api/timecard/cards/${ID}`,
    "/api/timecard/cards/bulk-by-code",
    "/api/timecard/cards/delete-by-card",
    "/api/timecard/cards/lookup",
    "/api/timecard/punches",
    "/api/timecard/punches/csv",
  ];

  function setupPeople() {
    const people = makeBinding();
    return { people, ...setup({ ALC_PEOPLE: people as unknown as Fetcher }) };
  }

  it("画面用・端末用・RPC は回り、内部用・管理画面用は回らない。近い名前は回らない", () => {
    const { people, env } = setupPeople();
    const target = { fetcher: people, host: "alc-people" };
    for (const path of PATHS) {
      for (const proxy of ["browser", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(target);
      }
      for (const proxy of ["internal", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of ["/api/timecardx"]) {
      for (const proxy of ["browser", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/timecard/cards", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/timecard/cards/bulk-by-code", env, "rpc")).toBeNull();
  });

  it("device-data-proxy のキオスクのカード一覧は binding に届く", async () => {
    const { people, cloudRun, env } = setupPeople();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/timecard/cards", "GET"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = people.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-people/api/timecard/cards");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の打刻の一覧は binding に届く", async () => {
    const { people, cloudRun, env } = setupPeople();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/timecard/punches?page=2", { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(people.fetch.mock.calls[0]![0]).toBe("https://alc-people/api/timecard/punches?page=2");
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("社員の口 → ALC_PEOPLE binding (W4d-b、Refs ippoan/rust-alc-api#680)", () => {
  const ID = [8, 4, 4, 4, 12].map((n) => "e".repeat(n)).join("-");
  /** worker (ippoan/alc-people-worker の crates/people/src/employees.rs) の router に在る口 (rust の口と同じ集合) */
  const PATHS = [
    "/api/employees",
    `/api/employees/${ID}`,
    `/api/employees/${ID}/face`,
    `/api/employees/${ID}/nfc`,
    `/api/employees/${ID}/license`,
    `/api/employees/${ID}/face/approve`,
    `/api/employees/${ID}/face/reject`,
    "/api/employees/face-data",
    "/api/employees/lookup",
    "/api/employees/by-code/E001",
    "/api/employees/bulk-by-code",
  ];

  function setupPeople() {
    const people = makeBinding();
    return { people, ...setup({ ALC_PEOPLE: people as unknown as Fetcher }) };
  }

  it("画面用・端末用・RPC は回り、内部用・管理画面用は回らない。近い名前と通知の社員の選択肢は回らない", () => {
    const { people, env } = setupPeople();
    const target = { fetcher: people, host: "alc-people" };
    for (const path of PATHS) {
      for (const proxy of ["browser", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(target);
      }
      for (const proxy of ["internal", "admin"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
    for (const path of ["/api/employeesx", "/api/notify/employees"]) {
      for (const proxy of ["browser", "device", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy)?.host, `${proxy} ${path}`).not.toBe("alc-people");
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/employees", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/employees/bulk-by-code", env, "rpc")).toBeNull();
  });

  it("device-data-proxy のキオスクの NFC 照会は binding に届く", async () => {
    const { people, cloudRun, env } = setupPeople();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/employees/lookup", "POST"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = people.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-people/api/employees/lookup");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の社員の一覧は binding に届く", async () => {
    const { people, cloudRun, env } = setupPeople();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/employees", { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(people.fetch.mock.calls[0]![0]).toBe("https://alc-people/api/employees");
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("端末の測定・打刻 → ALC_PEOPLE binding (W6a、Refs ippoan/rust-alc-api#680)", () => {
  const PATH = "/api/hub/measurements";

  function setupPeople() {
    const people = makeBinding();
    return { people, ...setup({ ALC_PEOPLE: people as unknown as Fetcher }) };
  }

  it("取り込みは内部用の POST、一覧は画面用・RPC・端末の鍵の GET だけ", () => {
    const { people, env } = setupPeople();
    const target = { fetcher: people, host: "alc-people" };
    expect(resolveAlcBinding(PATH, env, "internal", "POST")).toEqual(target);
    expect(resolveAlcBinding(PATH, env, "browser", "GET")).toEqual(target);
    expect(resolveAlcBinding(PATH, env, "rpc", "GET")).toEqual(target);
    expect(resolveAlcBinding(PATH, env, "device", "GET")).toEqual(target);
    expect(resolveAlcBinding(PATH, env, "internal", "GET")).toBeNull();
    for (const proxy of ["browser", "rpc", "device"] as const) {
      expect(resolveAlcBinding(PATH, env, proxy, "POST"), proxy).toBeNull();
    }
    expect(resolveAlcBinding(PATH, env, "admin", "GET")).toBeNull();
    for (const path of ["/api/hub/measurementsx", "/api/hub/measurements/x", "/api/hub/"]) {
      expect(resolveAlcBinding(path, env, "internal", "POST"), path).toBeNull();
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding(PATH, env, "internal", "POST")).toBeNull();
  });

  it("alc-internal-proxy の取り込みは binding に届き、dev端末の印も渡す", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { people, cloudRun, env } = setupPeople();
    const res = await handleAlcInternalProxy(
      internalReq(`/alc-internal-proxy${PATH}`, { "content-type": "application/json", "X-Device-Dev": "1" }, "[]"),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = people.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-people${PATH}`);
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "X-Tenant-ID": TENANT, "Content-Type": "application/json", "X-Device-Dev": "1" });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の一覧は binding に届き、取り込みの POST は届かない", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
    const { people, cloudRun, env } = setupPeople();
    const res = await handleAlcProxy(alcReq(`/alc-proxy${PATH}?kind=alcohol`, { method: "GET" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(people.fetch.mock.calls[0]![0]).toBe(`https://alc-people${PATH}?kind=alcohol`);
    const post = await handleAlcProxy(alcReq(`/alc-proxy${PATH}`, { method: "POST", body: "[]" }), env);
    expect(post.status).toBe(404);
    expect(await post.text()).toBe('{"error":"not_found"}');
    expect(people.fetch).toHaveBeenCalledTimes(1);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("機械の取り込み → ALC_DTAKO binding (W5a、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0f0e0d0c-0b0a-4908-8706-050403020100";
  beforeEach(() => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
  });

  it("dtako-logs/bulk は端末用・RPC だけ、dvr の 2 口は内部用だけ。近い名前と同じ prefix の読み取りは回らない", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const rows: Array<[string, ReadonlyArray<"browser" | "internal" | "device" | "admin" | "rpc">]> = [
      ["/api/dtako-logs/bulk", ["device", "rpc"]],
      ["/api/dvr/notifications", ["internal"]],
      [`/api/dvr/files/${ID}`, ["internal"]],
    ];
    for (const [path, allowed] of rows) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(want);
      }
    }
    for (const path of [
      "/api/dtako-logs/bulk/x",
      "/api/dvr/files/not-a-uuid",
      `/api/dvr/files/${ID}/x`,
      "/api/dvr/notificationsx",
      "/api/dvr/file/x",
      "/api/dvr/filex",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("dvr の読み返し /api/dvr/file は内部用の GET だけ回る", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    expect(resolveAlcBinding("/api/dvr/file", env, "internal", "GET")).toEqual(target);
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      expect(resolveAlcBinding("/api/dvr/file", env, "internal", method), method).toBeNull();
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    expect(resolveAlcBinding("/api/dtako-logs/bulk", env, "rpc")).toBeNull();
    expect(resolveAlcBinding("/api/dvr/notifications", env, "internal")).toBeNull();
  });

  it("alc-internal-proxy の dvr の 2 口は binding に届き、token は作らない", async () => {
    const { dtako, cloudRun, env } = setup();
    vi.mocked(mintGoogleIdToken).mockRejectedValue(new Error("boom"));
    for (const path of ["/api/dvr/notifications", `/api/dvr/files/${ID}`]) {
      const res = await handleAlcInternalProxy(
        internalReq(`/alc-internal-proxy${path}`, { "content-type": "application/octet-stream" }, "vdf-bytes"),
        env,
      );
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => c[0])).toEqual([
      "https://alc-dtako/api/dvr/notifications",
      `https://alc-dtako/api/dvr/files/${ID}`,
    ]);
    const init = dtako.fetch.mock.calls[1]![1]!;
    expect(new TextDecoder().decode(init.body as ArrayBuffer)).toBe("vdf-bytes");
    expect((init.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("端末用 (dtako 取り込みの端末 role) の dtako-logs/bulk は binding に届く", async () => {
    const { dtako, cloudRun, env } = setup();
    const token = await signTestJwt(
      { sub: "device-ingest-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_INGEST },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/dtako-logs/bulk", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: "[]",
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/dtako-logs/bulk");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("勤怠向けの読み取り → ALC_DTAKO binding (W5b、Refs ippoan/rust-alc-api#680)", () => {
  it("dtako/events は RPC だけ、dtako/events/etags は RPC・画面用・端末用。近い名前と dtako の他の口は回らない", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const rows: Array<[string, ReadonlyArray<"browser" | "internal" | "device" | "admin" | "rpc">]> = [
      ["/api/dtako/events", ["rpc"]],
      ["/api/dtako/events/etags", ["rpc", "browser", "device"]],
    ];
    for (const [path, allowed] of rows) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(want);
      }
    }
    for (const path of ["/api/dtako/events/", "/api/dtako/events/etags/x", "/api/dtako/eventsx", "/api/dtako/ticketsx"]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    expect(resolveAlcBinding("/api/dtako/events", env, "rpc")).toBeNull();
    expect(resolveAlcBinding("/api/dtako/events/etags", env, "browser")).toBeNull();
  });

  it("alc-proxy の etags は binding に届く (query もそのまま)", async () => {
    const { dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(
      alcReq("/alc-proxy/api/dtako/events/etags?date_from=2026-10-01&date_to=2026-10-31", { method: "GET" }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    expect(dtako.fetch.mock.calls[0]![0]).toBe(
      "https://alc-dtako/api/dtako/events/etags?date_from=2026-10-01&date_to=2026-10-31",
    );
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("端末用 (dtako relay の端末 role) の etags は binding に届く", async () => {
    const { dtako, cloudRun, env } = setup();
    const token = await signTestJwt(
      { sub: "device-relay-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_RELAY },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/dtako/events/etags?date_from=2026-10-01&date_to=2026-10-31", {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/dtako/events/etags?date_from=2026-10-01&date_to=2026-10-31");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("画面向けの読み取りと分類の更新 → ALC_DTAKO binding (W5c-1、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  const SCREEN_PATHS = [
    "/api/drivers",
    "/api/vehicles",
    "/api/work-times",
    "/api/daily-hours",
    `/api/daily-hours/${ID}/2026-10-01/segments`,
    "/api/operations",
    "/api/operations/calendar",
    "/api/operations/2610010800000000001",
    "/api/operations/2610010800000000001/csv/kudgivt",
    "/api/dtako/operation-changes",
    "/api/event-classifications",
    `/api/event-classifications/${ID}`,
    "/api/dtako-logs/current",
    "/api/dtako-logs/current/select",
    "/api/dtako-logs/by-date",
    "/api/dtako-logs/by-date-range",
    "/api/dtako-logs/added",
  ];
  /**
   * 運行管理者席 (device-tenko-manager) の読み取り専用の画面が呼ぶ GET。端末用にも回す (device-data-proxy の TENKO_MANAGER_ROUTES が
   * 通すのは乗務員と日別の一覧の 2 本と、運行の一覧と位置のログの読み取り 3 口。後の 4 口は点呼簿 (Excel) が読む。Refs ippoan/alc-app#1214)
   */
  const MANAGER_SEAT_READS = [
    "/api/drivers",
    "/api/daily-hours",
    `/api/daily-hours/${ID}/2026-10-01/segments`,
    "/api/operations",
    "/api/dtako-logs/current",
    "/api/dtako-logs/by-date-range",
    "/api/dtako-logs/added",
  ];

  it("画面の口は画面用だけ、internal/operations は内部用だけ、scraper/history は画面用・RPC・端末用", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const rows: Array<[string, ReadonlyArray<"browser" | "internal" | "device" | "admin" | "rpc">]> = [
      ...SCREEN_PATHS.filter((p) => !MANAGER_SEAT_READS.includes(p)).map(
        (p): [string, ReadonlyArray<"browser">] => [p, ["browser"]],
      ),
      ...MANAGER_SEAT_READS.map((p): [string, ReadonlyArray<"browser" | "device">] => [p, ["browser", "device"]]),
      ["/api/internal/operations", ["internal"]],
      ["/api/scraper/history", ["browser", "rpc", "device"]],
    ];
    // 車両ごとの最終データ時刻は rpc にも GET で開ける (週 1 の車両点検メール)
    rows[rows.findIndex(([p]) => p === "/api/dtako-logs/current")] = ["/api/dtako-logs/current", ["browser", "rpc", "device"]];
    for (const [path, allowed] of rows) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = allowed.includes(proxy) ? target : null;
        // 端末用に回す口は GET だけ (method を渡す)
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toEqual(want);
      }
    }
  });

  it("運行管理者席の読み取り (乗務員・日別) は端末用でも GET だけ binding に回す (書きは Cloud Run)", () => {
    const { dtako, env } = setup();
    for (const path of MANAGER_SEAT_READS) {
      expect(resolveAlcBinding(path, env, "device", "GET"), path).toEqual({ fetcher: dtako, host: "alc-dtako" });
      for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        expect(resolveAlcBinding(path, env, "device", method), `${method} ${path}`).toBeNull();
      }
    }
  });

  it("近い名前と完全一致の口の下位は回らない", () => {
    const { env } = setup();
    for (const path of [
      "/api/driversx",
      "/api/drivers/x",
      "/api/vehicles/x",
      "/api/vehicle-settings",
      "/api/work-times/x",
      "/api/daily-hoursx",
      "/api/operationsx",
      "/api/dtako/operation-changes/x",
      "/api/event-classificationsx",
      "/api/dtako-logs/current/x",
      "/api/dtako-logs/by-date/x",
      "/api/dtako-logs/latest",
      "/api/internal/operations/x",
      "/api/scraper/history/x",
      "/api/scraper",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("1 運行の KUDGSIR.csv は内部用の GET だけ回る (運行 NO は数字、種類は kudgsir だけ。Refs ohishi-exp/nuxt-dtako-admin#1287)", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const path = "/api/internal/operations/2610010800000000001/csv/kudgsir";
    expect(resolveAlcBinding(path, env, "internal", "GET")).toEqual(target);
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      expect(resolveAlcBinding(path, env, "internal", method), method).toBeNull();
    }
    for (const proxy of ["browser", "device", "admin", "rpc"] as const) {
      expect(resolveAlcBinding(path, env, proxy, "GET"), proxy).toBeNull();
    }
    for (const p of [
      "/api/internal/operations/2610010800000000001/csv/kudgivt",
      "/api/internal/operations/2610010800000000001/csv/tolls",
      "/api/internal/operations/2610010800000000001/csv/speed",
      "/api/internal/operations/2610010800000000001/csv/KUDGSIR",
      "/api/internal/operations/2610010800000000001/csv/kudgsirx",
      "/api/internal/operations/2610010800000000001/csv/kudgsir/x",
      "/api/internal/operations/2610010800000000001/csv",
      "/api/internal/operations//csv/kudgsir",
      "/api/internal/operations/abc/csv/kudgsir",
      "/api/internal/operations/26a1/csv/kudgsir",
      "/api/internal/operations/..%2F..%2Fupload/csv/kudgsir",
      "/api/internal/operations/1/2/csv/kudgsir",
      `/api/internal/operations/${"1".repeat(33)}/csv/kudgsir`,
    ]) {
      expect(resolveAlcBinding(p, env, "internal", "GET"), p).toBeNull();
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    expect(resolveAlcBinding("/api/operations", env, "browser")).toBeNull();
    expect(resolveAlcBinding("/api/internal/operations", env, "internal")).toBeNull();
    expect(resolveAlcBinding("/api/internal/operations/1/csv/kudgsir", env, "internal", "GET")).toBeNull();
    expect(resolveAlcBinding("/api/scraper/history", env, "rpc")).toBeNull();
  });

  it("alc-proxy の画面の口は binding に届く (method・query もそのまま)", async () => {
    const { dtako, cloudRun, env } = setup();
    for (const [path, method] of [
      ["/api/operations?date_from=2026-10-01&page=2", "GET"],
      ["/api/operations/2610010800000000001", "DELETE"],
      ["/api/dtako-logs/by-date-range?start_date_time=2026-10-01&end_date_time=2026-10-02", "GET"],
    ] as const) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method }), env);
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-dtako/api/operations?date_from=2026-10-01&page=2", "GET"],
      ["https://alc-dtako/api/operations/2610010800000000001", "DELETE"],
      ["https://alc-dtako/api/dtako-logs/by-date-range?start_date_time=2026-10-01&end_date_time=2026-10-02", "GET"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("運行の一覧は画面用なら method を絞らず binding に回る (完全一致の行が prefix 行より先でも画面用は変わらない)", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const method of ["GET", "POST", "PUT", "DELETE", "PATCH", undefined]) {
      expect(resolveAlcBinding("/api/operations", env, "browser", method), String(method)).toEqual(target);
    }
  });

  it("運行の 1 件・削除・カレンダー・CSV は端末用には回らない (一覧だけ。Refs ippoan/alc-app#1214)", () => {
    const { env } = setup();
    for (const path of [
      "/api/operations/",
      "/api/operations/calendar",
      "/api/operations/2610010800000000001",
      "/api/operations/2610010800000000001/csv/kudgivt",
    ]) {
      for (const method of ["GET", "POST", "DELETE"]) {
        expect(resolveAlcBinding(path, env, "device", method), `${method} ${path}`).toBeNull();
      }
    }
  });

  it("位置のログの current・by-date-range は画面用なら method を絞らず、rpc は current の GET だけ (今の挙動のまま。Refs ippoan/alc-app#1214)", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const path of ["/api/dtako-logs/current", "/api/dtako-logs/by-date-range"]) {
      for (const method of ["GET", "POST", "PUT", "DELETE", "PATCH", undefined]) {
        expect(resolveAlcBinding(path, env, "browser", method), `${String(method)} ${path}`).toEqual(target);
      }
    }
    expect(resolveAlcBinding("/api/dtako-logs/current", env, "rpc", "GET")).toEqual(target);
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      expect(resolveAlcBinding("/api/dtako-logs/current", env, "rpc", method), method).toBeNull();
    }
    expect(resolveAlcBinding("/api/dtako-logs/by-date-range", env, "rpc", "GET")).toBeNull();
  });

  it("位置のログの current/select・by-date は端末用には回らない (current と by-date-range だけ。Refs ippoan/alc-app#1214)", () => {
    const { env } = setup();
    for (const path of ["/api/dtako-logs/current/select", "/api/dtako-logs/by-date"]) {
      for (const method of ["GET", "POST"]) {
        expect(resolveAlcBinding(path, env, "device", method), `${method} ${path}`).toBeNull();
      }
    }
  });

  describe("運行管理者席の鍵で位置のログを読む (device-data-proxy。Refs ippoan/alc-app#1214)", () => {
    async function seatReq(path: string, method: string, role: string = DEVICE_ROLE_TENKO_MANAGER) {
      const token = await signTestJwt({ sub: "device-seat-1", tenant_id: TENANT, role }, TEST_JWT_SECRET);
      return new Request(`https://auth.test.example/device-data-proxy${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}` },
        body: method === "GET" ? undefined : "{}",
      });
    }
    const SEAT_LOG_READS = [
      "/api/dtako-logs/by-date-range?start_date_time=2026-12-21T00:00:00&end_date_time=2026-12-22T00:00:00&vehicle_cd=101",
      "/api/dtako-logs/current?vehicle_cd=101",
      "/api/dtako-logs/added?date=2026-12-21",
    ];

    it("席の鍵の GET current・by-date-range・added は ALC_DTAKO に届き、クエリが残る", async () => {
      const { dtako, cloudRun, env } = setup();
      for (const path of SEAT_LOG_READS) {
        const res = await handleDeviceDataProxy(await seatReq(path, "GET"), env);
        expect(await res.text(), path).toBe("from-binding");
      }
      expect(dtako.fetch).toHaveBeenCalledTimes(SEAT_LOG_READS.length);
      dtako.fetch.mock.calls.forEach(([url, init], i) => {
        expect(url).toBe(`https://alc-dtako${SEAT_LOG_READS[i]}`);
        expect(init!.method).toBe("GET");
        expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
      });
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("席の鍵の POST と current/select・by-date・bulk は届かない (403)", async () => {
      const { dtako, cloudRun, env } = setup();
      for (const [method, path] of [
        ["POST", "/api/dtako-logs/current"],
        ["POST", "/api/dtako-logs/by-date-range"],
        ["DELETE", "/api/dtako-logs/by-date-range"],
        ["GET", "/api/dtako-logs/current/select"],
        ["POST", "/api/dtako-logs/current/select"],
        ["GET", "/api/dtako-logs/by-date?date=2026-12-21"],
        ["POST", "/api/dtako-logs/bulk"],
        ["GET", "/api/dtako-logs/by-date-range/x"],
        ["POST", "/api/dtako-logs/added"],
        ["GET", "/api/dtako-logs/added/x"],
      ] as const) {
        const res = await handleDeviceDataProxy(await seatReq(path, method), env);
        expect(res.status, `${method} ${path}`).toBe(403);
      }
      expect(dtako.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("キオスクの鍵では GET current・by-date-range は届かない (403)", async () => {
      const { dtako, cloudRun, env } = setup();
      for (const path of SEAT_LOG_READS) {
        const res = await handleDeviceDataProxy(await seatReq(path, "GET", DEVICE_ROLE_KIOSK), env);
        expect(res.status, path).toBe(403);
      }
      expect(dtako.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });
  });

  describe("運行管理者席の鍵で運行の一覧を読む (device-data-proxy。Refs ippoan/alc-app#1214)", () => {
    async function seatReq(path: string, method: string, role: string = DEVICE_ROLE_TENKO_MANAGER) {
      const token = await signTestJwt({ sub: "device-seat-1", tenant_id: TENANT, role }, TEST_JWT_SECRET);
      return new Request(`https://auth.test.example/device-data-proxy${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}` },
        body: method === "GET" ? undefined : "{}",
      });
    }

    it("席の鍵の GET /api/operations は ALC_DTAKO に届き、クエリが残る", async () => {
      const { dtako, cloudRun, env } = setup();
      const path = "/api/operations?date_from=2026-12-20&date_to=2026-12-21&page=1&per_page=200";
      const res = await handleDeviceDataProxy(await seatReq(path, "GET"), env);
      expect(await res.text()).toBe("from-binding");
      expect(dtako.fetch).toHaveBeenCalledTimes(1);
      const [url, init] = dtako.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-dtako${path}`);
      expect(init!.method).toBe("GET");
      expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("席の鍵の POST /api/operations と 1 件・削除・CSV は届かない (403)", async () => {
      const { dtako, cloudRun, env } = setup();
      for (const [method, path] of [
        ["POST", "/api/operations"],
        ["DELETE", "/api/operations"],
        ["GET", "/api/operations/2610010800000000001"],
        ["DELETE", "/api/operations/2610010800000000001"],
        ["GET", "/api/operations/2610010800000000001/csv/kudgivt"],
        ["GET", "/api/operations/calendar"],
        ["GET", "/api/operations/"],
      ] as const) {
        const res = await handleDeviceDataProxy(await seatReq(path, method), env);
        expect(res.status, `${method} ${path}`).toBe(403);
      }
      expect(dtako.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });

    it("キオスクの鍵では GET /api/operations は届かない (403)", async () => {
      const { dtako, cloudRun, env } = setup();
      const res = await handleDeviceDataProxy(
        await seatReq("/api/operations?date_from=2026-12-20&date_to=2026-12-21&page=1&per_page=200", "GET", DEVICE_ROLE_KIOSK),
        env,
      );
      expect(res.status).toBe(403);
      expect(dtako.fetch).not.toHaveBeenCalled();
      expect(cloudRun).not.toHaveBeenCalled();
    });
  });

  it("alc-internal-proxy の internal/operations は binding に届き、token は作らない", async () => {
    const { dtako, cloudRun, env } = setup();
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockRejectedValue(new Error("boom"));
    const req = new Request("https://auth.test.example/alc-internal-proxy/api/internal/operations?date_from=2026-10-01", {
      method: "GET",
      headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT },
    });
    const res = await handleAlcInternalProxy(req, env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/internal/operations?date_from=2026-10-01");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の KUDGSIR.csv は binding に path そのままの GET で届く (worker 側で /internal/operations/{運行 NO}/csv/kudgsir)", async () => {
    const { dtako, cloudRun, env } = setup();
    const req = new Request(
      "https://auth.test.example/alc-internal-proxy/api/internal/operations/2610010800000000001/csv/kudgsir",
      { method: "GET", headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT } },
    );
    const res = await handleAlcInternalProxy(req, env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/internal/operations/2610010800000000001/csv/kudgsir");
    expect(init!.method).toBe("GET");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の KUDGSIR.csv も POST は binding に届かない (404)", async () => {
    const { dtako, env } = setup();
    const req = new Request(
      "https://auth.test.example/alc-internal-proxy/api/internal/operations/2610010800000000001/csv/kudgsir",
      { method: "POST", headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT } },
    );
    const res = await handleAlcInternalProxy(req, env);
    expect(res.status).toBe(404);
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("端末用 (dtako relay の端末 role) の scraper/history は binding に届く", async () => {
    const { dtako, cloudRun, env } = setup();
    const token = await signTestJwt(
      { sub: "device-relay-1", tenant_id: TENANT, role: DEVICE_ROLE_DTAKO_RELAY },
      TEST_JWT_SECRET,
    );
    const res = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/scraper/history?limit=5", {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/api/scraper/history?limit=5");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("Y時間 export → ALC_DTAKO binding (W5c-2、Refs ippoan/rust-alc-api#680)", () => {
  const PATHS = ["/api/dtako/y-time-export", "/api/dtako/y-time-rows"];

  it("2 口は画面用だけ", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const path of PATHS) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = proxy === "browser" ? target : null;
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(want);
      }
    }
  });

  it("近い名前と完全一致の口の下位は回らない", () => {
    const { env } = setup();
    for (const path of [
      "/api/dtako/y-time-exportx",
      "/api/dtako/y-time-export/x",
      "/api/dtako/y-time-rowsx",
      "/api/dtako/y-time-rows/x",
      "/api/dtako/y-time",
      "/api/dtako/ticketsx",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    for (const path of PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("alc-proxy の 2 口は binding に届く (method・query もそのまま)", async () => {
    const { dtako, cloudRun, env } = setup();
    for (const [path, method] of [
      ["/api/dtako/y-time-export?driver_cd=1001&from=2026-09-01&to=2026-09-30", "GET"],
      ["/api/dtako/y-time-rows", "POST"],
    ] as const) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method }), env);
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-dtako/api/dtako/y-time-export?driver_cd=1001&from=2026-09-01&to=2026-09-30", "GET"],
      ["https://alc-dtako/api/dtako/y-time-rows", "POST"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("拘束時間の帳票と PDF → ALC_DTAKO binding (W5c-3・W5c-4、Refs ippoan/rust-alc-api#680)", () => {
  const PATHS = [
    "/api/restraint-report",
    "/api/restraint-report/compare-csv",
    "/api/restraint-report/pdf",
    "/api/restraint-report/pdf-stream",
  ];

  it("4 口は画面用だけ", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const path of PATHS) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = proxy === "browser" ? target : null;
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(want);
      }
    }
  });

  it("近い名前・完全一致の口の下位は回らない", () => {
    const { env } = setup();
    for (const path of [
      "/api/restraint-report/pdfx",
      "/api/restraint-report/pdf/x",
      "/api/restraint-report/pdf-streamx",
      "/api/restraint-reportx",
      "/api/restraint-report/compare-csvx",
      "/api/restraint-report/compare-csv/x",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    for (const path of PATHS) {
      expect(resolveAlcBinding(path, env, "browser"), path).toBeNull();
    }
  });

  it("alc-proxy の 4 口は binding に届く (method・query もそのまま)", async () => {
    const { dtako, cloudRun, env } = setup();
    for (const [path, method] of [
      ["/api/restraint-report?driver_id=0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a&year=2026&month=2", "GET"],
      ["/api/restraint-report/compare-csv?driver_cd=1001", "POST"],
      ["/api/restraint-report/pdf?year=2026&month=2&driver_id=0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a", "GET"],
      ["/api/restraint-report/pdf-stream?year=2026&month=2", "GET"],
    ] as const) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method }), env);
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-dtako/api/restraint-report?driver_id=0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a&year=2026&month=2", "GET"],
      ["https://alc-dtako/api/restraint-report/compare-csv?driver_cd=1001", "POST"],
      ["https://alc-dtako/api/restraint-report/pdf?year=2026&month=2&driver_id=0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a", "GET"],
      ["https://alc-dtako/api/restraint-report/pdf-stream?year=2026&month=2", "GET"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("車両のエラーの起票 → ALC_DTAKO binding (W5c-5、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";

  it("一覧は画面用の GET、起票は内部用の POST だけ。ほかの method は Cloud Run", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const path = "/api/dtako/tickets";
    expect(resolveAlcBinding(path, env, "browser", "GET")).toEqual(target);
    expect(resolveAlcBinding(path, env, "browser", "get")).toEqual(target);
    expect(resolveAlcBinding(path, env, "internal", "POST")).toEqual(target);
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      expect(resolveAlcBinding(path, env, "browser", method), `browser ${method}`).toBeNull();
    }
    for (const method of ["GET", "PUT", "PATCH", "DELETE"]) {
      expect(resolveAlcBinding(path, env, "internal", method), `internal ${method}`).toBeNull();
    }
    // method を渡さない呼び手は、method を絞った行を引けない
    expect(resolveAlcBinding(path, env, "browser")).toBeNull();
    for (const proxy of ["device", "admin", "rpc"] as const) {
      expect(resolveAlcBinding(path, env, proxy, "GET"), proxy).toBeNull();
    }
  });

  it("alc-proxy からの起票の POST は binding に届かず 404", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
    const { dtako, cloudRun, env } = setup();
    const res = await handleAlcProxy(alcReq("/alc-proxy/api/dtako/tickets", { method: "POST", body: "{}" }), env);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('{"error":"not_found"}');
    expect(dtako.fetch).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("1 件と close は画面用、結果の反映は内部用", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    const rows: Array<[string, ReadonlyArray<"browser" | "internal" | "device" | "admin" | "rpc">]> = [
      ["/api/dtako/tickets/close", ["browser"]],
      [`/api/dtako/tickets/${ID}`, ["browser"]],
      [`/api/dtako/tickets/${ID.toUpperCase()}`, ["browser"]],
      [`/api/dtako/tickets/${ID}/scraped`, ["internal"]],
    ];
    for (const [path, allowed] of rows) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toEqual(want);
      }
    }
  });

  it("近い名前・UUID でない id・下位の口は回らない", () => {
    const { env } = setup();
    for (const path of [
      "/api/dtako/tickets/",
      "/api/dtako/ticketsx",
      "/api/dtako/tickets/closex",
      "/api/dtako/tickets/close/x",
      "/api/dtako/tickets/ticket-1",
      "/api/dtako/tickets/ticket-1/scraped",
      `/api/dtako/tickets/${ID}x`,
      `/api/dtako/tickets/${ID}/scrapedx`,
      `/api/dtako/tickets/${ID}/scraped/x`,
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        expect(resolveAlcBinding(path, env, proxy), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup({ ALC_DTAKO: undefined });
    expect(resolveAlcBinding("/api/dtako/tickets", env, "browser", "GET")).toBeNull();
    expect(resolveAlcBinding(`/api/dtako/tickets/${ID}/scraped`, env, "internal")).toBeNull();
  });

  it("alc-proxy の一覧・1 件・close は binding に届く (method・query もそのまま)", async () => {
    const { dtako, cloudRun, env } = setup();
    for (const [path, method] of [
      ["/api/dtako/tickets?status=open", "GET"],
      [`/api/dtako/tickets/${ID}`, "GET"],
      ["/api/dtako/tickets/close", "POST"],
    ] as const) {
      const res = await handleAlcProxy(alcReq(`/alc-proxy${path}`, { method }), env);
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-dtako/api/dtako/tickets?status=open", "GET"],
      [`https://alc-dtako/api/dtako/tickets/${ID}`, "GET"],
      ["https://alc-dtako/api/dtako/tickets/close", "POST"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の起票・結果の反映は binding に届き、ヘッダは X-Tenant-ID と Content-Type だけ", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { dtako, cloudRun, env } = setup();
    for (const [path, method] of [
      ["/api/dtako/tickets", "POST"],
      [`/api/dtako/tickets/${ID}/scraped`, "PATCH"],
    ] as const) {
      const req = new Request(`https://auth.test.example/alc-internal-proxy${path}`, {
        method,
        headers: { "X-Alc-Proxy-Secret": PROXY_SECRET, "X-Tenant-ID": TENANT, "content-type": "application/json" },
        body: "{}",
      });
      const res = await handleAlcInternalProxy(req, env);
      expect(await res.text(), path).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => [c[0], c[1]!.method, c[1]!.headers])).toEqual([
      ["https://alc-dtako/api/dtako/tickets", "POST", { "X-Tenant-ID": TENANT, "Content-Type": "application/json" }],
      [
        `https://alc-dtako/api/dtako/tickets/${ID}/scraped`,
        "PATCH",
        { "X-Tenant-ID": TENANT, "Content-Type": "application/json" },
      ],
    ]);
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("端末の登録・管理・報告 → ALC_DEVICES binding (W6b-a、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  type Proxy = "browser" | "internal" | "device" | "admin" | "rpc";
  const PROXIES: ReadonlyArray<Proxy> = ["browser", "internal", "device", "admin", "rpc"];

  function setupDevices() {
    const devices = makeBinding();
    return { devices, ...setup({ ALC_DEVICES: devices as unknown as Fetcher }) };
  }

  /** [path, method, binding に回す proxy] */
  const ROWS: Array<[string, string, ReadonlyArray<Proxy>]> = [
    ["/api/devices", "GET", ["browser", "device"]],
    ["/api/devices/pending", "GET", ["browser", "device"]],
    ["/api/devices/register/create-token", "POST", ["browser"]],
    ["/api/devices/register/create-permanent-qr", "POST", ["browser"]],
    ["/api/devices/register/create-device-owner-token", "POST", ["browser"]],
    [`/api/devices/approve/${ID}`, "POST", ["browser"]],
    ["/api/devices/approve-by-code/ABC123", "POST", ["browser"]],
    [`/api/devices/reject/${ID}`, "POST", ["browser"]],
    [`/api/devices/disable/${ID}`, "POST", ["browser"]],
    [`/api/devices/enable/${ID}`, "POST", ["browser"]],
    [`/api/devices/${ID}`, "DELETE", ["browser"]],
    [`/api/devices/settings/${ID}`, "GET", ["browser", "device"]],
    ["/api/devices/update-last-login", "PUT", ["browser", "device"]],
    ["/api/devices/register-fcm-token", "PUT", ["browser", "device"]],
    ["/api/devices/report-version", "PUT", ["browser", "device"]],
    ["/api/devices/report-watchdog", "PUT", ["browser", "device"]],
    ["/api/devices/register/claim", "POST", ["internal"]],
    ["/api/devices/re-pair", "POST", ["internal"]],
    [`/api/devices/${ID}/authorize-repair`, "POST", ["browser"]],
    [`/api/devices/${ID}/call-settings`, "PUT", ["browser"]],
    [`/api/devices/${ID}/test-fcm`, "POST", ["browser"]],
    ["/api/devices/test-fcm-all", "POST", ["browser"]],
    ["/api/devices/trigger-update", "POST", ["browser"]],
    ["/api/devices/fcm-dismiss-test", "POST", ["internal"]],
    [`/api/devices/${ID}/seat-alarm-test`, "POST", ["browser"]],
    ["/api/devices/seat-alarm-stop", "POST", ["browser"]],
    ["/api/devices/seat-alarm-deliveries", "GET", ["browser"]],
    ["/api/devices/seat-alarm-receipt", "PUT", ["device"]],
    [`/api/internal/devices/${ID}/pairing-tenant`, "GET", ["internal"]],
  ];

  it("口ごとに、今通っている proxy だけが binding を引く", () => {
    const { devices, env } = setupDevices();
    const target = { fetcher: devices, host: "alc-devices" };
    for (const [path, method, allowed] of ROWS) {
      for (const proxy of PROXIES) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toEqual(want);
      }
    }
  });

  it("method を絞った口は、ほかの method を回さない", () => {
    const { env } = setupDevices();
    for (const method of ["POST", "PUT", "DELETE"]) {
      for (const proxy of ["browser", "device"] as const) {
        expect(resolveAlcBinding("/api/devices", env, proxy, method), `${proxy} ${method}`).toBeNull();
        expect(resolveAlcBinding("/api/devices/pending", env, proxy, method), `${proxy} ${method}`).toBeNull();
      }
    }
    for (const name of ["register-fcm-token", "report-version", "report-watchdog"]) {
      for (const method of ["GET", "POST", "DELETE"]) {
        expect(resolveAlcBinding(`/api/devices/${name}`, env, "device", method), `${method} ${name}`).toBeNull();
      }
    }
    expect(resolveAlcBinding(`/api/devices/${ID}`, env, "browser", "GET")).toBeNull();
    expect(resolveAlcBinding(`/api/internal/devices/${ID}/pairing-tenant`, env, "internal", "POST")).toBeNull();
  });

  it("回さない口 (共有の秘密の FCM の 3 口・登録の申請と状態)・近い path・UUID でない id は Cloud Run", () => {
    const { env } = setupDevices();
    for (const path of [
      "/api/devices/not-a-uuid/call-settings",
      `/api/devices/${ID}/call-settingsx`,
      "/api/devices/not-a-uuid/test-fcm",
      "/api/devices/test-fcm-allx",
      "/api/devices/test-fcm-all-exclude",
      "/api/devices/fcm-notify-call",
      "/api/devices/not-a-uuid/seat-alarm-test",
      "/api/devices/seat-alarm-stopx",
      "/api/devices/seat-alarm-notify",
      "/api/devices/seat-alarm-receiptx",
      "/api/devices/seat-alarm-deliveriesx",
      "/api/devices/trigger-updatex",
      "/api/devices/trigger-update-dev",
      "/api/devices/re-pairx",
      "/api/devices/not-a-uuid/authorize-repair",
      `/api/devices/${ID}/authorize-repairx`,
      "/api/devices/register/request",
      "/api/devices/register/status/ABC123",
      "/api/devices/registration-requests",
      "/api/devicesx",
      "/api/devices/",
      "/api/devices/approve/not-a-uuid",
      "/api/devices/settings/not-a-uuid",
      "/api/devices/approve-by-code/a/b",
      `/api/devices/settings/${ID}/x`,
      "/api/internal/devices/not-a-uuid/pairing-tenant",
    ]) {
      for (const proxy of PROXIES) {
        for (const method of ["GET", "POST", "PUT", "DELETE"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/devices", env, "browser", "GET")).toBeNull();
    expect(resolveAlcBinding("/api/devices/register/claim", env, "internal", "POST")).toBeNull();
  });

  it("alc-proxy の一覧と削除は binding に届く", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    vi.mocked(mintGoogleIdToken).mockResolvedValue("fake-oidc-token");
    const { devices, cloudRun, env } = setupDevices();
    expect(await (await handleAlcProxy(alcReq("/alc-proxy/api/devices", { method: "GET" }), env)).text()).toBe("from-binding");
    expect(await (await handleAlcProxy(alcReq(`/alc-proxy/api/devices/${ID}`, { method: "DELETE" }), env)).text()).toBe(
      "from-binding",
    );
    expect(devices.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-devices/api/devices", "GET"],
      [`https://alc-devices/api/devices/${ID}`, "DELETE"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy のキオスクの設定の取得と最終ログインは binding に届く", async () => {
    const { devices, cloudRun, env } = setupDevices();
    const settings = await handleDeviceDataProxy(await kioskReq(`/device-data-proxy/api/devices/settings/${ID}`, "GET"), env);
    expect(await settings.text()).toBe("from-binding");
    const login = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/devices/update-last-login", "PUT"), env);
    expect(await login.text()).toBe("from-binding");
    expect(devices.fetch.mock.calls.map((c) => c[0])).toEqual([
      `https://alc-devices/api/devices/settings/${ID}`,
      "https://alc-devices/api/devices/update-last-login",
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の登録の受け取り (public-ingest) は binding に届き、ヘッダは Content-Type だけ", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { devices, cloudRun, env } = setupDevices();
    const res = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/devices/register/claim", { "content-type": "application/json", "X-Device-Dev": "1" }, "{}"),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = devices.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-devices/api/devices/register/claim");
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の再ペアリング (public-ingest) は binding に届き、tenant・dev の印は渡さない", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { devices, cloudRun, env } = setupDevices();
    const res = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/devices/re-pair", { "content-type": "application/json", "X-Device-Dev": "1" }, "{}"),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = devices.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-devices/api/devices/re-pair");
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("FCM の口は決めた method だけを回す", () => {
    const { env } = setupDevices();
    for (const [path, proxy, method] of [
      [`/api/devices/${ID}/call-settings`, "browser", "GET"],
      [`/api/devices/${ID}/test-fcm`, "browser", "GET"],
      ["/api/devices/test-fcm-all", "browser", "GET"],
      ["/api/devices/trigger-update", "browser", "GET"],
      [`/api/devices/${ID}/seat-alarm-test`, "browser", "GET"],
      ["/api/devices/seat-alarm-stop", "browser", "GET"],
      ["/api/devices/seat-alarm-deliveries", "browser", "POST"],
      ["/api/devices/seat-alarm-receipt", "device", "GET"],
      ["/api/devices/fcm-dismiss-test", "internal", "GET"],
    ] as const) {
      expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
    }
  });

  it("alc-proxy の着信の設定と alc-internal-proxy の dismiss の試し送りは binding に届く", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { devices, cloudRun, env } = setupDevices();
    const put = await handleAlcProxy(alcReq(`/alc-proxy/api/devices/${ID}/call-settings`, { method: "PUT", body: "{}" }), env);
    expect(await put.text()).toBe("from-binding");
    const dismiss = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/devices/fcm-dismiss-test", { "content-type": "application/json" }, "{}"),
      env,
    );
    expect(await dismiss.text()).toBe("from-binding");
    expect(devices.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      [`https://alc-devices/api/devices/${ID}/call-settings`, "PUT"],
      ["https://alc-devices/api/devices/fcm-dismiss-test", "POST"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の席の警報は「試す」と「全部止める」だけ binding に届き、鳴らす口 (内部専用) は 404", async () => {
    const { devices, cloudRun, env } = setupDevices();
    const post = (path: string) => handleAlcProxy(alcReq(`/alc-proxy${path}`, { method: "POST", body: "{}" }), env);
    expect(await (await post(`/api/devices/${ID}/seat-alarm-test`)).text()).toBe("from-binding");
    expect(await (await post("/api/devices/seat-alarm-stop")).text()).toBe("from-binding");
    expect((await post("/api/devices/seat-alarm-notify")).status).toBe(404);
    expect(devices.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      [`https://alc-devices/api/devices/${ID}/seat-alarm-test`, "POST"],
      ["https://alc-devices/api/devices/seat-alarm-stop", "POST"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-proxy の再ペアリングの許可は binding に届く", async () => {
    const { devices, cloudRun, env } = setupDevices();
    const res = await handleAlcProxy(alcReq(`/alc-proxy/api/devices/${ID}/authorize-repair`, { method: "POST", body: "{}" }), env);
    expect(await res.text()).toBe("from-binding");
    expect(devices.fetch.mock.calls[0]![0]).toBe(`https://alc-devices/api/devices/${ID}/authorize-repair`);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("点呼の読み取りと管理 → ALC_TENKO binding (W7a、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  type Proxy = "browser" | "internal" | "device" | "admin" | "rpc";
  const PROXIES: ReadonlyArray<Proxy> = ["browser", "internal", "device", "admin", "rpc"];

  function setupTenko() {
    const tenko = makeBinding();
    return { tenko, ...setup({ ALC_TENKO: tenko as unknown as Fetcher }) };
  }

  /** [path, method, binding に回す proxy] */
  const ROWS: Array<[string, string, ReadonlyArray<Proxy>]> = [
    ["/api/tenko/records", "GET", ["browser", "device"]],
    ["/api/tenko/records/csv", "GET", ["browser", "device"]],
    ["/api/tenko/schedules", "GET", ["browser", "device"]],
    ["/api/tenko/schedules", "POST", ["browser", "device"]],
    ["/api/tenko/schedules/batch", "POST", ["browser", "device"]],
    [`/api/tenko/schedules/${ID}`, "PUT", ["browser", "device"]],
    [`/api/tenko/schedules/pending/${ID}`, "GET", ["device"]],
    ["/api/tenko/health-baselines", "GET", ["browser", "device"]],
    [`/api/tenko/health-baselines/${ID}`, "DELETE", ["browser"]],
    ["/api/tenko/equipment-failures", "POST", ["browser", "device", "rpc"]],
    ["/api/tenko/equipment-failures", "PUT", ["browser"]],
    ["/api/tenko/equipment-failures", "GET", ["browser", "device", "rpc"]],
    ["/api/tenko/equipment-failures/csv", "GET", ["browser", "device"]],
    [`/api/tenko/equipment-failures/${ID}`, "PUT", ["browser", "rpc"]],
    [`/api/tenko/equipment-failures/${ID}`, "GET", ["browser"]],
    [`/api/tenko/equipment-failures/${ID}/history`, "GET", ["browser", "device"]],
    [`/api/tenko/equipment-failures/${ID}/history`, "POST", []],
    ["/api/tenko/webhooks", "GET", ["browser"]],
    [`/api/tenko/webhooks/${ID}`, "DELETE", ["browser"]],
    [`/api/tenko/webhooks/${ID}/deliveries`, "GET", ["browser"]],
    ["/api/tenko/dashboard", "GET", ["browser", "device"]],
    ["/api/tenko/daily-health-status", "GET", ["browser"]],
    ["/api/tenko/filing-settings", "GET", ["browser"]],
    ["/api/tenko/filing-settings", "PUT", ["browser"]],
    ["/api/tenko/filing-settings", "POST", []],
    ["/api/tenko/filing-archives", "GET", ["browser"]],
    ["/api/tenko/filing-archives", "POST", []],
    ["/api/tenko/filing-archives", "PUT", []],
    ["/api/tenko/filing-archives/20991231235959001e", "GET", ["browser"]],
    ["/api/tenko/filing-archives/20991231235959001e", "PUT", ["browser"]],
    ["/api/tenko/filing-archives/20991231235959001e", "DELETE", []],
    ["/api/tenko/filing-archives/2099123123595902", "GET", ["browser"]],
    ["/api/tenko/filing-archives/209912312359590", "GET", []],
    ["/api/tenko/filing-archives/2099123123595900123", "GET", []],
    ["/api/tenko/filing-archives/2099123123595900E", "GET", []],
    [`/api/tenko/filing-archives/1767225600000-${ID}`, "GET", []],
    ["/api/tenko/phone-calls", "GET", ["browser", "device"]],
    ["/api/tenko/phone-calls", "POST", ["browser", "device"]],
    ["/api/tenko/phone-calls", "DELETE", []],
    ["/api/tenko/phone-calls/history", "POST", ["browser", "device"]],
    ["/api/tenko/phone-calls/history", "PUT", []],
    [`/api/tenko/phone-calls/${ID}`, "PUT", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}`, "PATCH", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}`, "DELETE", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}`, "GET", []],
    ["/api/tenko/phone-calls/not-a-uuid", "PUT", []],
    [`/api/tenko/phone-calls/${ID}/positions`, "GET", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}/positions`, "POST", []],
    [`/api/tenko/phone-calls/${ID}/lineworks-owner`, "GET", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}/lineworks-owner`, "POST", []],
    [`/api/tenko/phone-calls/${ID}/link`, "POST", ["browser", "device"]],
    [`/api/tenko/phone-calls/${ID}/link`, "GET", []],
    ["/api/tenko/phone-calls/not-a-uuid/link", "POST", []],
    ["/api/tenko/phone-calls/phone-book", "GET", ["browser", "device"]],
    ["/api/tenko/phone-calls/phone-book", "POST", ["browser", "device"]],
    ["/api/tenko/phone-calls/phone-book", "DELETE", []],
    [`/api/tenko/phone-calls/phone-book/${ID}`, "DELETE", ["browser", "device"]],
    [`/api/tenko/phone-calls/phone-book/${ID}`, "PUT", []],
    ["/api/tenko/phone-calls/phone-book/not-a-uuid", "DELETE", []],
    ["/api/tenko/phone-call-phones/02:00:00:00:00:0a", "PUT", ["browser", "device"]],
    ["/api/tenko/phone-call-phones/02:00:00:00:00:0a", "GET", []],
    ["/api/tenko/phone-call-phones/02:00:00:00:00", "PUT", []],
    ["/api/tenko/measurement-marks", "PUT", ["browser", "device"]],
    ["/api/tenko/measurement-marks", "GET", []],
    ["/api/tenko/measurement-marks", "POST", []],
    ["/api/tenko/measurement-marks/lookup", "POST", ["browser", "device"]],
    ["/api/tenko/measurement-marks/lookup", "PUT", []],
    ["/api/tenko/measurement-marks/x", "PUT", []],
    ["/api/tenko/office-short-names", "GET", ["browser", "device"]],
    ["/api/tenko/office-short-names", "PUT", ["browser", "device"]],
    ["/api/tenko/office-short-names", "DELETE", []],
    ["/api/tenko/office-short-names/x", "GET", []],
    ["/api/tenko/sheet-runs", "GET", ["browser", "device"]],
    ["/api/tenko/sheet-runs", "PUT", ["browser", "device"]],
    ["/api/tenko/sheet-runs", "DELETE", []],
    ["/api/tenko/sheet-runs/x", "GET", []],
    ["/api/tenko/employee-instructions", "GET", ["browser", "device"]],
    ["/api/tenko/instruction-history", "GET", ["browser", "device"]],
    ["/api/tenko/instruction-history", "POST", []],
    ["/api/tenko/employee-instructions", "POST", ["browser", "device"]],
    ["/api/tenko/employee-instructions", "PUT", []],
    ["/api/tenko/employee-instructions/11111111-2222-3333-4444-555555555555", "PUT", ["browser", "device"]],
    ["/api/tenko/employee-instructions/11111111-2222-3333-4444-555555555555", "DELETE", ["browser", "device"]],
    ["/api/tenko/employee-instructions/11111111-2222-3333-4444-555555555555", "GET", []],
    ["/api/tenko/employee-instructions/x", "PUT", []],
    ["/api/tenko/manager-short-names", "GET", ["browser", "device"]],
    ["/api/tenko/manager-short-names", "PUT", ["browser", "device"]],
    ["/api/tenko/manager-short-names", "DELETE", []],
    ["/api/tenko/manager-short-names/x", "GET", []],
    ["/api/tenko/manager-shifts", "GET", ["browser", "device"]],
    ["/api/tenko/manager-shifts", "POST", ["browser", "device"]],
    ["/api/tenko/manager-shifts", "PUT", []],
    ["/api/tenko/manager-shifts", "DELETE", []],
    [`/api/tenko/manager-shifts/${ID}`, "PUT", ["browser", "device"]],
    [`/api/tenko/manager-shifts/${ID}`, "DELETE", ["browser", "device"]],
    [`/api/tenko/manager-shifts/${ID}`, "GET", []],
    [`/api/tenko/manager-shifts/${ID}`, "POST", []],
    ["/api/tenko/manager-shifts/x", "PUT", []],
    ["/api/tenko/manager-shifts/not-a-uuid", "DELETE", []],
    [`/api/tenko/manager-shifts/${ID}/x`, "PUT", []],
    ["/api/tenko/manager-shift-groups", "POST", ["browser", "device"]],
    ["/api/tenko/manager-shift-groups", "GET", []],
    ["/api/tenko/manager-shift-groups", "PUT", []],
    ["/api/tenko/manager-shift-groups", "DELETE", []],
    [`/api/tenko/manager-shift-groups/${ID}`, "PUT", ["browser", "device"]],
    [`/api/tenko/manager-shift-groups/${ID}`, "DELETE", ["browser", "device"]],
    [`/api/tenko/manager-shift-groups/${ID}`, "GET", []],
    [`/api/tenko/manager-shift-groups/${ID}`, "POST", []],
    ["/api/tenko/manager-shift-groups/x", "PUT", []],
    ["/api/tenko/manager-shift-groups/not-a-uuid", "DELETE", []],
    [`/api/tenko/manager-shift-groups/${ID}/x`, "PUT", []],
    [`/api/tenko/manager-shift-groups/${ID}/`, "PUT", []],
    ["/api/tenko/manager-roster", "GET", ["browser", "device"]],
    ["/api/tenko/manager-roster", "PUT", ["browser", "device"]],
    ["/api/tenko/manager-roster", "POST", []],
    ["/api/tenko/manager-roster", "DELETE", []],
    ["/api/tenko/manager-roster/x", "GET", []],
    ["/api/tenko/offices", "GET", ["browser", "device"]],
    ["/api/tenko/offices", "POST", ["browser"]],
    ["/api/tenko/offices", "PUT", []],
    [`/api/tenko/offices/${ID}`, "PUT", ["browser"]],
    [`/api/tenko/offices/${ID}`, "DELETE", ["browser"]],
    [`/api/tenko/offices/${ID}`, "GET", []],
    ["/api/tenko/offices/not-a-uuid", "PUT", []],
    ["/api/tenko/companies", "GET", ["browser"]],
    ["/api/tenko/companies", "POST", ["browser"]],
    ["/api/tenko/companies", "PUT", []],
    [`/api/tenko/companies/${ID}`, "PUT", ["browser"]],
    [`/api/tenko/companies/${ID}`, "DELETE", ["browser"]],
    [`/api/tenko/companies/${ID}`, "GET", []],
    ["/api/tenko/companies/not-a-uuid", "PUT", []],
    ["/api/tenko/consignments", "GET", ["browser"]],
    ["/api/tenko/consignments", "POST", ["browser"]],
    ["/api/tenko/consignments", "DELETE", []],
    [`/api/tenko/consignments/${ID}`, "PUT", ["browser"]],
    [`/api/tenko/consignments/${ID}`, "DELETE", ["browser"]],
    [`/api/tenko/consignments/${ID}`, "POST", []],
    ["/api/tenko/consignments/not-a-uuid", "PUT", []],
    ["/api/tenko/filing-archives/20991231235959001e/companies", "PUT", ["browser"]],
    ["/api/tenko/filing-archives/20991231235959001e/companies", "GET", []],
    ["/api/tenko/filing-archives/209912312359590/companies", "PUT", []],
    ["/api/tenko/filings", "GET", ["browser"]],
    ["/api/tenko/filings", "POST", ["browser"]],
    ["/api/tenko/filings", "DELETE", []],
    [`/api/tenko/filings/${ID}`, "PATCH", ["browser"]],
    [`/api/tenko/filings/${ID}`, "DELETE", ["browser"]],
    [`/api/tenko/filings/${ID}`, "GET", []],
    ["/api/tenko/filings/not-a-uuid", "PATCH", []],
    ["/api/tenko/settings", "GET", ["browser", "device"]],
    ["/api/tenko/settings", "PUT", ["browser", "device"]],
    ["/api/tenko/settings", "POST", []],
    [`/api/tenko/driver-info/${ID}`, "GET", ["browser", "device"]],
    ["/api/tenko-call/numbers", "POST", ["browser"]],
    ["/api/tenko-call/numbers/12", "DELETE", ["browser"]],
    ["/api/tenko-call/drivers", "GET", ["browser", "device"]],
    ["/api/tenko-call/register", "POST", ["internal"]],
    ["/api/tenko-call/tenko", "POST", ["internal"]],
  ];

  it("口ごとに、今通っている proxy だけが binding を引く", () => {
    const { tenko, env } = setupTenko();
    const target = { fetcher: tenko, host: "alc-tenko" };
    for (const [path, method, allowed] of ROWS) {
      for (const proxy of PROXIES) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toEqual(want);
      }
    }
  });

  it("端末用の読み取りの口と点呼の電話の登録・点呼は、決めた method だけを回す", () => {
    const { env } = setupTenko();
    for (const path of [
      "/api/tenko/records",
      "/api/tenko/records/csv",
      "/api/tenko/dashboard",
      "/api/tenko-call/drivers",
      "/api/tenko/health-baselines",
      "/api/tenko/equipment-failures/csv",
    ]) {
      expect(resolveAlcBinding(path, env, "device", "POST"), path).toBeNull();
    }
    for (const path of ["/api/tenko-call/register", "/api/tenko-call/tenko"]) {
      expect(resolveAlcBinding(path, env, "internal", "GET"), path).toBeNull();
    }
  });

  it("近い path・UUID でない id・消した口は Cloud Run", () => {
    const { env } = setupTenko();
    for (const path of [
      `/api/tenko/records/${ID}`,
      "/api/tenko/recordsx",
      "/api/tenko/schedules/not-a-uuid",
      "/api/tenko/schedules/pending/not-a-uuid",
      `/api/tenko/schedules/${ID}/x`,
      "/api/tenko/driver-info/emp-1",
      "/api/tenko/webhooks/not-a-uuid",
      "/api/tenko/equipment-failures/not-a-uuid/history",
      `/api/tenko/equipment-failures/${ID}/historyx`,
      "/api/tenko/settingsx",
      "/api/tenko-call/numbers/abc",
      "/api/tenko-callx",
      "/api/tenko/",
      "/api/tenko/x",
    ]) {
      for (const proxy of PROXIES) {
        for (const method of ["GET", "POST", "PUT", "DELETE"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/tenko/records", env, "browser", "GET")).toBeNull();
    expect(resolveAlcBinding("/api/tenko-call/register", env, "internal", "POST")).toBeNull();
  });

  it("alc-proxy の記録の一覧と予定の更新は binding に届く (method・query もそのまま)", async () => {
    const { tenko, cloudRun, env } = setupTenko();
    expect(await (await handleAlcProxy(alcReq("/alc-proxy/api/tenko/records?page=2", { method: "GET" }), env)).text()).toBe(
      "from-binding",
    );
    expect(
      await (await handleAlcProxy(alcReq(`/alc-proxy/api/tenko/schedules/${ID}`, { method: "PUT", body: "{}" }), env)).text(),
    ).toBe("from-binding");
    expect(tenko.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-tenko/api/tenko/records?page=2", "GET"],
      [`https://alc-tenko/api/tenko/schedules/${ID}`, "PUT"],
    ]);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy のキオスクのダッシュボードは binding に届く", async () => {
    const { tenko, cloudRun, env } = setupTenko();
    const res = await handleDeviceDataProxy(await kioskReq("/device-data-proxy/api/tenko/dashboard", "GET"), env);
    expect(await res.text()).toBe("from-binding");
    const [url, init] = tenko.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-tenko/api/tenko/dashboard");
    expect((init!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("alc-internal-proxy の点呼の電話の登録 (public-ingest) は binding に届き、tenant・dev の印は渡さない", async () => {
    vi.mocked(mintGoogleIdToken).mockReset();
    const { tenko, cloudRun, env } = setupTenko();
    const res = await handleAlcInternalProxy(
      internalReq("/alc-internal-proxy/api/tenko-call/register", { "content-type": "application/json", "X-Device-Dev": "1" }, "{}"),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = tenko.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-tenko/api/tenko-call/register");
    expect(init!.method).toBe("POST");
    expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    expect(mintGoogleIdToken).not.toHaveBeenCalled();
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("点呼のセッション → ALC_MEASUREMENTS binding (点呼の記録の入口の一本化、Refs ippoan/rust-alc-api#680)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  type Proxy = "browser" | "internal" | "device" | "admin" | "rpc";
  const PROXIES: ReadonlyArray<Proxy> = ["browser", "internal", "device", "admin", "rpc"];
  // アルコールの段は測定の保存 (`PUT /api/measurements/{id}` の tenko_session_id) で進む。本文で結果を受ける `…/alcohol` は無い
  const PUT_STEPS = ["medical", "self-declaration", "daily-inspection", "instruction-confirm", "report", "carrying-items", "vehicle"];
  const POST_STEPS = ["cancel", "interrupt", "self-resume", "judgment"];

  function setupTenko() {
    const tenko = makeBinding();
    return { tenko, ...setup({ ALC_MEASUREMENTS: tenko as unknown as Fetcher }) };
  }

  /** [path, method, binding に回す proxy] */
  const ROWS: Array<[string, string, ReadonlyArray<Proxy>]> = [
    ["/api/tenko/sessions", "GET", ["browser", "device"]],
    ["/api/tenko/sessions/start", "POST", ["browser", "device"]],
    [`/api/tenko/sessions/${ID}`, "GET", ["browser", "device"]],
    ...PUT_STEPS.map((s): [string, string, ReadonlyArray<Proxy>] => [`/api/tenko/sessions/${ID}/${s}`, "PUT", ["browser", "device"]]),
    ...POST_STEPS.map((s): [string, string, ReadonlyArray<Proxy>] => [`/api/tenko/sessions/${ID}/${s}`, "POST", ["browser", "device"]]),
    [`/api/tenko/sessions/${ID}/escalate-remote`, "PUT", ["browser", "device"]],
    [`/api/tenko/sessions/${ID}/resume`, "POST", ["browser", "device"]],
    [`/api/tenko/sessions/${ID}/close-interrupted`, "POST", ["browser", "device"]],
    [`/api/tenko/sessions/${ID}/in-person-scope`, "GET", ["browser", "device"]],
    [`/api/tenko/sessions/${ID}/vehicle-candidates`, "GET", ["browser", "device"]],
    // 端末の営業所の車両 (端末の GET だけ。Refs ippoan/alc-app#1191)
    ["/api/tenko/device-vehicles", "GET", ["device"]],
  ];

  it("口ごとに、今通っている proxy だけが binding を引く (20 口)", () => {
    const { tenko, env } = setupTenko();
    const target = { fetcher: tenko, host: "alc-measurements" };
    expect(ROWS).toHaveLength(20);
    for (const [path, method, allowed] of ROWS) {
      for (const proxy of PROXIES) {
        const want = allowed.includes(proxy) ? target : null;
        expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toEqual(want);
      }
    }
  });

  it("ほかの method は回さない", () => {
    const { env } = setupTenko();
    for (const [path, method] of ROWS) {
      for (const other of ["GET", "POST", "PUT", "DELETE"].filter((m) => m !== method)) {
        for (const proxy of ["browser", "device"] as const) {
          expect(resolveAlcBinding(path, env, proxy, other), `${proxy} ${other} ${path}`).toBeNull();
        }
      }
    }
  });

  it("近い path・UUID でない id・知らない段は Cloud Run", () => {
    const { env } = setupTenko();
    for (const [path, method] of [
      ["/api/tenko/sessionsx", "GET"],
      ["/api/tenko/sessions/", "GET"],
      ["/api/tenko/sessions/startx", "POST"],
      ["/api/tenko/sessions/not-a-uuid", "GET"],
      ["/api/tenko/sessions/not-a-uuid/alcohol", "PUT"],
      [`/api/tenko/sessions/${ID}/unknown`, "PUT"],
      [`/api/tenko/sessions/${ID}/alcohol/x`, "PUT"],
      [`/api/tenko/sessions/${ID}/alcohol`, "PUT"],
      [`/api/tenko/sessions/${ID}/judgmentx`, "POST"],
      [`/api/tenko/sessions/${ID}/close-interruptedx`, "POST"],
      [`/api/tenko/sessions/${ID}/close-interrupted/`, "POST"],
      ["/api/tenko/sessions/not-a-uuid/close-interrupted", "POST"],
      [`/api/tenko/sessions/${ID}x`, "GET"],
    ] as const) {
      for (const proxy of PROXIES) {
        expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
      }
    }
  });

  it("binding が未定義なら null (= Cloud Run)", () => {
    const { env } = setup();
    expect(resolveAlcBinding("/api/tenko/sessions", env, "browser", "GET")).toBeNull();
    expect(resolveAlcBinding("/api/tenko/sessions/start", env, "device", "POST")).toBeNull();
  });

  it("alc-tenko の binding だけでは回さない (点呼のセッションは alc-measurements だけが受ける)", () => {
    const { env } = setup({ ALC_TENKO: makeBinding() as unknown as Fetcher });
    for (const [path, method, allowed] of ROWS) {
      expect(resolveAlcBinding(path, env, allowed[0]!, method), `${method} ${path}`).toBeNull();
    }
  });

  it("alc-proxy の一覧・管理者の再開・中断で終了は binding に届き、dev の鍵の印も渡す", async () => {
    const { tenko, cloudRun, env } = setupTenko();
    expect(
      await (await handleAlcProxy(alcReq("/alc-proxy/api/tenko/sessions?judgment_pending=true", { method: "GET" }), env)).text(),
    ).toBe("from-binding");
    expect(
      await (await handleAlcProxy(alcReq(`/alc-proxy/api/tenko/sessions/${ID}/resume`, { method: "POST", body: "{}" }), env)).text(),
    ).toBe("from-binding");
    expect(
      await (
        await handleAlcProxy(alcReq(`/alc-proxy/api/tenko/sessions/${ID}/close-interrupted`, { method: "POST", body: "{}" }), env)
      ).text(),
    ).toBe("from-binding");
    const dev = await handleAlcProxy(
      alcReq("/alc-proxy/api/tenko/sessions", {
        method: "GET",
        token: makeJwt(TEST_JWT_SECRET, { token_kind: "dev", dev_axis: true }),
      }),
      env,
    );
    expect(await dev.text()).toBe("from-binding");
    expect(tenko.fetch.mock.calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-measurements/api/tenko/sessions?judgment_pending=true", "GET"],
      [`https://alc-measurements/api/tenko/sessions/${ID}/resume`, "POST"],
      [`https://alc-measurements/api/tenko/sessions/${ID}/close-interrupted`, "POST"],
      ["https://alc-measurements/api/tenko/sessions", "GET"],
    ]);
    expect((tenko.fetch.mock.calls[0]![1]!.headers as Record<string, string>)["X-Device-Dev"]).toBeUndefined();
    expect((tenko.fetch.mock.calls[3]![1]!.headers as Record<string, string>)["X-Device-Dev"]).toBe("1");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy のキオスクの開始・段・自己再開・遠隔点呼へ移行は binding に届き、dev の鍵の印も渡す", async () => {
    const { tenko, cloudRun, env } = setupTenko();
    for (const [path, method] of [
      ["/api/tenko/sessions/start", "POST"],
      [`/api/tenko/sessions/${ID}/medical`, "PUT"],
      [`/api/tenko/sessions/${ID}/self-resume`, "POST"],
      [`/api/tenko/sessions/${ID}/escalate-remote`, "PUT"],
    ] as const) {
      const res = await handleDeviceDataProxy(await kioskReq(`/device-data-proxy${path}`, method), env);
      expect(await res.text(), path).toBe("from-binding");
    }
    const token = await signTestJwt({ sub: "device-kiosk-dev", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK, dev_device: true }, TEST_JWT_SECRET);
    const dev = await handleDeviceDataProxy(
      new Request("https://auth.test.example/device-data-proxy/api/tenko/sessions/start", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: "{}",
      }),
      env,
    );
    expect(await dev.text()).toBe("from-binding");
    const calls = tenko.fetch.mock.calls;
    expect(calls.map((c) => [c[0], c[1]!.method])).toEqual([
      ["https://alc-measurements/api/tenko/sessions/start", "POST"],
      [`https://alc-measurements/api/tenko/sessions/${ID}/medical`, "PUT"],
      [`https://alc-measurements/api/tenko/sessions/${ID}/self-resume`, "POST"],
      [`https://alc-measurements/api/tenko/sessions/${ID}/escalate-remote`, "PUT"],
      ["https://alc-measurements/api/tenko/sessions/start", "POST"],
    ]);
    expect((calls[0]![1]!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect((calls[0]![1]!.headers as Record<string, string>)["X-Device-Dev"]).toBeUndefined();
    expect((calls[4]![1]!.headers as Record<string, string>)["X-Device-Dev"]).toBe("1");
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("device-data-proxy の運行管理者席の判定は binding に届き、端末の role も渡す", async () => {
    const { tenko, cloudRun, env } = setupTenko();
    const token = await signTestJwt({ sub: "alarm:deadbeefdeadbeef", tenant_id: TENANT, role: DEVICE_ROLE_TENKO_MANAGER }, TEST_JWT_SECRET);
    const res = await handleDeviceDataProxy(
      new Request(`https://auth.test.example/device-data-proxy/api/tenko/sessions/${ID}/judgment`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: "{}",
      }),
      env,
    );
    expect(await res.text()).toBe("from-binding");
    const [url, init] = tenko.fetch.mock.calls[0]!;
    expect(url).toBe(`https://alc-measurements/api/tenko/sessions/${ID}/judgment`);
    expect((init!.headers as Record<string, string>)["X-Device-Role"]).toBe(DEVICE_ROLE_TENKO_MANAGER);
    expect(cloudRun).not.toHaveBeenCalled();
  });
});

describe("dtakologs の書き戻しの内部口は振り分けの表に載せない (W9、Refs ippoan/rust-alc-api#680)", () => {
  it("/internal/archive/restore は、どの proxy・どの書き方でも binding を引かない (MCP の dtako_restore だけが binding を直に呼ぶ)", () => {
    const { env } = setup();
    for (const path of [
      "/internal/archive/restore",
      "/api/internal/archive/restore",
      "/api/internal/archive/restore/",
      "/api/internal/archive/",
      "/api/internal/archive",
    ]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        for (const method of ["GET", "POST"]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toBeNull();
        }
      }
    }
  });
});

describe("日報・ETC利用明細書の PDF → ALC_DTAKO binding (Refs ippoan/alc-app#1191)", () => {
  const PROXIES = ["browser", "internal", "device", "admin", "rpc"] as const;
  const RECENT = "/api/dtako/print-docs/recent";
  const ONE = ["/api/dtako/print-docs/2612210800000000001/daily", "/api/dtako/print-docs/2612210800000000001/etc"];

  it("保存は RPC の POST だけ、一覧と 1 件は画面用・端末用の GET だけ", () => {
    const { dtako, env } = setup();
    const target = { fetcher: dtako, host: "alc-dtako" };
    for (const proxy of PROXIES) {
      for (const method of ["GET", "POST", "PUT", "DELETE"]) {
        const save = proxy === "rpc" && method === "POST" ? target : null;
        expect(resolveAlcBinding("/api/dtako/print-docs", env, proxy, method), `${proxy} ${method} save`).toEqual(save);
        const read = (proxy === "browser" || proxy === "device") && method === "GET" ? target : null;
        for (const path of [RECENT, ...ONE]) {
          expect(resolveAlcBinding(path, env, proxy, method), `${proxy} ${method} ${path}`).toEqual(read);
        }
      }
    }
  });

  it("運行 NO が数字でない・種類が daily/etc でない・近い名前は回らない", () => {
    const { env } = setup();
    for (const path of [
      "/api/dtako/print-docs/",
      "/api/dtako/print-docs/recent/x",
      "/api/dtako/print-docs/abc/daily",
      "/api/dtako/print-docs/123/pdf",
      "/api/dtako/print-docs/123/daily/x",
      "/api/dtako/print-docs/123",
      "/api/dtako/print-docsx",
    ]) {
      for (const proxy of PROXIES) {
        expect(resolveAlcBinding(path, env, proxy, "GET"), `${proxy} ${path}`).toBeNull();
      }
    }
  });

  it("キオスクの鍵の GET 2 口は binding に届く (X-Tenant-ID は鍵のテナント)", async () => {
    const { dtako, cloudRun, env } = setup();
    const token = await signTestJwt({ sub: "alarm:0011223344556677", tenant_id: TENANT, role: DEVICE_ROLE_KIOSK }, TEST_JWT_SECRET);
    for (const path of [`${RECENT}?minutes=60`, ONE[0]!]) {
      const res = await handleDeviceDataProxy(
        new Request(`https://auth.test.example/device-data-proxy${path}`, { method: "GET", headers: { Authorization: `Bearer ${token}` } }),
        env,
      );
      expect(await res.text()).toBe("from-binding");
    }
    expect(dtako.fetch.mock.calls.map((c) => c[0])).toEqual([`https://alc-dtako${RECENT}?minutes=60`, `https://alc-dtako${ONE[0]}`]);
    expect((dtako.fetch.mock.calls[0]![1]!.headers as Record<string, string>)["X-Tenant-ID"]).toBe(TENANT);
    expect(cloudRun).not.toHaveBeenCalled();
  });

  it("★ 運行管理者席・測定台の鍵は GET 2 口に届かない (403)", async () => {
    const { dtako, env } = setup();
    for (const role of [DEVICE_ROLE_TENKO_MANAGER, DEVICE_ROLE_BP_STATION]) {
      const token = await signTestJwt({ sub: "alarm:0011223344556677", tenant_id: TENANT, role }, TEST_JWT_SECRET);
      for (const path of [RECENT, ONE[1]!]) {
        const res = await handleDeviceDataProxy(
          new Request(`https://auth.test.example/device-data-proxy${path}`, { method: "GET", headers: { Authorization: `Bearer ${token}` } }),
          env,
        );
        expect(res.status, `${role} ${path}`).toBe(403);
      }
    }
    expect(dtako.fetch).not.toHaveBeenCalled();
  });
});

describe("会社の携帯の台帳と対処の記録 → ALC_DEVICES binding", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  const LIST = "/api/company-phones";
  const EVENTS = `/api/company-phones/${ID}/events`;
  /** 通す組 (これ以外は全部 null) */
  const OPEN = new Set([
    `browser GET ${LIST}`, `browser POST ${LIST}`, `device POST ${LIST}`,
    `browser GET ${EVENTS}`, `browser POST ${EVENTS}`, `device GET ${EVENTS}`, `device POST ${EVENTS}`,
  ]);

  it("★ 電話番号の並ぶ一覧は画面用だけ。端末には 1 台ぶんの口だけを開ける", () => {
    const devices = makeBinding();
    const { env } = setup({ ALC_DEVICES: devices as unknown as Fetcher });
    for (const path of [LIST, EVENTS, `${LIST}/`, `${LIST}/${ID}`, `${LIST}/x/events`, `${EVENTS}/x`]) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        for (const m of ["GET", "POST", "PUT", "PATCH", "DELETE"]) {
          const want = OPEN.has(`${proxy} ${m} ${path}`) ? { fetcher: devices, host: "alc-devices" } : null;
          expect(resolveAlcBinding(path, env, proxy, m), `${proxy} ${m} ${path}`).toEqual(want);
        }
      }
    }
  });
});

describe("携帯で点呼の登録と検算 → ALC_PEOPLE binding (Refs ippoan/alc-app#1237)", () => {
  const ID = "0b9f5a52-6a1e-4c1b-9d2a-3f4e5d6c7b8a";
  type Proxy = "browser" | "internal" | "device" | "admin" | "rpc";
  /** キオスクの鍵にも開ける、管理者の口 */
  const CODES = "/api/employee-phones/register-codes";
  /** 運行管理者席の鍵にも開ける、管理者の口 (見るだけ) */
  const OVERVIEW = "/api/employee-phones/overview";
  /** [path, method, 通す proxy ({@link CODES} と {@link OVERVIEW} だけは device にも)] */
  const ROWS: ReadonlyArray<[string, string, Proxy]> = [
    [CODES, "POST", "browser"],
    [OVERVIEW, "GET", "browser"],
    ["/api/employee-phones", "GET", "browser"],
    [`/api/employee-phones/${ID}`, "DELETE", "browser"],
    ["/api/employee-phones/claim", "POST", "internal"],
    ["/api/employee-phones/unregister", "POST", "internal"],
    ["/api/phone-tenko/values", "GET", "device"],
    ["/api/phone-tenko/verify", "POST", "device"],
  ];

  function setupPeople() {
    const people = makeBinding();
    return { people, ...setup({ ALC_PEOPLE: people as unknown as Fetcher }) };
  }

  async function deviceReq(path: string, method: string, role: string, headers: Record<string, string> = {}) {
    const token = await signTestJwt({ sub: "device-1", tenant_id: TENANT, role }, TEST_JWT_SECRET);
    return new Request(`https://auth.test.example/device-data-proxy${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...headers },
      body: method === "GET" ? undefined : "{}",
    });
  }

  it("口ごとに、決めた proxy と method だけが binding を引く", () => {
    const { people, env } = setupPeople();
    for (const [path, method, only] of ROWS) {
      for (const proxy of ["browser", "internal", "device", "admin", "rpc"] as const) {
        for (const m of ["GET", "POST", "PUT", "PATCH", "DELETE"]) {
          const want = (proxy === only || ((path === CODES || path === OVERVIEW) && proxy === "device")) && m === method ? { fetcher: people, host: "alc-people" } : null;
          expect(resolveAlcBinding(path, env, proxy, m), `${proxy} ${m} ${path}`).toEqual(want);
        }
      }
    }
    for (const near of ["/api/employee-phones/", "/api/employee-phones/not-a-uuid", `/api/employee-phones/${ID}/x`, "/api/employee-phonesx", "/api/phone-tenko", "/api/phone-tenko/values/x"]) {
      for (const proxy of ["browser", "internal", "device"] as const) {
        for (const m of ["GET", "POST", "DELETE"]) {
          expect(resolveAlcBinding(near, env, proxy, m), `${proxy} ${m} ${near}`).toBeNull();
        }
      }
    }
  });

  it("画面用: 管理者の 4 本だけが届き、役割は JWT のものになる。値・検算・会社なしの 2 本は 404", async () => {
    const { people, env } = setupPeople();
    for (const [path, method, only] of ROWS) {
      people.fetch.mockClear();
      const res = await handleAlcProxy(
        alcReq(`/alc-proxy${path}`, { method, headers: { "X-User-Role": "spoofed" }, body: method === "POST" ? "{}" : undefined }),
        env,
      );
      expect(res.status, `${method} ${path}`).toBe(only === "browser" ? 200 : 404);
      expect(people.fetch).toHaveBeenCalledTimes(only === "browser" ? 1 : 0);
      if (only !== "browser") continue;
      const [url, init] = people.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-people${path}`);
      const headers = init!.headers as Record<string, string>;
      expect(headers["X-User-Role"]).toBeDefined();
      expect(headers["X-User-Role"]).not.toBe("spoofed");
    }
  });

  it("端末用: 値・検算はキオスク・運行管理者席・血圧測定台の鍵、登録のコードはキオスクの鍵だけが届く。携帯の一覧と削除はどの端末の鍵でも、ほかの鍵では全部 403", async () => {
    const { people, env } = setupPeople();
    for (const role of DEVICE_ROLES) {
      for (const [path, method, only] of ROWS) {
        people.fetch.mockClear();
        const res = await handleDeviceDataProxy(await deviceReq(path, method, role, { "X-User-Role": "admin" }), env);
        const ok = only === "device" ? role === DEVICE_ROLE_KIOSK || role === DEVICE_ROLE_TENKO_MANAGER || role === DEVICE_ROLE_BP_STATION : role === DEVICE_ROLE_KIOSK && path === CODES;
        expect(res.status, `${role} ${method} ${path}`).toBe(ok ? 200 : 403);
        expect(people.fetch).toHaveBeenCalledTimes(ok ? 1 : 0);
        if (!ok) continue;
        const [url, init] = people.fetch.mock.calls[0]!;
        expect(url).toBe(`https://alc-people${path}`);
        const headers = init!.headers as Record<string, string>;
        expect(headers["X-Tenant-ID"]).toBe(TENANT);
        expect(headers["X-Device-Role"]).toBe(role);
        // 端末の鍵の要求に管理者の役割は付かない
        expect(headers["X-User-Role"]).toBeUndefined();
      }
    }
    for (const [path, method] of [["/api/phone-tenko/values", "POST"], ["/api/phone-tenko/verify", "GET"], ["/api/phone-tenko/x", "GET"]] as const) {
      const res = await handleDeviceDataProxy(await deviceReq(path, method, DEVICE_ROLE_KIOSK), env);
      expect(res.status, `${method} ${path}`).toBe(403);
    }
  });

  it("内部用: claim と unregister の POST だけが届き、tenant と役割は渡さない。ほかは 403", async () => {
    const { people, env } = setupPeople();
    for (const [path, method, only] of ROWS) {
      people.fetch.mockClear();
      const req = new Request(`https://auth.test.example/alc-internal-proxy${path}`, {
        method,
        headers: {
          "X-Alc-Proxy-Secret": PROXY_SECRET,
          "X-Tenant-ID": TENANT,
          "X-User-Role": "admin",
          "content-type": "application/json",
        },
        body: method === "POST" ? "{}" : undefined,
      });
      const res = await handleAlcInternalProxy(req, env);
      expect(res.status, `${method} ${path}`).toBe(only === "internal" ? 200 : 403);
      expect(people.fetch).toHaveBeenCalledTimes(only === "internal" ? 1 : 0);
      if (only !== "internal") continue;
      const [url, init] = people.fetch.mock.calls[0]!;
      expect(url).toBe(`https://alc-people${path}`);
      expect(init!.headers).toEqual({ "Content-Type": "application/json" });
    }
    const get = new Request("https://auth.test.example/alc-internal-proxy/api/employee-phones/claim", {
      headers: { "X-Alc-Proxy-Secret": PROXY_SECRET },
    });
    expect((await handleAlcInternalProxy(get, env)).status).toBe(404);
  });
});
