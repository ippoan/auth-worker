import { describe, it, expect } from "vitest";
import { handleDeviceSetupVeinPage } from "../../src/handlers/device-setup-vein";
import { handleDeviceSetupPage } from "../../src/handlers/device-setup";
import { KEY_REWRITE_SCRIPT, VEIN_STATS_SCRIPT } from "../../src/handlers/device-setup-scripts";
import { DEVELOPER_EMAILS } from "../../src/lib/developer";
import { createMockKV } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";
import type { Env } from "../../src/index";

// Vein Station のセットアップの 1 本道のページ (Refs ippoan/auth-worker#776)
const SECRET = "device-setup-vein-test-secret";
const ENV = "staging";
const ISSUER = "https://auth.ippoan.org";
const DEV_EMAIL = DEVELOPER_EMAILS[0]!;

function makeEnv(): Env {
  return { AUTH_CONFIG: createMockKV(), JWT_SECRET: SECRET, WORKER_ENV: ENV } as unknown as Env;
}

async function cookie(claims: Record<string, unknown> = {}): Promise<Record<string, string>> {
  const token = await signTestJwt(
    { tenant_id: "tenant-kitakyushu", email: "op@example.com", env: ENV, ...claims },
    SECRET,
  );
  return { Cookie: `logi_auth_token=${token}` };
}

function getReq(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`${ISSUER}${path}`, { method: "GET", headers });
}

async function page(claims?: Record<string, unknown>): Promise<string> {
  const res = await handleDeviceSetupVeinPage(getReq("/device/setup/vein", await cookie(claims)), makeEnv());
  expect(res.status).toBe(200);
  expect(res.headers.get("Cache-Control")).toBe("no-store");
  return res.text();
}

const DEV_GOOGLE = { email: DEV_EMAIL, idp: "google" };

function scriptsOf(html: string): string[] {
  return [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1] ?? "");
}

describe("handleDeviceSetupVeinPage — ログインしていない (/device/setup と同じ扱い)", () => {
  it("cookie 無しは /login へ 302 し、戻り先は /device/setup/vein", async () => {
    const res = await handleDeviceSetupVeinPage(getReq("/device/setup/vein"), makeEnv());
    expect(res.status).toBe(302);
    const loc = res.headers.get("Location") ?? "";
    expect(loc).toContain("/login?redirect_uri=");
    expect(decodeURIComponent(loc.split("redirect_uri=")[1] ?? "")).toBe(`${ISSUER}/device/setup/vein`);
  });

  it("検証に落ちる cookie は理由のページ (403) で、cookie を破棄する", async () => {
    const res = await handleDeviceSetupVeinPage(
      getReq("/device/setup/vein", { Cookie: "logi_auth_token=broken" }),
      makeEnv(),
    );
    expect(res.status).toBe(403);
    expect(res.headers.getSetCookie().length).toBe(2);
    expect(await res.text()).toContain("セッションを確認できません");
  });
});

describe("handleDeviceSetupVeinPage — developer でない", () => {
  for (const [name, claims] of [
    ["開発者でないアカウント", { idp: "google" }],
    ["開発者のメールでも Google 以外のログイン", { email: DEV_EMAIL }],
  ] as const) {
    it(`${name}: 鍵の手順を出さず止める (焼く手順とテナントの表示は出す)`, async () => {
      const html = await page(claims);
      expect(html).toContain("1. ファームを焼く");
      expect(html).toContain('href="https://ippoan.github.io/alc-app-s3/vein.html" target="_blank"');
      expect(html).toContain("このテナントに登録されます");
      expect(html).toContain("tenant-kitakyushu");
      expect(html).toContain("鍵を付けられるのは、開発者のアカウントで Google からログインしたときだけです");
      expect(html).not.toContain('id="rewrite-prod"');
      expect(html).not.toContain('id="rewrite-dev"');
      expect(html).not.toContain("3. 照合で確かめる");
      expect(html).not.toContain("4. 完了");
      expect(scriptsOf(html)).toEqual([]);
    });
  }
});

describe("handleDeviceSetupVeinPage — developer (開発者の Google session)", () => {
  it("4 つの手順を順に出し、鍵の手順の上に登録先のテナントとメールアドレスを出す", async () => {
    const html = await page(DEV_GOOGLE);
    const at = (s: string) => {
      const i = html.indexOf(s);
      expect(i, s).toBeGreaterThan(-1);
      return i;
    };
    const steps = ["1. ファームを焼く", "2. 運行者端末の鍵を付ける", "3. 照合で確かめる", "4. 完了"].map(at);
    expect([...steps].sort((a, b) => a - b)).toEqual(steps);
    // テナントとメールは鍵のボタンより上 (2 の中)
    expect(at('<b id="tenant-id">tenant-kitakyushu</b>')).toBeGreaterThan(steps[1]!);
    expect(at(`<b id="operator-email">${DEV_EMAIL}</b>`)).toBeLessThan(at('id="rewrite-prod"'));
    expect(at('id="rewrite-dev"')).toBeLessThan(steps[2]!);
    expect(html).toContain("このテナントに登録されます");
    expect(html).toContain("焼けたら次へ");
    expect(html).toContain("キオスクにつなぎ、点呼の画面を再読み込みしてください");
  });

  it("確かめる手順は「つなぐ」「1:N で照合」(と「切る」) だけ", async () => {
    const html = await page(DEV_GOOGLE);
    for (const id of ["connect", "identify", "disconnect", "status", "body"]) {
      expect(html).toContain(`id="vein-stats-${id}"`);
    }
    for (const id of ["verify", "security", "id", "enroll-id", "enroll-count", "enroll", "clear"]) {
      expect(html).not.toContain(`id="vein-stats-${id}"`);
    }
  });

  it("鍵と照合の script は /device/setup と同じ共有の処理で、Vein Station を運行者端末として書き直す", async () => {
    const html = await page(DEV_GOOGLE);
    const setup = await (
      await handleDeviceSetupPage(getReq("/device/setup", await cookie(DEV_GOOGLE)), makeEnv())
    ).text();
    for (const shared of [KEY_REWRITE_SCRIPT, VEIN_STATS_SCRIPT]) {
      expect(html).toContain(shared);
      expect(setup).toContain(shared);
    }
    expect(html).toContain('"vein-station": { usage: "kiosk", label: "vein-station"');
    expect(html).toContain('<input type="hidden" id="rewrite-kind" value="vein-station">');
    expect(html).toContain("const PAIRABLE_KINDS = [];");
    expect(html).toContain("rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn])");
    // /device/setup からこのページへのリンク
    expect(setup).toContain(`href="${ISSUER}/device/setup/vein"`);
  });

  it("script は読み込み時に無い要素 (1:1 照合・試し用の登録・鍵の一覧) に触れずに動く", async () => {
    const html = await page(DEV_GOOGLE);
    const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!));
    const listeners: string[] = [];
    const el = (id: string) => ({
      id,
      disabled: false,
      textContent: "",
      innerHTML: "",
      style: {},
      scrollTop: 0,
      scrollHeight: 0,
      addEventListener: (type: string) => listeners.push(`${id}:${type}`),
    });
    const document = { getElementById: (id: string) => (ids.has(id) ? el(id) : null) };
    const [src] = scriptsOf(html);
    expect(src).toBeTruthy();
    new Function("document", src!)(document);
    expect(listeners.sort()).toEqual(
      [
        "rewrite-dev:click",
        "rewrite-prod:click",
        "vein-stats-connect:click",
        "vein-stats-disconnect:click",
        "vein-stats-identify:click",
      ].sort(),
    );
  });
});
