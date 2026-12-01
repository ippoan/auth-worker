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
    expect(html).toContain("rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn], keyLabel)");
    // /device/setup からこのページへのリンク
    expect(setup).toContain(`href="${ISSUER}/device/setup/vein"`);
  });

  it("script は読み込み時に無い要素 (1:1 照合・試し用の登録・鍵の一覧) に触れずに動く", async () => {
    const { listeners, els } = loadScript(await page(DEV_GOOGLE));
    expect([...listeners.keys()].sort()).toEqual(
      [
        "key-label:input",
        "rewrite-dev:click",
        "rewrite-prod:click",
        "vein-stats-connect:click",
        "vein-stats-disconnect:click",
        "vein-stats-identify:click",
      ].sort(),
    );
    // 鍵のラベルの初期値は KEY_ONLY_REWRITES の vein-station
    expect(els.get("key-label")!.value).toBe("vein-station");
    expect(els.get("rewrite-prod")!.disabled).toBe(false);
  });
});

describe("handleDeviceSetupVeinPage — 鍵のラベルを画面で指定する", () => {
  it("ラベルの入力欄 (初期値は script で vein-station、placeholder は拠点入りの例、64 文字まで)", async () => {
    const html = await page(DEV_GOOGLE);
    expect(html).toContain('<input id="key-label" maxlength="64" placeholder="vein-station-北九州"');
    // 入力欄は鍵のボタンより上
    expect(html.indexOf('id="key-label"')).toBeLessThan(html.indexOf('id="rewrite-prod"'));
  });

  it("入力したラベル (前後の空白は落とす) が登録の body に入る。用途は kiosk のまま", async () => {
    const { port, commands } = fakePort("old-key");
    const sent: Array<Record<string, unknown>> = [];
    const { listeners, els } = loadScript(await page(DEV_GOOGLE), {
      requestPort: async () => port,
      fetch: async (_url: string, init: { body: string }) => {
        sent.push(JSON.parse(init.body) as Record<string, unknown>);
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    els.get("key-label")!.value = "  vein-station-北九州 ";
    listeners.get("key-label:input")!();
    await listeners.get("rewrite-prod:click")!();
    expect(commands).toContain("AUTH KEYGEN FORCE");
    expect(sent).toEqual([
      {
        pubkey: "new-key-1",
        replaces_pubkey: "old-key",
        dev_device: false,
        usage: "kiosk",
        label: "vein-station-北九州",
      },
    ]);
    expect(els.get("result")!.innerHTML).toContain("Vein Station を運行者端末として本番で登録しました");
  });

  for (const [name, value] of [
    ["空 (空白だけ)", "   "],
    ["65 文字", "a".repeat(65)],
  ] as const) {
    it(`範囲外 (${name}) はボタンを押せず、押されても機体を選ばず何も送らない`, async () => {
      let asked = 0;
      let fetched = 0;
      const { listeners, els } = loadScript(await page(DEV_GOOGLE), {
        requestPort: async () => {
          asked++;
          return fakePort("old-key").port;
        },
        fetch: async () => {
          fetched++;
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });
      els.get("key-label")!.value = value;
      listeners.get("key-label:input")!();
      expect(els.get("rewrite-prod")!.disabled).toBe(true);
      expect(els.get("rewrite-dev")!.disabled).toBe(true);
      expect(els.get("key-label-note")!.textContent).toBe("鍵のラベルは 1〜64 文字で入れてください");
      await listeners.get("rewrite-prod:click")!();
      expect(asked).toBe(0);
      expect(fetched).toBe(0);
      expect(els.get("result")!.innerHTML).toContain("鍵のラベルは 1〜64 文字で入れてください");
      expect(els.get("rewrite-prod")!.disabled).toBe(true);
    });
  }

  it("/device/setup の書き直しはラベルを渡さない (Vein Station / Vein Base は KEY_ONLY_REWRITES のラベルのまま)", async () => {
    const setup = await (
      await handleDeviceSetupPage(getReq("/device/setup", await cookie(DEV_GOOGLE)), makeEnv())
    ).text();
    expect(setup).toContain("rewriteConnectedDevice(true, [rewriteDevBtn, rewriteProdBtn]));");
    expect(setup).toContain("rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn]));");
    expect(KEY_REWRITE_SCRIPT).toContain("if (keyOnly && label !== undefined) rewrite.label = label;");
    expect(KEY_REWRITE_SCRIPT).toContain("const label = labelOf ? labelOf() : undefined;");
  });
});

type Handler = () => unknown;
interface FakeEl {
  id: string;
  value: string;
  disabled: boolean;
  textContent: string;
  innerHTML: string;
  style: Record<string, string>;
  scrollTop: number;
  scrollHeight: number;
  addEventListener: (type: string, fn: Handler) => void;
}

/** ページの script を偽の DOM で読み込む。要素は id ごとに 1 つ、listener は "id:type" で返す。 */
function loadScript(
  html: string,
  opts: { requestPort?: () => Promise<unknown>; fetch?: (url: string, init: { body: string }) => Promise<unknown> } = {},
) {
  const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!));
  const listeners = new Map<string, Handler>();
  const els = new Map<string, FakeEl>();
  const getElementById = (id: string): FakeEl | null => {
    if (!ids.has(id)) return null;
    if (!els.has(id)) {
      els.set(id, {
        id,
        value: html.match(new RegExp(`id="${id}" value="([^"]*)"`))?.[1] ?? "",
        disabled: false,
        textContent: "",
        innerHTML: "",
        style: {},
        scrollTop: 0,
        scrollHeight: 0,
        addEventListener: (type, fn) => listeners.set(`${id}:${type}`, fn),
      });
    }
    return els.get(id)!;
  };
  const [src] = scriptsOf(html);
  expect(src).toBeTruthy();
  new Function("document", "navigator", "fetch", "confirm", src!)(
    { getElementById },
    { serial: { requestPort: opts.requestPort ?? (async () => null) } },
    opts.fetch ?? (async () => ({ ok: false, status: 500, json: async () => ({}) })),
    () => true,
  );
  return { listeners, els };
}

/** AUTH PUBKEY / AUTH KEYGEN [FORCE] / PING に答える偽の機体 (WebSerial の port)。 */
function fakePort(initialPubkey: string | null) {
  let pubkey = initialPubkey;
  let generated = 0;
  const commands: string[] = [];
  const queue: Uint8Array[] = [];
  let waiting: ((r: { value?: Uint8Array; done: boolean }) => void) | null = null;
  const emit = (line: string) => {
    const chunk = new TextEncoder().encode(line + "\n");
    if (waiting) {
      const w = waiting;
      waiting = null;
      w({ value: chunk, done: false });
    } else queue.push(chunk);
  };
  const port = {
    open: async () => {},
    close: async () => {},
    setSignals: async () => {},
    writable: {
      getWriter: () => ({
        write: async (data: Uint8Array) => {
          const cmd = new TextDecoder().decode(data).trim();
          commands.push(cmd);
          if (cmd === "PING") emit("PONG");
          else if (cmd === "AUTH PUBKEY") emit(pubkey ? `AUTH PUBKEY ${pubkey}` : "ERR AUTH: no key");
          else if (cmd === "AUTH KEYGEN" && pubkey) emit("ERR AUTH: key exists");
          else if (cmd === "AUTH KEYGEN" || cmd === "AUTH KEYGEN FORCE") {
            pubkey = `new-key-${++generated}`;
            emit(`AUTH PUBKEY ${pubkey}`);
          }
        },
        releaseLock: () => {},
      }),
    },
    readable: {
      getReader: () => ({
        read: () =>
          new Promise<{ value?: Uint8Array; done: boolean }>((resolve) => {
            const next = queue.shift();
            if (next) resolve({ value: next, done: false });
            else waiting = resolve;
          }),
        cancel: async () => {
          waiting?.({ done: true });
        },
      }),
    },
  };
  return { port, commands };
}
