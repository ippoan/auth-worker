import { describe, it, expect, vi, afterEach } from "vitest";
import { handleDeviceSetupC6Page, handleDeviceSetupVeinPage } from "../../src/handlers/device-setup-vein";
import { handleDeviceSetupPage } from "../../src/handlers/device-setup";
import { KEY_REWRITE_SCRIPT, VEIN_STATS_SCRIPT, veinStatsHtml } from "../../src/handlers/device-setup-scripts";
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
    { tenant_id: "tenant-kitakyushu", email: "op@example.com", role: "admin", env: ENV, ...claims },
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

  it("確かめる手順は「つなぐ → テスト用の登録 → 1:N で照合 → この ID を消す → 切る」の順 (1:1 照合と厳しさは出さない)", async () => {
    const html = await page(DEV_GOOGLE);
    const order = ["connect", "enroll-id", "enroll-count", "enroll", "identify", "clear", "disconnect"].map((id) => {
      const i = html.indexOf(`id="vein-stats-${id}"`);
      expect(i, id).toBeGreaterThan(-1);
      return i;
    });
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    for (const id of ["status", "body"]) expect(html).toContain(`id="vein-stats-${id}"`);
    for (const id of ["verify", "security", "id"]) expect(html).not.toContain(`id="vein-stats-${id}"`);
    expect(html).toContain("テスト用に自分の指を登録して、1:N で照合して通るか確かめます");
    expect(html).toContain("試しに登録した指は、拠点へ送る前に「この ID を消す」で消してください");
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
    expect(html).toContain("rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn], keyLabel, WATCH_REPLUG)");
    // /device/setup からこのページへのリンク
    expect(setup).toContain(`href="${ISSUER}/device/setup/vein"`);
  });

  it("script は読み込み時に無い要素 (1:1 照合・試し用の登録) に触れずに動く", async () => {
    const { listeners, els } = loadScript(await page(DEV_GOOGLE));
    expect([...listeners.keys()].sort()).toEqual(
      [
        "key-label:input",
        "rewrite-dev:click",
        "rewrite-prod:click",
        "replug-cancel:click",
        "vein-stats-connect:click",
        "vein-stats-clear:click",
        "vein-stats-disconnect:click",
        "vein-stats-enroll:click",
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

describe("handleDeviceSetupVeinPage — 手順 3 でテスト用に自分の指を登録して消す", () => {
  it("つなぐ → この ID に登録 → この ID を消す で、/device/setup と同じコマンドを機体へ送る", async () => {
    const { port, commands } = fakePort("old-key");
    const { listeners, el } = loadScript(await page(DEV_GOOGLE), { requestPort: async () => port });
    await listeners.get("vein-stats-connect:click")!();
    expect(el("vein-stats-status").textContent).toBe("つないでいます。照合の厳しさ: 1");
    for (const id of ["enroll", "enroll-count", "identify", "clear", "disconnect"]) {
      expect(el(`vein-stats-${id}`).disabled, id).toBe(false);
    }
    el("vein-stats-enroll-id").value = "55";
    el("vein-stats-enroll-count").value = "4";
    await listeners.get("vein-stats-enroll:click")!();
    expect(el("vein-stats-status").textContent).toBe(
      "ID 55 に登録しました (1234 バイト)。「1:N で照合」で指を置いて、通るか確かめてください",
    );
    el("vein-stats-enroll-count").value = "6";
    await listeners.get("vein-stats-enroll:click")!();
    await listeners.get("vein-stats-clear:click")!();
    expect(el("vein-stats-status").textContent).toBe("ID 55 を消しました");
    expect(commands.filter((c) => c.startsWith("VEIN"))).toEqual([
      "VEIN SECURITY",
      "VEIN ENROLL 55",
      "VEIN ENROLL 55 6",
      "VEIN SYNC CLEAR 55",
    ]);
  });

  it("/device/setup の試し用の登録と同じ要素 (共有の veinStatsHtml / VEIN_STATS_SCRIPT) を使う", async () => {
    const html = await page(DEV_GOOGLE);
    const setup = await (
      await handleDeviceSetupPage(getReq("/device/setup", await cookie(DEV_GOOGLE)), makeEnv())
    ).text();
    expect(html).toContain(veinStatsHtml(false));
    expect(setup).toContain(veinStatsHtml(true));
    for (const tag of [
      '<input id="vein-stats-enroll-id" value="50" size="3" inputmode="numeric">',
      '<select id="vein-stats-enroll-count" disabled>',
      '<button id="vein-stats-enroll" disabled>この ID に登録</button>',
      '<button id="vein-stats-clear" disabled>この ID を消す</button>',
    ]) {
      expect(html).toContain(tag);
      expect(setup).toContain(tag);
    }
    // /device/setup は登録の後も 1:1 照合へ ID を写す
    expect(setup).toContain('id="vein-stats-id"');
  });
});

describe("handleDeviceSetupVeinPage — 機体が答えないときは USB の挿し直しを見届けてやり直す", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("手順 1 で、焼いた後に USB を挿し直してから手順 2 へ進むよう案内する。やめるボタンは初めは隠す", async () => {
    const html = await page(DEV_GOOGLE);
    const note = html.indexOf("書き込みが済んだら、USB を抜いて挿し直してから手順 2 へ");
    expect(note).toBeGreaterThan(html.indexOf("1. ファームを焼く"));
    expect(note).toBeLessThan(html.indexOf("2. 運行者端末の鍵を付ける"));
    expect(html).toContain('<button id="replug-cancel" type="button" hidden');
    expect(html).toContain("rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn], keyLabel, WATCH_REPLUG)");
    expect(html).toContain("const WATCH_REPLUG = { watchReplug: true };");
  });

  /** 答えない機体で「本番」を押し、20 秒の起動待ちを過ぎて挿し直しの待ちに入ったところまで進める。 */
  async function untilReplugWait(next: unknown[] = []) {
    vi.useFakeTimers();
    const first = fakePort("old-key", { silent: true });
    const serial = fakeSerial([first.port, ...next]);
    const sent: Array<Record<string, unknown>> = [];
    const { listeners, els } = loadScript(await page(DEV_GOOGLE), {
      serial,
      fetch: async (_url: string, init: { body: string }) => {
        sent.push(JSON.parse(init.body) as Record<string, unknown>);
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    const click = listeners.get("rewrite-prod:click")!() as Promise<void>;
    await vi.advanceTimersByTimeAsync(21000);
    return { first, serial, sent, els, listeners, click };
  }

  it("PONG が来ない → port を閉じて挿し直しを案内し、ボタンは押せないまま。やめるボタンを出す", async () => {
    const { first, serial, sent, els } = await untilReplugWait();
    expect(first.commands.filter((c) => c === "PING").length).toBeGreaterThan(1);
    expect(first.closed()).toBe(1);
    expect(els.get("result")!.innerHTML).toBe(
      '<span class="replug">機体が応答しません。USB を抜いて、挿し直してください。挿し直したら自動でやり直します。</span>',
    );
    expect(els.get("rewrite-prod")!.disabled).toBe(true);
    expect(els.get("rewrite-dev")!.disabled).toBe(true);
    expect((els.get("replug-cancel") as unknown as { hidden: boolean }).hidden).toBe(false);
    expect(serial.listening()).toBe(2);
    expect(sent).toEqual([]);
  });

  it("disconnect → 同じ vendor/product の connect で、機体を選ばずその port でやり直して登録する", async () => {
    const again = fakePort("old-key");
    const { first, serial, sent, els, click } = await untilReplugWait();
    serial.fire("disconnect", first.port);
    serial.fire("connect", again.port);
    expect(els.get("result")!.innerHTML).toContain("挿し直しを確認しました");
    expect(serial.listening()).toBe(0);
    expect((els.get("replug-cancel") as unknown as { hidden: boolean }).hidden).toBe(true);
    await vi.advanceTimersByTimeAsync(5000);
    await click;
    expect(serial.asked()).toBe(1);
    expect(again.opened()).toBe(1);
    expect(again.commands.slice(0, 1)).toEqual(["PING"]);
    expect(again.commands).toContain("AUTH KEYGEN FORCE");
    expect(sent).toEqual([
      { pubkey: "new-key-1", replaces_pubkey: "old-key", dev_device: false, usage: "kiosk", label: "vein-station" },
    ]);
    expect(els.get("result")!.innerHTML).toContain("Vein Station を運行者端末として本番で登録しました");
    expect(els.get("rewrite-prod")!.disabled).toBe(false);
  });

  it("別の vendor/product の connect と、disconnect より前の connect は無視して待ち続ける", async () => {
    const other = fakePort("other-key", { info: { usbVendorId: 0x1a86, usbProductId: 0x7523 } });
    const again = fakePort("old-key");
    const { first, serial, sent, els, click } = await untilReplugWait();
    serial.fire("connect", again.port); // まだ抜かれていない
    serial.fire("disconnect", other.port); // 別の機体が抜けた
    serial.fire("connect", again.port);
    expect(serial.listening()).toBe(2);
    serial.fire("disconnect", first.port);
    serial.fire("connect", other.port); // 別の機体が挿さった
    expect(serial.listening()).toBe(2);
    expect(els.get("result")!.innerHTML).toContain("USB を抜いて、挿し直してください");
    serial.fire("connect", again.port);
    await vi.advanceTimersByTimeAsync(5000);
    await click;
    expect(other.opened()).toBe(0);
    expect(sent.length).toBe(1);
  });

  it("2 分で挿し直しが確認できなければ打ち切り、もう一度押すよう案内する", async () => {
    const { serial, sent, els, click } = await untilReplugWait();
    await vi.advanceTimersByTimeAsync(119000);
    expect(serial.listening()).toBe(2);
    await vi.advanceTimersByTimeAsync(1000);
    await click;
    expect(serial.listening()).toBe(0);
    expect(els.get("result")!.innerHTML).toBe(
      '<span class="ng">失敗: 挿し直しが確認できませんでした。もう一度ボタンを押してください</span>',
    );
    expect((els.get("replug-cancel") as unknown as { hidden: boolean }).hidden).toBe(true);
    expect(els.get("rewrite-prod")!.disabled).toBe(false);
    expect(sent).toEqual([]);
  });

  it("「やめる」で待ちを打ち切る (待っていないときに押しても何もしない)", async () => {
    const { serial, sent, els, listeners, click } = await untilReplugWait();
    const cancel = listeners.get("replug-cancel:click")!;
    cancel();
    await click;
    expect(serial.listening()).toBe(0);
    expect(els.get("result")!.innerHTML).toBe(
      '<span class="ng">失敗: 挿し直しの待ちをやめました。もう一度ボタンを押してください</span>',
    );
    expect(els.get("rewrite-prod")!.disabled).toBe(false);
    cancel();
    expect(sent).toEqual([]);
  });

  it("やり直しても PONG が来なければ、焼き直しを案内して止める (やり直しは 1 回だけ)", async () => {
    const again = fakePort("old-key", { silent: true });
    const { first, serial, sent, els, click } = await untilReplugWait();
    serial.fire("disconnect", first.port);
    serial.fire("connect", again.port);
    await vi.advanceTimersByTimeAsync(21000);
    await click;
    expect(again.closed()).toBe(1);
    expect(serial.listening()).toBe(0);
    expect(els.get("result")!.innerHTML).toBe(
      '<span class="ng">失敗: 機体が答えません。インストーラーで焼き直してください</span>',
    );
    expect(sent).toEqual([]);
  });

  it("/device/setup の呼び方 (watchReplug を渡さない) は従来どおり「デバイスが応答しません」で止め、挿し直しを待たない", async () => {
    vi.useFakeTimers();
    const first = fakePort("old-key", { silent: true });
    const serial = fakeSerial([first.port]);
    const { els, rewriteConnectedDevice } = loadScript(await page(DEV_GOOGLE), { serial });
    const buttons = [els.get("rewrite-dev")!, els.get("rewrite-prod")!];
    const done = rewriteConnectedDevice(false, buttons);
    await vi.advanceTimersByTimeAsync(21000);
    await done;
    expect(serial.listening()).toBe(0);
    expect(first.closed()).toBe(1);
    expect(els.get("result")!.innerHTML).toBe(
      '<span class="ng">失敗: デバイスが応答しません (USB 接続とファームウェアを確認してください)</span>',
    );
    expect(buttons.every((b) => !b.disabled)).toBe(true);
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
  children: FakeEl[];
  appendChild: (child: FakeEl) => void;
  replaceChildren: (...children: FakeEl[]) => void;
  addEventListener: (type: string, fn: Handler) => void;
}

/** ページの script を偽の DOM で読み込む。要素は id ごとに 1 つ、listener は "id:type" で返す。 */
function loadScript(
  html: string,
  opts: {
    requestPort?: () => Promise<unknown>;
    fetch?: (url: string, init: { body: string }) => Promise<unknown>;
    serial?: FakeSerial;
    /** 鍵の一覧 (GET /device/setup/alarm-keys) の応答。fetch には一覧の要求を渡さない */
    keyList?: () => Promise<unknown>;
  } = {},
) {
  const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!));
  const listeners = new Map<string, Handler>();
  const els = new Map<string, FakeEl>();
  const makeEl = (id: string): FakeEl => {
    const el: FakeEl = {
      id,
      value: html.match(new RegExp(`id="${id}" value="([^"]*)"`))?.[1] ?? "",
      disabled: false,
      textContent: "",
      innerHTML: "",
      style: {},
      scrollTop: 0,
      scrollHeight: 0,
      children: [],
      appendChild: (child) => void el.children.push(child),
      replaceChildren: (...children) => void (el.children = children),
      addEventListener: (type, fn) => listeners.set(`${id}:${type}`, fn),
    };
    return el;
  };
  const getElementById = (id: string): FakeEl | null => {
    if (!ids.has(id)) return null;
    if (!els.has(id)) els.set(id, makeEl(id));
    return els.get(id)!;
  };
  const [src] = scriptsOf(html);
  expect(src).toBeTruthy();
  // 末尾で共有の書き直しの処理を返させる (/device/setup と同じ呼び方 = opts 無しを試すため)
  const exported = new Function("document", "navigator", "fetch", "confirm", `${src!}\nreturn { rewriteConnectedDevice };`)(
    { getElementById, createElement: () => makeEl("") },
    { serial: opts.serial ?? { requestPort: opts.requestPort ?? (async () => null) } },
    (url: string, init: { body: string }) =>
      url === `${ISSUER}/device/setup/alarm-keys`
        ? (opts.keyList ?? (async () => ({ ok: true, status: 200, json: async () => ({ keys: [] }) })))()
        : (opts.fetch ?? (async () => ({ ok: false, status: 500, json: async () => ({}) })))(url, init),
    () => true,
  ) as { rewriteConnectedDevice: (dev: boolean, buttons: FakeEl[], labelOf?: () => string, opts?: unknown) => Promise<void> };
  const el = (id: string): FakeEl => getElementById(id)!;
  return { listeners, els, el, rewriteConnectedDevice: exported.rewriteConnectedDevice };
}

type SerialHandler = (ev: { target: unknown }) => void;
type FakeSerial = ReturnType<typeof fakeSerial>;
/** navigator.serial の偽物。requestPort は ports を順に返し、connect / disconnect の listener を手で鳴らせる。 */
function fakeSerial(ports: unknown[]) {
  const handlers = new Map<string, Set<SerialHandler>>();
  let asked = 0;
  return {
    requestPort: async () => {
      asked++;
      return ports.shift();
    },
    addEventListener: (type: string, fn: SerialHandler) => {
      if (!handlers.has(type)) handlers.set(type, new Set());
      handlers.get(type)!.add(fn);
    },
    removeEventListener: (type: string, fn: SerialHandler) => {
      handlers.get(type)?.delete(fn);
    },
    fire: (type: "connect" | "disconnect", target: unknown) => {
      for (const fn of [...(handlers.get(type) ?? [])]) fn({ target });
    },
    listening: () => (handlers.get("connect")?.size ?? 0) + (handlers.get("disconnect")?.size ?? 0),
    asked: () => asked,
  };
}

/**
 * AUTH PUBKEY / AUTH KEYGEN [FORCE] / PING に答える偽の機体 (WebSerial の port)。silent は PING に答えない
 * (焼いた直後で動いていない機体)。info は getInfo() の USB の vendor / product。
 */
function fakePort(
  initialPubkey: string | null,
  opts: { silent?: boolean; info?: { usbVendorId?: number; usbProductId?: number } } = {},
) {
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
  let opened = 0;
  let closed = 0;
  const port = {
    getInfo: () => opts.info ?? VEIN_USB,
    open: async () => {
      opened++;
    },
    close: async () => {
      closed++;
    },
    setSignals: async () => {},
    writable: {
      getWriter: () => ({
        write: async (data: Uint8Array) => {
          const cmd = new TextDecoder().decode(data).trim();
          commands.push(cmd);
          if (cmd === "PING") {
            if (!opts.silent) emit("PONG");
          } else if (cmd === "VEIN SECURITY") emit("VEIN SECURITY 1");
          else if (/^VEIN ENROLL \d+/.test(cmd)) {
            const id = cmd.split(" ")[2];
            emit("EVT VEIN PLACE 1 4");
            emit(`VEIN RECORD ${id} END 1234`);
          } else if (/^VEIN SYNC CLEAR \d+$/.test(cmd)) emit(`VEIN SYNC CLEARED ${cmd.split(" ")[3]}`);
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
  return { port, commands, opened: () => opened, closed: () => closed };
}

const VEIN_USB = { usbVendorId: 0x303a, usbProductId: 0x1001 };

describe("handleDeviceSetupC6Page — Station C6 (指静脈の無い ESP32-C6 の端末)", () => {
  const c6 = async (claims?: Record<string, unknown>) =>
    (await handleDeviceSetupC6Page(getReq("/device/setup/c6", await cookie(claims)), makeEnv())).text();

  it("ログインの戻り先は /device/setup/c6", async () => {
    const res = await handleDeviceSetupC6Page(getReq("/device/setup/c6"), makeEnv());
    expect(res.status).toBe(302);
    expect(decodeURIComponent(res.headers.get("Location") ?? "")).toContain(`${ISSUER}/device/setup/c6`);
  });

  it("C6 の書き込みのページを開き、運行者端末の鍵を付ける。指静脈の照合の手順は出さない", async () => {
    const html = await c6(DEV_GOOGLE);
    expect(html).toContain("<title>Station C6 のセットアップ</title>");
    expect(html).toContain('href="https://ippoan.github.io/alc-app-s3/station-c6.html" target="_blank"');
    expect(html).toContain('<input type="hidden" id="rewrite-kind" value="station-c6">');
    expect(html).toContain('"station-c6": { usage: "kiosk", label: "station-c6"');
    expect(html).toContain('KEY_ONLY_REWRITES["station-c6"].label');
    expect(html).toContain(KEY_REWRITE_SCRIPT);
    expect(html).toContain("3. 点呼の画面で確かめる");
    expect(html).not.toContain("vein-stats");
    expect(html).not.toContain("Vein Station を選んで");
    for (const script of scriptsOf(html)) expect(() => new Function(script)).not.toThrow();
  });

  const keyRow = (label: string, created_at: number, extra: Record<string, unknown> = {}) => ({
    fingerprint: `fp-${label}`,
    label,
    usage: "kiosk",
    created_at,
    dev_device: false,
    ...extra,
  });
  const labels = (el: (id: string) => FakeEl) =>
    el("alarm-keys-body").children.map((tr) => tr.children[0]!.textContent);

  it("登録済みの運行者端末の鍵を新しい順に出す (失効済みとほかの用途は出さない)", async () => {
    const keys = [
      keyRow("station-c6-a", 100),
      keyRow("<b>dev</b>", 300, { dev_device: true }),
      keyRow("gone", 400, { revoked_at: 500 }),
      keyRow("desk", 600, { usage: "tenko-manager" }),
    ];
    const { el } = loadScript(await c6(DEV_GOOGLE), {
      keyList: async () => ({ ok: true, status: 200, json: async () => ({ keys }) }),
    });
    await vi.waitFor(() => expect(el("alarm-keys-status").textContent).toBe("2 件"));
    expect(labels(el)).toEqual(["<b>dev</b> (開発用)", "station-c6-a"]);
    expect(el("alarm-keys-body").children[1]!.children[1]!.textContent).toBe("fp-station-c6-a");
    expect(el("alarm-keys").style.display).toBe("");
  });

  it("鍵を付けた後に一覧を読み直す (行は重ならない)", async () => {
    const keys: unknown[] = [];
    const { listeners, el } = loadScript(await c6(DEV_GOOGLE), {
      requestPort: async () => fakePort("old-key").port,
      keyList: async () => ({ ok: true, status: 200, json: async () => ({ keys }) }),
      fetch: async () => {
        keys.push(keyRow("station-c6", 100));
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    await vi.waitFor(() => expect(el("alarm-keys-status").textContent).toBe("登録済みの鍵はありません"));
    expect(el("alarm-keys").style.display).toBe("none");
    await listeners.get("rewrite-prod:click")!();
    await vi.waitFor(() => expect(el("alarm-keys-status").textContent).toBe("1 件"));
    expect(labels(el)).toEqual(["station-c6"]);
  });

  it("一覧を読めなくても、理由を出すだけで鍵は付けられる", async () => {
    const { el } = loadScript(await c6(DEV_GOOGLE), { keyList: async () => ({ ok: false, status: 403 }) });
    await vi.waitFor(() =>
      expect(el("alarm-keys-status").textContent).toBe("鍵の一覧を読み込めませんでした: HTTP 403"),
    );
    expect(el("rewrite-prod").disabled).toBe(false);
  });

  it("開発者の Google ログインでなければ、鍵の手順から先を出さない", async () => {
    const html = await c6({ idp: "google" });
    expect(html).toContain("鍵を付けられるのは、開発者のアカウントで Google からログインしたときだけです");
    expect(html).not.toContain('id="rewrite-prod"');
    expect(scriptsOf(html)).toEqual([]);
  });
});
