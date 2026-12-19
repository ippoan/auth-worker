import { describe, it, expect } from "vitest";
import { handleDeviceSetupPage } from "../../src/handlers/device-setup";
import { createMockKV } from "../helpers/mock-env";
import { signTestJwt } from "../helpers/test-jwt";
import type { Env } from "../../src/index";

// /device/setup の署名鍵の表の「名前を変える」(POST /device/setup/alarm-key/rename を呼ぶ。Refs ippoan/auth-worker#776)
const SECRET = "device-setup-rename-test-secret";
const ENV = "staging";

async function pageHtml(): Promise<string> {
  const token = await signTestJwt({ tenant_id: "t1", email: "op@example.com", role: "admin", env: ENV }, SECRET);
  const res = await handleDeviceSetupPage(
    new Request("https://auth.ippoan.org/device/setup", { headers: { Cookie: `logi_auth_token=${token}` } }),
    { AUTH_CONFIG: createMockKV(), JWT_SECRET: SECRET, WORKER_ENV: ENV } as unknown as Env,
  );
  return res.text();
}

/** script から `function name(` で始まる関数を 1 つ取り出す (次の行頭の `}` まで)。 */
function extract(html: string, name: string): string {
  const start = html.indexOf(`function ${name}(`);
  expect(start, name).toBeGreaterThan(-1);
  return html.slice(start, html.indexOf("\n}\n", start) + 2);
}

type Handler = (ev?: unknown) => unknown;
class El {
  childNodes: El[] = [];
  listeners = new Map<string, Handler>();
  value = "";
  textContent = "";
  className = "";
  type = "";
  disabled = false;
  maxLength = -1;
  style: Record<string, string> = {};
  constructor(public tag: string) {}
  append(...c: El[]) {
    this.childNodes.push(...c);
  }
  replaceChildren(...c: El[]) {
    this.childNodes = [...c];
  }
  addEventListener(type: string, fn: Handler) {
    this.listeners.set(type, fn);
  }
  focus() {}
  find(pred: (e: El) => boolean): El | undefined {
    for (const c of this.childNodes) {
      if (pred(c)) return c;
      const d = c.find(pred);
      if (d) return d;
    }
    return undefined;
  }
}

/** startAlarmKeyRename を偽の DOM と fetch で動かす。 */
function harness(html: string, responses: Array<{ status: number; body?: Record<string, unknown> }>) {
  const sent: Array<{ url: string; body: unknown }> = [];
  let reloads = 0;
  const api = new Function(
    "document",
    "fetch",
    "ISSUER",
    "loadAlarmKeys",
    `let alarmKeyRenaming = null;
${extract(html, "alarmKeyRenameErrorText")}
${extract(html, "startAlarmKeyRename")}
return { startAlarmKeyRename, current: () => alarmKeyRenaming };`,
  )(
    { createElement: (tag: string) => new El(tag) },
    async (url: string, init: { body: string }) => {
      sent.push({ url, body: JSON.parse(init.body) });
      const r = responses.shift()!;
      return { ok: r.status < 300, status: r.status, json: async () => r.body ?? {} };
    },
    "https://issuer.example",
    () => {
      reloads++;
    },
  ) as { startAlarmKeyRename: (k: unknown, td: El) => void; current: () => unknown };
  const row = (label: string) => {
    const td = new El("td");
    const name = new El("#text");
    name.textContent = label;
    td.append(name);
    return td;
  };
  const parts = (td: El) => ({
    input: td.find((e) => e.tag === "input")!,
    save: td.find((e) => e.textContent === "保存")!,
    cancel: td.find((e) => e.textContent === "やめる")!,
    form: td.find((e) => e.tag === "form")!,
    error: td.find((e) => e.className === "ng")!,
  });
  return { api, sent, reloads: () => reloads, row, parts };
}

const submit = (form: El) => form.listeners.get("submit")!({ preventDefault: () => {} });

describe("/device/setup の署名鍵の表: 名前を変える", () => {
  it("失効していない行にだけボタンを出し (失効ボタンと同じ条件)、rename の口を呼ぶ", async () => {
    const html = await pageHtml();
    const load = extract(html, "loadAlarmKeys");
    expect(load).toContain('renameBtn.textContent = "名前を変える";');
    expect(load).toContain("if (!k.revoked_at) {\n        const renameBtn");
    expect(load).toContain("startAlarmKeyRename(k, labelTd)");
    // 表を描き直したら編集中の行は無くなる
    expect(load).toContain("alarmKeyRenaming = null;");
    expect(extract(html, "startAlarmKeyRename")).toContain('fetch(ISSUER + "/device/setup/alarm-key/rename"');
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1] ?? "");
    for (const src of scripts) expect(() => new Function(src)).not.toThrow();
  });

  it("今の名前が入った入力欄 (64 文字まで) と「保存」「やめる」。保存すると前後の空白を落として送り、一覧を引き直す", async () => {
    const h = harness(await pageHtml(), [{ status: 200, body: { ok: true } }]);
    const td = h.row("vein-station");
    h.api.startAlarmKeyRename({ fingerprint: "fp1", label: "vein-station" }, td);
    const p = h.parts(td);
    expect(p.input.value).toBe("vein-station");
    expect(p.input.maxLength).toBe(64);
    p.input.value = " vein-station-北九州 ";
    await submit(p.form);
    expect(h.sent).toEqual([
      { url: "https://issuer.example/device/setup/alarm-key/rename", body: { fingerprint: "fp1", label: "vein-station-北九州" } },
    ]);
    expect(h.reloads()).toBe(1);
    expect(h.api.current()).toBeNull();
  });

  it("空の名前は送らず、保存を押せない", async () => {
    const h = harness(await pageHtml(), []);
    const td = h.row("a");
    h.api.startAlarmKeyRename({ fingerprint: "fp1", label: "a" }, td);
    const p = h.parts(td);
    p.input.value = "  ";
    p.input.listeners.get("input")!();
    expect(p.save.disabled).toBe(true);
    await submit(p.form);
    expect(h.sent).toEqual([]);
  });

  it("「やめる」で元の表示に戻る。一度に 1 行だけ (別の行を始めると前の行は元に戻る)", async () => {
    const h = harness(await pageHtml(), []);
    const td1 = h.row("a");
    const td2 = h.row("b");
    h.api.startAlarmKeyRename({ fingerprint: "fp1", label: "a" }, td1);
    h.api.startAlarmKeyRename({ fingerprint: "fp2", label: "b" }, td2);
    expect(td1.childNodes.map((c) => c.textContent)).toEqual(["a"]);
    expect(h.parts(td2).input.value).toBe("b");
    h.parts(td2).cancel.listeners.get("click")!();
    expect(td2.childNodes.map((c) => c.textContent)).toEqual(["b"]);
    expect(h.api.current()).toBeNull();
  });

  for (const [status, error, text] of [
    [409, "duplicate_label", "同じ名前の端末があります"],
    [409, "revoked", "失効した端末は変えられません"],
    [403, "dev_token_write_forbidden", "確認用のログインでは名前を変えられません"],
    [404, "not_found", "名前を変えられませんでした"],
    [500, undefined, "名前を変えられませんでした"],
  ] as const) {
    it(`${status} ${error ?? "(error なし)"} → 行の下に「${text}」、一覧は引き直さず編集を続けられる`, async () => {
      const h = harness(await pageHtml(), [{ status, body: error ? { error } : {} }]);
      const td = h.row("a");
      h.api.startAlarmKeyRename({ fingerprint: "fp1", label: "a" }, td);
      const p = h.parts(td);
      p.input.value = "b";
      await submit(p.form);
      expect(p.error.textContent).toBe(text);
      expect(h.reloads()).toBe(0);
      expect(p.save.disabled).toBe(false);
      expect(p.cancel.disabled).toBe(false);
    });
  }
});
