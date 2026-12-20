import { describe, it, expect, vi } from "vitest";
import { LOGIN_SOURCE_LABELS, renderAdminNotifyPage } from "../../src/lib/admin-notify-html";

describe("renderAdminNotifyPage", () => {
  it("returns an HTML string", () => {
    const html = renderAdminNotifyPage();
    expect(html.startsWith("<!DOCTYPE html>")).toBe(true);
  });

  it("contains page title", () => {
    expect(renderAdminNotifyPage()).toContain("通知管理");
  });

  it("backend の origin を埋め込まない (W9 で rust 直叩きの口を撤去)", () => {
    const html = renderAdminNotifyPage();
    expect(html).not.toContain("ALC_API");
  });

  it("contains 4 tabs (LINE WORKS / Recipients / Groups / ログイン状況)", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("LINE WORKS から追加");
    expect(html).toContain("受信者一覧");
    expect(html).toContain("グループ管理");
    expect(html).toContain("ログイン状況");
  });

  it("#474: 共通門番 (cookie → sessionStorage) を使い、無ければ /login へ飛ばす", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("__adminAuth.requireToken('/admin/notify/callback')");
    // 門番は cookie を先に見る (fragment 無し cookie 配送でループしないこと)
    expect(html).toContain("document.cookie");
    expect(html).toContain("logi_auth_token");
    // sessionStorage は後方互換として残す
    expect(html).toContain("sessionStorage.getItem('auth_token')");
  });

  it("calls the expected rust-alc-api endpoints", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("/notify/lineworks/users");
    expect(html).toContain("/notify/recipients");
    expect(html).toContain("/notify/recipients/bulk");
    expect(html).toContain("/notify/groups");
    expect(html).toContain("/notify/test-distribute");
  });

  it("renders a per-recipient テスト送信 button with rec-test class", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("rec-test");
    expect(html).toContain("テスト送信");
  });

  it("sends a fixed message template including [テスト通知] prefix", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("[テスト通知]");
    expect(html).toContain("recipient_ids: [id]");
  });

  it("routes fetch through same-origin /admin/notify/api forward proxy (#434, rust 直叩きを廃止)", () => {
    const html = renderAdminNotifyPage();
    // #434: rust 直叩き (ALC_API + '/api') は tenant header 不在で 401 になるため、
    // 同一オリジンの forward proxy 経由 (auth-worker が JWT 検証 + X-Tenant-ID 注入) に変更。
    expect(html).toContain("'/admin/notify/api' + path");
    expect(html).not.toContain("ALC_API + '/api' + path");
  });

  it("shows directory.read scope guidance when LINE WORKS returns 403", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("directory.read");
  });

  it("#540: ログイン状況タブが login-activity endpoint を N 日しきい値付きで叩く", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("/notify/lineworks/login-activity?days=");
    expect(html).toContain('id="la-days"');
    expect(html).toContain('value="3"');
  });

  it("#540: audit.read scope 不足時の 403 ガイダンスを表示する", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("audit.read");
  });

  it("#540: 根拠の絞り込み select の option value は rust の last_login_source リテラル + none", () => {
    const html = renderAdminNotifyPage();
    const select = html.match(/<select id="la-source">([\s\S]*?)<\/select>/);
    expect(select).not.toBeNull();
    const options = [...(select?.[1] ?? "").matchAll(/<option value="([^"]*)">([^<]*)<\/option>/g)].map(
      (m) => [m[1], m[2]],
    );
    // "auth" / "message" / "board" は rust-alc-api lineworks_login_activity.rs の
    // activity_source が返すリテラル。"" = すべて、"none" = last_login_at が無い行。
    expect(options).toEqual([
      ["", "すべて"],
      ["auth", "ログイン"],
      ["message", "メッセージ送信"],
      ["board", "掲示板既読"],
      ["none", "記録なし"],
    ]);
  });

  it("#540: 根拠列のラベル表が script に同じ値で埋まり、表に無い値は「—」でセルは esc() を通す", () => {
    expect(LOGIN_SOURCE_LABELS).toEqual({
      auth: "ログイン",
      message: "メッセージ送信",
      board: "掲示板既読",
    });
    const html = renderAdminNotifyPage();
    const embedded = html.match(/var LA_SOURCE_LABELS = (\{.*?\});/);
    expect(embedded).not.toBeNull();
    expect(JSON.parse(embedded?.[1] ?? "null") as Record<string, string>).toEqual(LOGIN_SOURCE_LABELS);
    expect(html).toContain("hasOwnProperty.call(LA_SOURCE_LABELS, source) ? LA_SOURCE_LABELS[source] : '—'");
    expect(html).toContain("esc(laSourceLabel(r.last_login_source))");
    expect(html).not.toMatch(/'\s*\+\s*r\.last_login_source\s*\+/);
  });

  it("#540: ログイン状況は 5 列 (最終活動 / 根拠) で、絞り込みの変更は再取得せず再描画だけ", () => {
    const html = renderAdminNotifyPage();
    expect(html).toContain("<th>名前</th><th>メール</th><th>最終活動</th><th>根拠</th><th>状態</th>");
    expect(html).toContain("getElementById('la-source').addEventListener('change', renderLoginActivity)");
  });
});

/** 「LINE WORKS から追加」の表を動かすのに要る分だけの偽の DOM。 */
interface FakeElement {
  id: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  innerHTML: string;
  dataset: Record<string, string>;
  addEventListener: (type: string, fn: (ev: { target: FakeElement }) => unknown) => void;
  fire: (type: string) => Promise<void>;
}

function fakeElement(id = ""): FakeElement {
  const listeners: Record<string, (ev: { target: FakeElement }) => unknown> = {};
  const el: FakeElement = {
    id,
    value: "",
    checked: false,
    disabled: false,
    innerHTML: "",
    dataset: {},
    addEventListener: (type, fn) => {
      listeners[type] = fn;
    },
    fire: async (type) => {
      await listeners[type]?.({ target: el });
    },
  };
  return el;
}

const LW_USERS = [
  { user_id: "u-new", user_name: "未登録の人", email: "new@example.com", already_registered: false },
  { user_id: "u-reg", user_name: "登録済みの人", email: "reg@example.com", already_registered: true },
];

/** 画面の script を実行し、描かれた行 (lw-body の HTML) から checkbox を組み立てる。 */
async function openLineworksTab() {
  const script = [...renderAdminNotifyPage().matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map((m) => m[1] ?? "")
    .find((s) => s.includes("loadLineworksUsers"));
  const elements = new Map<string, FakeElement>();
  const byId = (id: string): FakeElement => {
    const el = elements.get(id) ?? fakeElement(id);
    elements.set(id, el);
    return el;
  };
  let rows: FakeElement[] = [];
  const document = {
    getElementById: byId,
    querySelectorAll: (selector: string) => {
      if (selector === ".lw-row") return rows;
      if (selector === ".lw-row:checked") return rows.filter((r) => r.checked);
      return [];
    },
  };
  const posts: { path: string; body: unknown }[] = [];
  const fetchStub = async (path: string, opts: { method?: string; body?: string }) => {
    if (opts.method === "POST") {
      posts.push({ path, body: JSON.parse(opts.body ?? "null") as unknown });
      return Response.json({ created: 0, updated: 1, skipped: [] });
    }
    return Response.json(path.endsWith("/notify/lineworks/users") ? LW_USERS : []);
  };
  const window = { __adminAuth: { requireToken: () => "token" } };
  new Function("window", "document", "fetch", "setTimeout", script ?? "")(
    window,
    document,
    fetchStub,
    () => 0,
  );
  await vi.waitFor(() => expect(byId("lw-body").innerHTML).toContain("lw-row"));
  rows = [...byId("lw-body").innerHTML.matchAll(/<input type="checkbox" class="lw-row"([^>]*)>/g)].map((m) => {
    const attrs = m[1] ?? "";
    const el = fakeElement();
    el.disabled = /\bdisabled\b/.test(attrs);
    for (const [, key, value] of attrs.matchAll(/data-([a-z]+)="([^"]*)"/g)) el.dataset[key ?? ""] = value ?? "";
    return el;
  });
  const [unregistered, registered] = rows;
  if (!unregistered || !registered) throw new Error("行が 2 つ描かれていない");
  return { byId, posts, unregistered, registered };
}

describe("LINE WORKS から追加: 登録済みの人をグループへ入れる", () => {
  it("登録済みの人も選べて、グループを選ぶと group_ids 付きで recipients/bulk へ送る", async () => {
    const { byId, posts, registered } = await openLineworksTab();
    expect(registered.disabled).toBe(false);
    registered.checked = true;
    byId("lw-group").value = "g-1";
    await byId("lw-bulk").fire("click");
    expect(posts).toEqual([
      {
        path: "/admin/notify/api/notify/recipients/bulk",
        body: {
          recipients: [
            { name: "登録済みの人", provider: "lineworks", lineworks_user_id: "u-reg", email: "reg@example.com" },
          ],
          group_ids: ["g-1"],
        },
      },
    ]);
  });

  it("「全部選ぶ」は登録済みの人を選ばず、外すときは登録済みの人も外す", async () => {
    const { byId, unregistered, registered } = await openLineworksTab();
    const all = byId("lw-select-all");
    all.checked = true;
    await all.fire("change");
    expect([unregistered.checked, registered.checked]).toEqual([true, false]);
    registered.checked = true;
    all.checked = false;
    await all.fire("change");
    expect([unregistered.checked, registered.checked]).toEqual([false, false]);
  });

  it("登録済みの人を含みグループが「(なし)」なら送らずに知らせる", async () => {
    const { byId, posts, unregistered, registered } = await openLineworksTab();
    unregistered.checked = true;
    registered.checked = true;
    await byId("lw-bulk").fire("click");
    expect(posts).toEqual([]);
    expect(byId("alert").innerHTML).toContain("グループを選んでください");
  });

  it("未登録の人だけなら、グループが「(なし)」でも今までどおり送る", async () => {
    const { byId, posts, unregistered } = await openLineworksTab();
    unregistered.checked = true;
    await byId("lw-bulk").fire("click");
    expect(posts).toHaveLength(1);
    expect(posts[0]?.body).toMatchObject({ group_ids: [] });
  });

  it("表の上に、登録済みの人の入れ方を 1 行出す", () => {
    expect(renderAdminNotifyPage()).toContain(
      "登録済みの人は、グループを選んでチェックすると、そのグループに入ります。",
    );
  });
});
