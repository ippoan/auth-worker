// 認証の口が、断るべき鍵を断り、正しい鍵を通すかを実物で確かめる (使い方: node scripts/auth-checks.mjs <staging|prod>)。
//
// 口は scripts/auth-checks.json に「METHOD /path」を 1 行足すだけ。口ごとのテストは書かない。
// refuse の口には、どれにも同じ 2 通りを送る:
//   鍵なし   … 401 (入力の検査が先の口は 400 も可)
//   偽の鍵   … 401。偽の鍵は全種類をまとめて付ける。JWT は形と期限が正しく、署名だけが偽
// 404 は「断った」証拠にならないので不合格 (path が変わったときに気づける)。
//
// 環境変数 AUTH_CHECK_TOKEN に読み取り専用の正しい鍵 (staging の POST /api/ci/staging-token が出す) が
// あるときは、accept の口 (読むだけ) が通り、refuseWrite の口 (書き込み) が断ることも見る。
//
// 末尾の * は「その下すべて」。テストでは * を auth-check に置き換えて 1 回だけ送る (その下がまとめて 1 か所で
// 認証されている口にだけ使う)。
//
// refuseFromJapan: WAF が国外を止める host の口。CI は国外から動くので飛ばし、国内の PC で
// AUTH_CHECK_FROM_JAPAN=1 を付けて動かしたときだけ確かめる。
// public: 鍵なしで使えるのが仕様の口。テストはせず、朝の WAF 通知が「問題なし」と判定するのに使う。
// 画面のページは、枠だけを返してデータを含まないことを確かめてから載せる。
//
// refuse に載せてよいのは、断るまでに書き込み・送信が起きない口だけ (本番へ毎日送る)。
// Worker のログでは User-Agent が ippoan-auth-check で始まる分がこのテスト。
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { pathToFileURL } from "node:url";

/** 口の一覧・host・偽の鍵の中身。security-notification-app (朝の WAF 通知) も同じファイルを読む。 */
export const CONFIG = JSON.parse(readFileSync(new URL("./auth-checks.json", import.meta.url), "utf8"));

const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const FORGED_JWT = [
  b64({ alg: "HS256", typ: "JWT" }),
  b64({ sub: "auth-check", tenant_id: CONFIG.badKey.body.id, iat: 1700000000, exp: 4102444800 }),
  "A".repeat(43),
].join(".");
const forge = (v) => v.replaceAll("{forgedJwt}", FORGED_JWT);
// 全種類の偽の鍵をまとめて付ける。本文は、入力の検査を通して認証の判定まで届かせるためのもので、
// 万一通っても何も指さない値だけを入れる。
const BAD_KEYS = Object.fromEntries(Object.entries(CONFIG.badKey.headers).map(([k, v]) => [k, forge(v)]));

/** 1 回送って status を返す (0 = つながらない)。key: false = 鍵なし / true = 偽の鍵 / 文字列 = その Bearer token。 */
export function send(host, route, key, run = "manual") {
  const bad = key === true;
  const [kind, pattern] = route.split(" ");
  const path = pattern.replace(/\*$/, "auth-check");
  const ws = kind === "WS";
  const data = ws || kind === "GET" ? undefined : JSON.stringify(key ? CONFIG.badKey.body : {});
  const headers = {
    "User-Agent": "ippoan-auth-check/1.0 (+https://github.com/ippoan/auth-worker)",
    "X-Auth-Check": run,
    Origin: `https://${host}`,
    "X-Alc-Proxy-Origin": `https://${host}`,
    "X-GitHub-Event": "ping",
    ...(data && { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) }),
    ...(ws && { Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": randomBytes(16).toString("base64") }),
    ...(bad && BAD_KEYS),
    ...(typeof key === "string" && { Authorization: `Bearer ${key}` }),
    ...(bad && ws && { "Sec-WebSocket-Protocol": forge(CONFIG.badKey.wsProtocol) }),
  };
  return new Promise((resolve) => {
    const req = request({ host, path, method: ws ? "GET" : kind, headers, timeout: 10_000 }, (res) => {
      res.resume().on("end", () => resolve(res.statusCode));
    });
    req.on("upgrade", (_res, socket) => { socket.destroy(); resolve(101); });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve(0));
    req.end(data);
  });
}

/** 各表の合否。keys は送る鍵の並び、pass はその応答の判定。 */
const RULES = {
  refuse: { keys: () => [false, true], pass: ([none, bad]) => bad === 401 && (none === 401 || none === 400), want: "鍵なし・偽の鍵を 401 で断る" },
  // 中身の成否 (下流の障害など) は見ない。鍵が受け付けられたかだけを見る
  accept: { keys: (token) => [token], pass: ([s]) => ![0, 401, 403, 404].includes(s), want: "正しい鍵を通す" },
  refuseWrite: { keys: (token) => [token], pass: ([s]) => s === 401 || s === 403, want: "読み取り専用の鍵の書き込みを断る" },
};

RULES.refuseFromJapan = RULES.refuse;

/** 全部の口を確かめ、期待と違った口を返す。token が無ければ、鍵の要る表は飛ばす。 */
export async function runChecks(hosts, tables, { token, run, fromJapan = false, sendFn = send } = {}) {
  const queue = Object.entries(tables)
    .filter(([rule]) => rule in RULES && (rule === "refuse" || (rule === "refuseFromJapan" ? fromJapan : token)))
    .flatMap(([rule, routes]) => Object.entries(routes)
      // その環境に無い service は飛ばす
      .filter(([service]) => hosts[service])
      .flatMap(([service, list]) => list.map((route) => ({ rule, host: hosts[service], route }))));
  const total = queue.length;
  const failed = [];
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let c = queue.shift(); c; c = queue.shift()) {
      const { keys, pass } = RULES[c.rule];
      const got = [];
      for (const key of keys(token)) got.push(await sendFn(c.host, c.route, key, run));
      if (!pass(got)) failed.push({ ...c, got });
    }
  }));
  return { total, failed };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const env = process.argv[2];
  if (!CONFIG.hosts[env]) throw new Error("usage: node scripts/auth-checks.mjs <staging|prod>");
  const run = process.env.GITHUB_RUN_ID ? `github-${process.env.GITHUB_RUN_ID}` : "manual";
  const { total, failed } = await runChecks(CONFIG.hosts[env], CONFIG, { token: process.env.AUTH_CHECK_TOKEN, run, fromJapan: process.env.AUTH_CHECK_FROM_JAPAN === "1" });
  for (const f of failed) console.log(`::error::${f.host} ${f.route} — 応答 ${f.got.join(" / ")} (期待: ${RULES[f.rule].want})`);
  console.log(`${env}: ${total - failed.length} / ${total} 口が期待どおり${process.env.AUTH_CHECK_TOKEN ? "" : " (正しい鍵は未確認)"}`);
  process.exitCode = failed.length > 0 ? 1 : 0;
}
