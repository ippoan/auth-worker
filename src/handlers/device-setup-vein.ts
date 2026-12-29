/**
 * GET /device/setup/vein・/device/setup/c6 — Vein Station (指静脈の端末) と Station C6 (指静脈の無い ESP32-C6 の端末) を
 * 運行者端末として用意する 1 本道のページ (Refs ippoan/auth-worker#776)。違いは {@link GUIDES} だけ。
 *
 *   1. ファームを焼く — インストーラー (alc-app-s3 の Pages の vein.html / station-c6.html) を新しいタブで開く
 *   2. 運行者端末の鍵 — /device/setup の「接続中の機体を書き直す」の Vein Station と同じ処理
 *      (KEY_ONLY_REWRITES["vein-station"] = 用途 kiosk・ラベル vein-station)。鍵は session の
 *      テナントに登録されるので、テナントとログイン中のメールアドレスをこの手順の上に出す。
 *      そのテナントの有効な運行者端末の鍵も一覧で出す (見るだけ。名前の変更と失効は /device/setup)
 *   3. 確かめる — C6 は点呼の画面での確かめ方の案内だけ。Vein は指静脈の照合の数値の「つなぐ」→ 試し用の登録 → 「1:N で照合」→「この ID を消す」→「切る」
 *   4. 完了 — キオスクの点呼の画面を再読み込みする案内
 *
 * 2 と 3 の script は /device/setup と共有 (device-setup-scripts.ts)。鍵の手順は開発用 / 本番を
 * 明示する (dev_device) ので、サーバ側で開発者の Google session だけが通る (explicitDevDevice)。
 * 画面も同じ判定 (isDeveloperGoogleSession) で、通らない人には鍵の手順から先を出さない。
 */

import type { Env } from "../index";
import { escapeHtml } from "../lib/html";
import { isDeveloperGoogleSession } from "../lib/developer";
import { PAGES_BASE, issuerOf, pageSession, type OperatorSession } from "./device-setup";
import {
  KEY_REWRITE_SCRIPT,
  SERIAL_KNOWN_SCRIPT,
  VEIN_STATS_SCRIPT,
  veinStatsHtml,
} from "./device-setup-scripts";

/** 機種ごとの違い */
interface Guide {
  path: string;
  name: string;
  /** 名前の後ろの説明 */
  about: string;
  /** alc-app-s3 の Pages の書き込みのページ */
  installer: string;
  /** 書き込みの手順の補足 */
  installNote: string;
  /** `KEY_ONLY_REWRITES` の key (用途とラベルの初期値) */
  rewriteKind: string;
  labelPlaceholder: string;
  /** 手順 3 の中身 */
  check: string;
  /** 手順 3 で指静脈の照合の数値 (`VEIN_STATS_SCRIPT`) を使う */
  veinStats: boolean;
}

const GUIDES = {
  vein: {
    path: "/device/setup/vein",
    name: "Vein Station",
    about: "指静脈の端末",
    installer: "vein.html",
    installNote: "開いたタブで Vein Station のファームを選んで書き込みます。",
    rewriteKind: "vein-station",
    labelPlaceholder: "vein-station-北九州",
    check: `<h2>3. 照合で確かめる</h2>
<p class="muted">テスト用に自分の指を登録して、1:N で照合して通るか確かめます。USB でつないだまま「つなぐ」を押して機体を選び、
空いている ID (例: 50) に「この ID に登録」で指を登録します (置き直しの合図ごとに置き直す)。続けて「1:N で照合」で
同じ指を置き、結果が「静脈」か「指紋互換」なら通っています。終わったら「この ID を消す」→「切る」の順に押します。
<b>点呼の画面のタブが Vein をつかんでいる間はつなげません</b> — そのタブを閉じてから押してください。</p>
<p><b>試しに登録した指は、拠点へ送る前に「この ID を消す」で消してください。</b></p>
${veinStatsHtml(false)}`,
    veinStats: true,
  },
  c6: {
    path: "/device/setup/c6",
    name: "Station C6",
    about: "ESP32-C6 の端末。NFC・アルコールチェッカー・血圧計・体温計・カメラ。指静脈なし",
    installer: "station-c6.html",
    installNote: "開いたタブの「Install」で書き込みます。血圧計を使うなら、続けて同じページの「血圧計をつなぐ」も済ませます。",
    rewriteKind: "station-c6",
    labelPlaceholder: "station-c6-北九州",
    check: `<h2>3. 点呼の画面で確かめる</h2>
<p class="muted">点呼の画面を開いて (開いていたら再読み込みして)、画面のどこかを 1 回押してから、順に確かめます。</p>
<ul>
<li>免許証か社員証をかざす → PC から「ピピッ」と鳴る (この機体には音の部品が無いので、画面が鳴らします)</li>
<li>アルコールチェッカーで測る → 値が出る</li>
<li>体温計・血圧計で測る → 値が出る</li>
<li>カメラは <b>CAMERA</b> 側の USB の口へ。PC へつなぐのは <b>PC</b> 側の口です</li>
</ul>`,
    veinStats: false,
  },
} as const satisfies Record<string, Guide>;

/** GET /device/setup/vein (要ログイン。ログインしていないときの扱いは /device/setup と同じ)。 */
export function handleDeviceSetupVeinPage(request: Request, env: Env): Promise<Response> {
  return handleGuidePage(request, env, GUIDES.vein);
}

/** GET /device/setup/c6 (同上)。 */
export function handleDeviceSetupC6Page(request: Request, env: Env): Promise<Response> {
  return handleGuidePage(request, env, GUIDES.c6);
}

async function handleGuidePage(request: Request, env: Env, guide: Guide): Promise<Response> {
  const session = await pageSession(request, env, guide.path);
  if (session instanceof Response) return session;
  return new Response(guidePage(issuerOf(env), session, guide), {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

function guidePage(issuer: string, session: OperatorSession, guide: Guide): string {
  const canWriteKey = isDeveloperGoogleSession(session);
  const installerUrl = `${PAGES_BASE}/${guide.installer}`;
  const keyStep = canWriteKey
    ? `<p class="muted">ボタンを押すとブラウザが機体を選ぶ画面を出すので、USB でつないだ ${guide.name} を選んでください。機体が答えないときは
USB の挿し直しを案内し、挿し直されたら自動でやり直します。機体の中で
署名鍵を作り直し、用途「運行者端末」・下のラベルで上のテナントに登録します。この機体の前の鍵があれば、
それだけが失効します (ほかの機体の鍵はそのまま)。拠点へ送る機体は「本番」を押してください。</p>
<h3>登録済みの運行者端末の鍵</h3>
<p id="alarm-keys-status" class="muted">読み込み中...</p>
<table id="alarm-keys" style="display:none">
<thead><tr><th>ラベル</th><th>fingerprint</th><th>登録日</th></tr></thead>
<tbody id="alarm-keys-body"></tbody>
</table>
<p class="muted">失効済みの鍵は出しません。名前の変更と失効は <a href="${escapeHtml(issuer)}/device/setup">デバイス登録</a> で行います。</p>
<input type="hidden" id="rewrite-kind" value="${guide.rewriteKind}">
<p><label for="key-label">鍵のラベル (1〜64 文字。拠点を入れると一覧で見分けられます)</label><br>
<input id="key-label" maxlength="64" placeholder="${guide.labelPlaceholder}" style="font-size:1rem;padding:.4rem .6rem;border:1px solid #ccc;border-radius:.4rem;width:16rem"></p>
<p id="key-label-note" class="ng"></p>
<p><button id="rewrite-prod" type="button" style="background:#1a56db">本番の運行者端末として鍵を付ける</button>
<button id="rewrite-dev" type="button" style="background:#b45309">開発用として鍵を付ける</button></p>
<p id="result"></p>
<p><button id="replug-cancel" type="button" hidden style="background:#6b7280">やめる</button></p>
<p><a href="#step3">鍵を付けたら次へ ↓</a></p>`
    : `<p class="ng">鍵を付けられるのは、開発者のアカウントで Google からログインしたときだけです。</p>
<p class="muted">この手順から先は進めません。開発者に頼むか、開発者のアカウントで Google からログインし直してください。</p>`;
  const laterSteps = canWriteKey
    ? `<section id="step3">
${guide.check}
</section>
<section id="step4">
<h2>4. 完了</h2>
<p>キオスクにつなぎ、点呼の画面を再読み込みしてください。</p>
</section>`
    : "";
  return `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${guide.name} のセットアップ</title>
<style>
body{font-family:system-ui,sans-serif;max-width:36rem;margin:2.5rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.3rem}
h2{font-size:1.05rem;margin-top:2rem}
h3{font-size:.95rem;margin:1.2rem 0 .4rem}
section{border-top:1px solid #e2e5e9;margin-top:1.5rem}
button{font-size:1rem;padding:.6rem 1.2rem;border-radius:.4rem;border:0;cursor:pointer;background:#1a7f37;color:#fff}
button:disabled{background:#9ca3af;cursor:default}
a.button{display:inline-block;font-size:1rem;padding:.6rem 1.2rem;border-radius:.4rem;background:#1a7f37;color:#fff;text-decoration:none}
label{color:#444;font-size:.9rem}
pre{background:#f6f8fa;border:1px solid #e2e5e9;border-radius:.4rem;padding:.8rem;font-size:.82rem;
    height:8rem;overflow-y:auto;white-space:pre-wrap}
.muted{color:#666;font-size:.85rem}
.ok{color:#1a7f37;font-weight:600}.ng{color:#b91c1c;font-weight:600}
.replug{display:block;background:#fef3c7;border:2px solid #d97706;border-radius:.4rem;padding:.6rem .8rem;color:#92400e;font-weight:700}
.tenant{background:#fef3c7;border:1px solid #f59e0b;border-radius:.4rem;padding:.6rem .8rem}
table{border-collapse:collapse;width:100%;font-size:.85rem}
th,td{border:1px solid #e2e5e9;padding:.35rem .6rem;text-align:left}
th{background:#f6f8fa;color:#444;font-weight:600}
</style></head>
<body>
<h1>${guide.name} のセットアップ</h1>
<p class="muted">${guide.name} (${guide.about}) を運行者端末として用意します。上から順に進めてください。
Chrome / Edge のみ (WebSerial)。機体は USB でこの PC につないでおきます。
ほかの機種や、登録済みの機体の一覧は <a href="${escapeHtml(issuer)}/device/setup">デバイス登録</a> へ。</p>
<section id="step1">
<h2>1. ファームを焼く</h2>
<p><a class="button" href="${escapeHtml(installerUrl)}" target="_blank" rel="noopener">インストーラーを開く (新しいタブ)</a></p>
<p class="muted">${guide.installNote}書き込みが済んだらそのタブを閉じ、このページへ戻ってください。</p>
<p><b>書き込みが済んだら、USB を抜いて挿し直してから手順 2 へ</b> (焼いた直後の機体は、電源を入れ直すまで動かないことがあります)。</p>
<p><a href="#step2">焼けたら次へ ↓</a></p>
</section>
<section id="step2">
<h2>2. 運行者端末の鍵を付ける</h2>
<p class="tenant">このテナントに登録されます: <b id="tenant-id">${escapeHtml(session.tenantId)}</b><br>
ログイン中: <b id="operator-email">${escapeHtml(session.email)}</b><br>
<span class="muted">送り先の拠点のテナントでないときは、ログインし直してから押してください。</span></p>
${keyStep}
</section>
${laterSteps}
${canWriteKey ? keyScript(issuer, guide) : ""}<p class="muted">${escapeHtml(issuer)}</p>
</body></html>`;
}

/** 鍵を付ける手順と確かめる手順の script (どちらも /device/setup と共有の処理を呼ぶ)。 */
function keyScript(issuer: string, guide: Guide): string {
  return `<pre id="log"></pre>
<script>
"use strict";
const ISSUER = ${JSON.stringify(issuer)};
const resultEl = document.getElementById("result");
const logEl = document.getElementById("log");
function log(line) {
  logEl.textContent += line + "\\n";
  logEl.scrollTop = logEl.scrollHeight;
}
// このページは署名鍵だけを書き (端末の鍵を書く機種は無い)、端末の一覧も無い
const PAIRABLE_KINDS = [];
// 登録済みの運行者端末の鍵 (有効なものだけ) を新しい順に出す。鍵を付けた後は共有の処理がもう一度呼ぶ。
// 続けて呼ばれても行が重ならないよう、行を作り終えてからまとめて差し替える
async function loadAlarmKeys() {
  const statusEl = document.getElementById("alarm-keys-status");
  const table = document.getElementById("alarm-keys");
  try {
    const res = await fetch(ISSUER + "/device/setup/alarm-keys", { credentials: "include" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const keys = ((await res.json()).keys || [])
      .filter((k) => k.usage === "kiosk" && !k.revoked_at)
      .sort((a, b) => b.created_at - a.created_at);
    const rows = keys.map((k) => {
      const tr = document.createElement("tr");
      for (const text of [
        k.label + (k.dev_device ? " (開発用)" : ""),
        k.fingerprint,
        new Date(k.created_at * 1000).toLocaleString(),
      ]) {
        const td = document.createElement("td");
        td.textContent = text;
        tr.appendChild(td);
      }
      return tr;
    });
    document.getElementById("alarm-keys-body").replaceChildren(...rows);
    table.style.display = rows.length ? "" : "none";
    statusEl.textContent = rows.length ? rows.length + " 件" : "登録済みの鍵はありません";
  } catch (e) {
    statusEl.textContent = "鍵の一覧を読み込めませんでした: " + (e && e.message ? e.message : e);
  }
}
function loadDevices() {}
${SERIAL_KNOWN_SCRIPT}
${guide.veinStats ? VEIN_STATS_SCRIPT : ""}
${KEY_REWRITE_SCRIPT}
const rewriteDevBtn = document.getElementById("rewrite-dev");
const rewriteProdBtn = document.getElementById("rewrite-prod");
// 鍵のラベル: 初期値は KEY_ONLY_REWRITES のもの。サーバ (alarm-key.ts の isValidLabel) と同じ 1〜64 文字
// (前後の空白は落とす) で、範囲外のあいだはボタンを押せない
const keyLabelInput = document.getElementById("key-label");
const keyLabelNote = document.getElementById("key-label-note");
keyLabelInput.value = KEY_ONLY_REWRITES["${guide.rewriteKind}"].label;
function keyLabel() {
  const label = keyLabelInput.value.trim();
  if (label.length < 1 || label.length > 64) throw new Error("鍵のラベルは 1〜64 文字で入れてください");
  return label;
}
function syncKeyLabel() {
  let note = "";
  try { keyLabel(); } catch (e) { note = e.message; }
  keyLabelNote.textContent = note;
  rewriteDevBtn.disabled = rewriteProdBtn.disabled = note !== "";
}
keyLabelInput.addEventListener("input", syncKeyLabel);
// 機体が PING に答えないときは USB の挿し直しを見届けて 1 回やり直す (待つ間は #replug-cancel で打ち切れる)
const WATCH_REPLUG = { watchReplug: true };
syncKeyLabel();
loadAlarmKeys();
rewriteDevBtn.addEventListener("click", () => rewriteConnectedDevice(true, [rewriteDevBtn, rewriteProdBtn], keyLabel, WATCH_REPLUG).then(syncKeyLabel));
rewriteProdBtn.addEventListener("click", () => rewriteConnectedDevice(false, [rewriteDevBtn, rewriteProdBtn], keyLabel, WATCH_REPLUG).then(syncKeyLabel));
</script>`;
}
