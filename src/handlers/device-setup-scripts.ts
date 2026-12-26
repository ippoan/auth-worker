/**
 * /device/setup と /device/setup/vein (Vein Station のセットアップ、Refs ippoan/auth-worker#776) が
 * 共有するページの部品 (ブラウザで動く script と HTML)。2 ページで同じ処理を呼ぶため、ここ 1 か所に置く。
 *
 * script はページの `<script>` に `${...}` で埋め込む文字列 (\\ は 1 段エスケープ済み)。前提にする
 * ページ側の定義:
 * - `SERIAL_KNOWN_SCRIPT`: なし (`KNOWN` を定義する)
 * - `VEIN_STATS_SCRIPT`: `log(line)`、`veinStatsHtml()` の要素
 * - `KEY_REWRITE_SCRIPT`: `ISSUER`、`resultEl` (#result)、`KNOWN`、#rewrite-kind、`PAIRABLE_KINDS`、
 *   `loadAlarmKeys()`・`loadDevices()` (一覧の読み直し。一覧の無いページは何もしない関数)。端末の鍵も持つ機種
 *   (PAIRABLE_KINDS) を書き直すときだけ `kindSel`・`syncPrinterRow`・`syncSiteHubRow`・`run` (/device/setup にだけ在る)
 *   #replug-cancel (USB の挿し直しの待ちの「やめる」) と `.replug` の見た目は /device/setup/vein にだけ在る (無くても動く)
 */

/** 機体のシリアルの行のうち解釈するもの (`KNOWN`)。 */
export const SERIAL_KNOWN_SCRIPT = `// CoreS3 は ESP-IDF ログが混在するため既知プレフィックス行のみ解釈する。
// PRINTER は PRINTER STATUS / PRINTER ADDR コマンドの応答表示用 (印刷ブリッジ)
const KNOWN = /^(OK|ERR|AUTH|EVT|WS|STATUS|PONG|CFG|PRINTER)\\b/;`;

/** 試し用の登録の ID と撮る本数 (`veinStatsHtml` の 2 つの形で共有)。 */
const VEIN_ENROLL_INPUTS = `<label>ID <input id="vein-stats-enroll-id" value="50" size="3" inputmode="numeric"></label>
<label style="margin-left:.5rem">撮る本数 <select id="vein-stats-enroll-count" disabled>
  <option value="4">4 (既定)</option><option value="5">5</option><option value="6">6</option>
</select></label>`;

/**
 * 指静脈の照合の数値の操作欄と表 (Refs ippoan/alc-app-s3#352)。
 * full = true は /device/setup の全部 (1:1 照合・照合の厳しさ・試し用の登録)。full = false は /device/setup/vein の
 * 確かめる手順で、「つなぐ → 試し用の登録 → 1:N で照合 → この ID を消す → 切る」の順に並べる (Refs ippoan/auth-worker#776)。
 * 要素の id と script (`VEIN_STATS_SCRIPT`) はどちらも同じ。
 */
export function veinStatsHtml(full: boolean): string {
  const controls = full
    ? `<p><button id="vein-stats-connect">つなぐ</button>
<button id="vein-stats-identify" disabled>1:N で照合</button>
<label style="margin-left:.5rem">ID <input id="vein-stats-id" value="10" size="3" inputmode="numeric"></label>
<button id="vein-stats-verify" disabled>この ID と 1:1 で照合</button>
<label style="margin-left:.5rem">照合の厳しさ <select id="vein-stats-security" disabled>
  <option value="">(読むだけ)</option><option value="0">0 (緩い)</option><option value="1">1 (工場の既定)</option><option value="2">2 (厳しい)</option>
</select></label>
<button id="vein-stats-disconnect" disabled>切る</button></p>
<p>試し用の登録: ${VEIN_ENROLL_INPUTS}
<button id="vein-stats-enroll" disabled>この ID に登録</button>
<button id="vein-stats-clear" disabled>この ID を消す</button></p>
<p class="muted">この端末だけで撮った記録を、空いている ID (例: 50) に登録して 1:1 で照合すると、ほかの端末と混ぜた記録が
原因かを切り分けられます。この登録はサーバーに預けず、乗務員にも結び付きません。<b>試し終わったら「この ID を消す」</b>
(運用中の ID — 乗務員が登録済みの ID — を消すと、その人はこの端末で照合できなくなります。次の同期で戻ります)。
本数 5・6 は対応したファームが要ります (古いファームは ERR を返します)。</p>`
    : `<p><button id="vein-stats-connect">つなぐ</button></p>
<p>テスト用の登録: ${VEIN_ENROLL_INPUTS}
<button id="vein-stats-enroll" disabled>この ID に登録</button></p>
<p><button id="vein-stats-identify" disabled>1:N で照合</button>
<button id="vein-stats-clear" disabled>この ID を消す</button>
<button id="vein-stats-disconnect" disabled>切る</button></p>`;
  return `${controls}
<p id="vein-stats-status" class="muted"></p>
<table id="vein-stats" style="display:none">
<thead><tr><th>時刻</th><th>照合</th><th>結果</th><th>ID</th><th>静脈の点数</th><th>閾値 0/1/2</th><th>1 段目の候補</th><th>候補の値</th><th>ms</th></tr></thead>
<tbody id="vein-stats-body"></tbody>
</table>`;
}

/** 指静脈の照合の数値の script (`veinStatsHtml` の要素を使う。無い要素は飛ばす)。 */
export const VEIN_STATS_SCRIPT = `// 指静脈の照合の数値 (Refs ippoan/alc-app-s3#352)。Vein Station / Vein Base を USB でつなぎ、
// VEIN IDENTIFY (1:N) / VEIN VERIFY <id> (1:1) の応答と、その直前の VEIN MATCHLOG (モジュールの動作記録の塊) から
// 照合 1 回ごとの数値を表にする。行の形は alc-app-s3 の docs/console-protocol.md。つないだまま何回でも照合できる
const veinStats = {
  port: null, writer: null, reader: null, lines: [], pendingLog: null,
  btn: (id) => document.getElementById("vein-stats-" + id),
  // その id の要素が在るときだけ listener を付ける (/device/setup/vein は 1:1 照合と照合の厳しさが無い)
  on: (id, type, fn) => { const el = veinStats.btn(id); if (el) el.addEventListener(type, fn); },
};
function veinStatsStatus(text, err) {
  const el = veinStats.btn("status");
  el.textContent = text;
  el.style.color = err ? "#b91c1c" : "";
}
function veinStatsEnable(connected) {
  veinStats.btn("connect").disabled = connected;
  for (const id of ["identify", "verify", "security", "disconnect", "enroll-count", "enroll", "clear"]) {
    const el = veinStats.btn(id);
    if (el) el.disabled = !connected;
  }
}
async function veinStatsSend(cmd) {
  log(">> " + cmd);
  await veinStats.writer.write(new TextEncoder().encode(cmd + "\\n"));
}
// re に合う行を待つ (ERR で始まる行は失敗)。from 以降の行だけを見る
async function veinStatsWait(re, timeoutMs, from) {
  const deadline = Date.now() + timeoutMs;
  let idx = from;
  for (;;) {
    while (idx < veinStats.lines.length) {
      const line = veinStats.lines[idx++];
      if (re.test(line)) return line;
      if (/^ERR\\b/.test(line)) throw new Error(line);
    }
    if (Date.now() > deadline) throw new Error("応答タイムアウト: " + re);
    await new Promise((r) => setTimeout(r, 100));
  }
}
function veinStatsCell(tr, text, color) {
  const td = document.createElement("td");
  td.textContent = text;
  if (color) td.style.color = color;
  tr.appendChild(td);
}
// 照合の応答 1 行 (+ 直前の MATCHLOG) を表の先頭に足す
function veinStatsRow(mode, line, block) {
  const field = (k) => { const m = new RegExp("\\\\b" + k + "=(\\\\S+)").exec(line); return m ? m[1] : null; };
  const hit = /^VEIN (IDENTIFIED|VERIFIED) (\\d+)/.exec(line);
  const via = field("VIA");
  const result = hit ? (via === "FV" ? "静脈" : via === "FP" ? "指紋互換" : "一致") : "不一致";
  const color = result === "静脈" ? "#166534" : result === "指紋互換" ? "#b45309" : result === "不一致" ? "#b91c1c" : "";
  const ident = block ? /IDENTT1->:\\s*\\d+,\\s*(\\d+)/.exec(block) : null;
  const user = block ? /###\\d+:USER:\\s*\\d+((?:,\\s*-?\\d+)+)/.exec(block) : null;
  const ms = block ? /\\bMS:(\\d+)/.exec(block) : null;
  const tr = document.createElement("tr");
  veinStatsCell(tr, new Date().toLocaleTimeString("ja-JP"));
  veinStatsCell(tr, mode);
  veinStatsCell(tr, result, color);
  veinStatsCell(tr, hit ? hit[2] : (field("BEST") || "-"));
  veinStatsCell(tr, field("SCORE") || "-");
  veinStatsCell(tr, field("THS") ? field("THS").split(",").join(" / ") : "-");
  veinStatsCell(tr, ident ? (ident[1] === "0" ? "なし" : ident[1]) : "-");
  veinStatsCell(tr, user ? user[1].replace(/^,\\s*/, "").replace(/\\s+/g, "") : "-");
  veinStatsCell(tr, ms ? ms[1] : "-");
  const body = veinStats.btn("body");
  body.insertBefore(tr, body.firstChild);
  document.getElementById("vein-stats").style.display = "";
}
async function veinStatsConnect() {
  veinStats.btn("connect").disabled = true;
  try {
    if (!("serial" in navigator)) throw new Error("このブラウザは WebSerial 非対応です (Chrome/Edge を使用)");
    const port = await navigator.serial.requestPort();
    await port.open({ baudRate: 115200 });
    // ESP32-S3 は DTR=0・RTS=1 で reset されるので両方下ろしておく
    try { await port.setSignals({ dataTerminalReady: false, requestToSend: false }); } catch {}
    veinStats.port = port;
    veinStats.writer = port.writable.getWriter();
    veinStats.reader = port.readable.getReader();
    veinStats.lines = [];
    const decoder = new TextDecoder();
    let buf = "";
    (async () => {
      try {
        for (;;) {
          const { value, done } = await veinStats.reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let i;
          while ((i = buf.search(/[\\r\\n]/)) >= 0) {
            const line = buf.slice(0, i).trim();
            buf = buf.slice(i + 1);
            if (line && /^(OK|ERR|VEIN|PONG|EVT VEIN)\\b/.test(line)) {
              veinStats.lines.push(line);
              // 登録の記録などの長い 16 進は画面のログに出さない
              log("<< " + line.replace(/\\b[0-9A-Fa-f]{32,}\\b/g, (h) => "<hex " + Math.floor(h.length / 2) + " B>"));
            }
          }
        }
      } catch { /* port closed */ }
    })();
    veinStatsStatus("機体の応答を待っています ...");
    const deadline = Date.now() + 20000;
    let ready = false;
    while (!ready && Date.now() < deadline) {
      const before = veinStats.lines.length;
      await veinStats.writer.write(new TextEncoder().encode("PING\\n"));
      const until = Date.now() + 700;
      while (Date.now() < until) {
        if (veinStats.lines.slice(before).some((l) => /^PONG/.test(l))) { ready = true; break; }
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    if (!ready) throw new Error("機体が応答しません (USB 接続とファームウェアを確認してください)");
    veinStatsEnable(true);
    await veinStatsSecurity("");
  } catch (e) {
    veinStatsStatus("つなげませんでした: " + (e && e.message ? e.message : e), true);
    await veinStatsDisconnect();
  }
}
async function veinStatsDisconnect() {
  const port = veinStats.port;
  veinStats.port = null;
  if (port) {
    try { veinStats.writer.releaseLock(); } catch {}
    await veinStats.reader.cancel().catch(() => {});
    try { await port.setSignals({ dataTerminalReady: false, requestToSend: false }); } catch {}
    await port.close().catch(() => {});
  }
  veinStatsEnable(false);
}
// 照合の厳しさを読む ("") / 書く ("0"〜"2")
async function veinStatsSecurity(level) {
  try {
    const from = veinStats.lines.length;
    await veinStatsSend(level === "" ? "VEIN SECURITY" : "VEIN SECURITY " + level);
    const line = await veinStatsWait(/^VEIN SECURITY \\d+$/, 5000, from);
    veinStatsStatus("つないでいます。照合の厳しさ: " + line.split(" ")[2]);
  } catch (e) {
    veinStatsStatus("照合の厳しさを読めませんでした (古いファーム?): " + (e && e.message ? e.message : e), true);
  }
}
async function veinStatsRun(mode) {
  const id = mode === "1:1" ? Number(veinStats.btn("id").value) : 0;
  if (mode === "1:1" && !(Number.isInteger(id) && id >= 10 && id <= 100)) {
    veinStatsStatus("ID は 10〜100 の数字です", true);
    return;
  }
  veinStatsEnable(false);
  veinStats.btn("disconnect").disabled = false;
  try {
    const from = veinStats.lines.length;
    veinStatsStatus("指を置いてください ...");
    await veinStatsSend(mode === "1:N" ? "VEIN IDENTIFY" : "VEIN VERIFY " + id);
    const line = await veinStatsWait(/^VEIN (IDENTIFIED|VERIFIED|NOMATCH)\\b/, 60000, from);
    const block = veinStats.lines.slice(from).find((l) => l.startsWith("VEIN MATCHLOG ")) || null;
    veinStatsRow(mode, line, block);
    veinStatsStatus("つないでいます。もう一度照合できます");
  } catch (e) {
    veinStatsStatus("照合できませんでした: " + (e && e.message ? e.message : e), true);
  } finally {
    if (veinStats.port) veinStatsEnable(true);
  }
}
veinStats.on("connect", "click", veinStatsConnect);
veinStats.on("disconnect", "click", veinStatsDisconnect);
veinStats.on("identify", "click", () => veinStatsRun("1:N"));
veinStats.on("verify", "click", () => veinStatsRun("1:1"));
// 試し用の登録 (VEIN ENROLL <id> [<本数>]) と消す (VEIN SYNC CLEAR <id>)。記録 (VEIN RECORD) は受け取るが使わない
function veinStatsTargetId() {
  const id = Number(veinStats.btn("enroll-id").value);
  if (!(Number.isInteger(id) && id >= 10 && id <= 100)) throw new Error("ID は 10〜100 の数字です");
  return id;
}
async function veinStatsEnroll() {
  veinStatsEnable(false);
  veinStats.btn("disconnect").disabled = false;
  try {
    const id = veinStatsTargetId();
    const count = veinStats.btn("enroll-count").value;
    const from = veinStats.lines.length;
    veinStatsStatus("ID " + id + " に " + count + " 本で登録します。指を置いてください (置き直しの合図ごとに置き直す) ...");
    await veinStatsSend(count === "4" ? "VEIN ENROLL " + id : "VEIN ENROLL " + id + " " + count);
    const placeTimer = setInterval(() => {
      const place = veinStats.lines.slice(from).filter((l) => /^EVT VEIN PLACE /.test(l)).pop();
      if (place) veinStatsStatus("置いて: " + place.split(" ").slice(3).join(" / ") + " 回目");
    }, 300);
    try {
      const end = await veinStatsWait(new RegExp("^VEIN RECORD " + id + " END \\\\d+$"), 120000, from);
      // 1:1 照合の欄 (#vein-stats-id) は /device/setup にだけ在る。/device/setup/vein は 1:N で確かめる
      const verifyId = veinStats.btn("id");
      veinStatsStatus("ID " + id + " に登録しました (" + end.split(" ")[4] + " バイト)。" +
        (verifyId ? "この ID と 1:1 で照合できます" : "「1:N で照合」で指を置いて、通るか確かめてください"));
      if (verifyId) verifyId.value = String(id);
    } finally {
      clearInterval(placeTimer);
    }
  } catch (e) {
    veinStatsStatus("登録できませんでした: " + (e && e.message ? e.message : e), true);
  } finally {
    if (veinStats.port) veinStatsEnable(true);
  }
}
async function veinStatsClear() {
  let id;
  try { id = veinStatsTargetId(); } catch (e) { veinStatsStatus(e.message, true); return; }
  if (!confirm("モジュールから ID " + id + " の登録を消します。運用中の ID なら、その人はこの端末で照合できなくなります (次の同期で戻ります)。消しますか?")) return;
  veinStatsEnable(false);
  veinStats.btn("disconnect").disabled = false;
  try {
    const from = veinStats.lines.length;
    await veinStatsSend("VEIN SYNC CLEAR " + id);
    await veinStatsWait(new RegExp("^VEIN SYNC CLEARED " + id + "$"), 10000, from);
    veinStatsStatus("ID " + id + " を消しました");
  } catch (e) {
    veinStatsStatus("消せませんでした: " + (e && e.message ? e.message : e), true);
  } finally {
    if (veinStats.port) veinStatsEnable(true);
  }
}
veinStats.on("enroll", "click", veinStatsEnroll);
veinStats.on("clear", "click", veinStatsClear);
veinStats.on("security", "change", (ev) => {
  const v = ev.target.value;
  if (v !== "") void veinStatsSecurity(v);
});`;

/**
 * 署名鍵の登録 (`registerAlarmKey`) と接続中の機体の書き直し (`rewriteConnectedDevice`、`KEY_ONLY_REWRITES`)。
 * 書き直す機種は #rewrite-kind の値 (/device/setup は select、/device/setup/vein は hidden の vein-station)。
 */
export const KEY_REWRITE_SCRIPT = `// 「署名鍵の登録」の欄。/device/setup にだけ在る (/device/setup/vein では null。registerAlarmKey は rewrite からだけ呼ぶ)
const alarmKeyRegisterBtn = document.getElementById("alarm-key-register");
const alarmKeyResultEl = document.getElementById("alarm-key-result");
const alarmKeyUsageEl = document.getElementById("alarm-key-usage");

// --- USB の挿し直しを見届ける (/device/setup/vein の鍵の手順だけ。rewrite.watchReplug、Refs ippoan/auth-worker#776) ---
// 焼いた直後の Vein Station は PING に答えないことがある。案内を出し、navigator.serial の disconnect → connect を
// 待つ。connect の port が前の port と同じ USB の vendor / product なら、それを返す (挿し直した後の port は
// ブラウザが許可済みのまま使えるので、機体を選ぶ画面は出さない)。2 分過ぎるか「やめる」(#replug-cancel) で throw。
const REPLUG_WAIT_MS = 120000;
const replugCancelBtn = document.getElementById("replug-cancel");
let replugCancel = null;
if (replugCancelBtn) replugCancelBtn.addEventListener("click", () => { if (replugCancel) replugCancel(); });
function waitForReplug(oldPort, out) {
  const info = (p) => (p && p.getInfo ? p.getInfo() : {});
  const before = info(oldPort);
  const same = (p) => {
    const i = info(p);
    return i.usbVendorId === before.usbVendorId && i.usbProductId === before.usbProductId;
  };
  out.innerHTML = '<span class="replug">機体が応答しません。USB を抜いて、挿し直してください。挿し直したら自動でやり直します。</span>';
  if (replugCancelBtn) replugCancelBtn.hidden = false;
  return new Promise((resolve, reject) => {
    let unplugged = false;
    const finish = (settle, value) => {
      clearTimeout(timer);
      navigator.serial.removeEventListener("disconnect", onDisconnect);
      navigator.serial.removeEventListener("connect", onConnect);
      replugCancel = null;
      if (replugCancelBtn) replugCancelBtn.hidden = true;
      settle(value);
    };
    const onDisconnect = (ev) => { if (same(ev.target)) unplugged = true; };
    const onConnect = (ev) => {
      if (!unplugged || !same(ev.target)) return;
      out.innerHTML = '<span class="replug">挿し直しを確認しました。機体の起動を待ってやり直します…</span>';
      finish(resolve, ev.target);
    };
    const timer = setTimeout(
      () => finish(reject, new Error("挿し直しが確認できませんでした。もう一度ボタンを押してください")),
      REPLUG_WAIT_MS,
    );
    replugCancel = () => finish(reject, new Error("挿し直しの待ちをやめました。もう一度ボタンを押してください"));
    navigator.serial.addEventListener("disconnect", onDisconnect);
    navigator.serial.addEventListener("connect", onConnect);
  });
}

// USB (WebSerial) で繋いだデバイスに鍵を作らせ (無ければ新規、既にあれば
// 既存の公開鍵をそのまま使う)、その公開鍵を選んだ用途でテナントに登録する。既存の
// CoreS3/AtomS3 登録 (runCoreS3OrPrint) と同じ構造化行プロトコルの上に立つが、
// AUTH SET のような credential 注入は行わない (公開鍵の登録のみ)。
//
// rewrite = { devDevice, port, paired, usage?, label?, watchReplug? } は「接続中の機体を書き直す」からの呼び出し
// (それ以外は undefined): 鍵を作り直し (AUTH KEYGEN FORCE)、作り直す前の公開鍵を replaces_pubkey に
// 添えて差し替える。ラベルと用途は聞かない — usage / label があればその値に替え、無ければ古い
// record からサーバが写す。usage がある (Vein Station・Vein Base) ときは、旧鍵が無い・登録簿に無い機体も
// 新規登録に回す。port は選択済みのもの、paired は端末の鍵を書き直した後か。watchReplug (/device/setup/vein だけ) なら
// PING に答えない機体で USB の挿し直しを見届けて 1 回やり直す (waitForReplug)。無ければ「デバイスが応答しません」で止める。結果は #result に出し、
// 済んだら true (端末の鍵を書き直した機体が署名鍵を持たなければ、何もせず true)、失敗は false を返す。
async function registerAlarmKey(rewrite) {
  const out = rewrite ? resultEl : alarmKeyResultEl;
  if (alarmKeyRegisterBtn) alarmKeyRegisterBtn.disabled = true;
  out.textContent = "";
  let port;
  try {
    const usage = rewrite && rewrite.usage ? rewrite.usage : alarmKeyUsageEl.value;
    if (!rewrite && !ALARM_KEY_USAGE_DISPLAY[usage]) throw new Error("用途を選んでから登録してください");
    if (!("serial" in navigator)) throw new Error("このブラウザは WebSerial 非対応です (Chrome/Edge を使用)");
    port = rewrite ? rewrite.port : await navigator.serial.requestPort();
    // 機体を開いて起動を待つ (PING/PONG)。答えない機体は、watchReplug なら USB の挿し直しを見届けて 1 回だけやり直す。
    let writer, reader, lines;
    let replugged = false;
    for (;;) {
      await port.open({ baudRate: 115200 });
      try { await port.setSignals({ dataTerminalReady: false, requestToSend: false }); } catch {}

      writer = port.writable.getWriter();
      const r = port.readable.getReader();
      reader = r;
      const got = [];
      lines = got;
      const decoder = new TextDecoder();
      let buf = "";
      (async () => {
        try {
          for (;;) {
            const { value, done } = await r.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            let i;
            while ((i = buf.search(/[\\r\\n]/)) >= 0) {
              const line = buf.slice(0, i).trim();
              buf = buf.slice(i + 1);
              if (line && KNOWN.test(line)) got.push(line);
            }
          }
        } catch { /* port closed */ }
      })();

      // 起動待ち (PING/PONG)。既存 run() と同じ根本対策。挿し直した後は機体の起動もこの 20 秒で待つ。
      const readyDeadline = Date.now() + 20000;
      let ready = false;
      while (Date.now() < readyDeadline) {
        const before = lines.length;
        await writer.write(new TextEncoder().encode("PING\\n"));
        const until = Date.now() + 700;
        while (Date.now() < until) {
          if (lines.slice(before).some((l) => /^PONG/.test(l))) { ready = true; break; }
          await new Promise((r) => setTimeout(r, 50));
        }
        if (ready) break;
      }
      if (ready) break;
      if (!(rewrite && rewrite.watchReplug)) throw new Error("デバイスが応答しません (USB 接続とファームウェアを確認してください)");
      if (replugged) throw new Error("機体が答えません。インストーラーで焼き直してください");
      // 焼いた直後の機体は電源を入れ直すまで動かないことがある: 閉じて、挿し直しを見届けてからやり直す
      writer.releaseLock();
      await reader.cancel().catch(() => {});
      await port.close().catch(() => {});
      const unplugged = port;
      port = null;
      port = await waitForReplug(unplugged, out);
      replugged = true;
    }
    const send = async (cmd) => { await writer.write(new TextEncoder().encode(cmd + "\\n")); };
    const waitLine = async (re, timeoutMs) => {
      const deadline = Date.now() + timeoutMs;
      let idx = 0;
      for (;;) {
        while (idx < lines.length) {
          const line = lines[idx++];
          if (re.test(line)) return line;
          if (/^ERR\\b/.test(line) && !/^ERR AUTH: key exists/.test(line)) throw new Error(line);
        }
        if (Date.now() > deadline) throw new Error("応答タイムアウト: " + re);
        await new Promise((r) => setTimeout(r, 100));
      }
    };
    lines.length = 0;

    // 書き直し: 作り直す前の公開鍵を控える。鍵を持たない機体 (ERR 応答) は null。
    let oldPubkey = null;
    if (rewrite) {
      await send("AUTH PUBKEY");
      try {
        oldPubkey = (await waitLine(/^AUTH PUBKEY /, 5000)).split(" ")[2] || null;
      } catch (e) {
        if (!/^ERR\\b/.test(e.message)) throw e;
      }
      lines.length = 0;
    }
    let pubkey = "";
    if (!rewrite || oldPubkey || rewrite.usage) {
      await send(oldPubkey ? "AUTH KEYGEN FORCE" : "AUTH KEYGEN");
      let pubkeyLine = await waitLine(/^(AUTH PUBKEY |ERR AUTH: key exists)/, 5000);
      if (/^ERR AUTH: key exists/.test(pubkeyLine)) {
        // 既に鍵がある機体 — 新規生成せず既存の公開鍵を取り直す
        await send("AUTH PUBKEY");
        pubkeyLine = await waitLine(/^AUTH PUBKEY /, 5000);
      }
      pubkey = pubkeyLine.split(" ")[2];
      if (!pubkey) throw new Error("公開鍵を取得できませんでした: " + pubkeyLine);
    }

    writer.releaseLock();
    await reader.cancel().catch(() => {});
    await port.close().catch(() => {});
    port = null;

    // 差し替えで済めば終わり。署名鍵だけの機体 (rewrite.usage) は旧鍵が無い・登録簿に無いとき、下の新規登録へ進む。
    if (rewrite && (oldPubkey || !rewrite.usage)) {
      if (!oldPubkey) {
        // 署名鍵を持たない機体。端末の鍵を書き直した後なら、それで全部。
        if (!rewrite.paired) throw new Error("この機体には署名鍵がありません。下の「署名鍵の登録」から登録してください");
        return true;
      }
      const res = await fetch(ISSUER + "/device/setup/alarm-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ pubkey, replaces_pubkey: oldPubkey, dev_device: rewrite.devDevice, usage: rewrite.usage, label: rewrite.label }),
      });
      if (res.ok) {
        loadAlarmKeys();
        return true;
      }
      const err = (await res.json().catch(() => ({}))).error;
      if (!(err === "replaced_key_not_found" && rewrite.usage)) {
        throw new Error(err === "replaced_key_not_found"
          ? "この機体の署名鍵は登録簿に見つかりませんでした。下の「署名鍵の登録」から登録してください"
          : err === "developer_google_session_required"
            ? "Google でログインし直してください"
            : "署名鍵の登録に失敗しました。もう一度書き直してください");
      }
    }

    const defaultLabel = usage === "kiosk" ? "cores3" : "voice-s3r";
    const label = rewrite && rewrite.label
      ? rewrite.label
      : (prompt("このデバイスのラベル (1〜64文字)", defaultLabel) || "").trim();
    if (!label) throw new Error("ラベルが未入力のため中止しました");

    const res = await fetch(ISSUER + "/device/setup/alarm-key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ pubkey, label, usage, dev_device: rewrite ? rewrite.devDevice : undefined }),
    });
    if (res.status === 409) throw new Error("この鍵は既に登録済みです");
    if (!res.ok) throw new Error("登録に失敗: HTTP " + res.status);

    if (!rewrite) alarmKeyResultEl.innerHTML = '<span class="ok">登録完了</span>';
    loadAlarmKeys();
    return true;
  } catch (e) {
    out.innerHTML = '<span class="ng">失敗: ' +
      String(e && e.message ? e.message : e).replace(/[<>&]/g, "") + "</span>";
    if (port) { await port.close().catch(() => {}); }
    return false;
  } finally {
    if (alarmKeyRegisterBtn) alarmKeyRegisterBtn.disabled = false;
  }
}

// --- 接続中の機体を開発用 / 本番として書き直す (開発者にだけボタンが在る。Refs ippoan/alc-app#387) ---
// 開発用かどうかは鍵を書き込む時点で決まるので、切り替えは鍵の書き直し: 端末の鍵 (既存のペアリングの
// 手順 run) → 署名鍵 (既存の登録の手順 registerAlarmKey) の順に、同じ機体へ続けて流す。
// credential を発行しない機種 (署名鍵だけ) は署名鍵の手順だけ、P4 GW (署名鍵の口を持たない別の
// console) は端末の鍵の手順だけ。途中で失敗したら止める (表示は各手順が #result に出す) —
// 端末の鍵だけ替わった状態は、一覧の食い違いの警告 (refreshPairWarnings) で見える。
const REWRITE_DONE = "書き直しました。キオスクの画面を再読み込みしてください。ファームが古い端末は、書き直した後に電源を入れ直してください";
// 署名鍵だけの機体として、決まった用途とラベルで付け直す機種 (端末の鍵は持たない)。
// Vein Station = 運行者端末 (Refs ippoan/alc-app#436)。Vein Base = 運行管理者席 (VoiceS3R の代わり)。
// 同じファームの機体なので、どちらの用途にするかは書き直すときに選ぶ (1 つの鍵は 1 つの用途だけ)
const KEY_ONLY_REWRITES = {
  "vein-station": { usage: "kiosk", label: "vein-station", done: "Vein Station を運行者端末として" },
  // Station C6 = 指静脈の無い ESP32-C6 の運行者端末。/device/setup/c6 だけが使う
  "station-c6": { usage: "kiosk", label: "station-c6", done: "Station C6 を運行者端末として" },
  "vein-base-manager": { usage: "tenko-manager", label: "vein-base", done: "Vein Base を運行管理者席として" },
};
// labelOf は /device/setup/vein だけが渡す: 署名鍵だけの機体に付けるラベルを画面から読む (範囲外は機体を選ぶ前に throw)。
// 渡さない (/device/setup) ときは KEY_ONLY_REWRITES のラベルのまま。opts.watchReplug も /device/setup/vein だけが渡す
// (答えない機体の USB の挿し直しを見届けてやり直す。registerAlarmKey の rewrite.watchReplug)。
async function rewriteConnectedDevice(devDevice, buttons, labelOf, opts) {
  for (const b of buttons) b.disabled = true;
  resultEl.textContent = "";
  try {
    if (!("serial" in navigator)) throw new Error("このブラウザは WebSerial 非対応です (Chrome/Edge を使用)");
    const label = labelOf ? labelOf() : undefined;
    // 機体の選択 (ブラウザの許可ダイアログ) は、押した操作が有効なうちに先に済ませる。書き込みは確認の後。
    const port = await navigator.serial.requestPort();
    const kind = document.getElementById("rewrite-kind").value;
    const keyOnly = KEY_ONLY_REWRITES[kind];
    if (!confirm("接続中の機体を" + (devDevice ? "開発用" : "本番") + "として書き直しますか? (" +
      (keyOnly ? "署名鍵" : "端末の鍵と署名鍵") + "を作り直します。古い鍵は使えなくなります)")) return;
    const rewrite = { devDevice, port, paired: PAIRABLE_KINDS.includes(kind) };
    // 署名鍵だけの機体は、その機種の用途とラベルで付け直す (旧鍵が無い・登録簿に無ければ新規登録)。
    if (keyOnly) Object.assign(rewrite, { usage: keyOnly.usage, label: keyOnly.label });
    if (keyOnly && label !== undefined) rewrite.label = label;
    if (opts && opts.watchReplug) rewrite.watchReplug = true;
    if (rewrite.paired) {
      kindSel.value = kind;
      syncPrinterRow();
      syncSiteHubRow();
      if (!(await run(undefined, rewrite))) return;
    }
    if (kind !== "p4-gw" && !(await registerAlarmKey(rewrite))) return;
    resultEl.innerHTML = '<span class="ok">' + (keyOnly
      ? keyOnly.done + (devDevice ? "開発用" : "本番") + "で登録しました。点呼の画面を再読み込みしてください"
      : REWRITE_DONE) + "</span>";
    loadDevices();
    loadAlarmKeys();
  } catch (e) {
    resultEl.innerHTML = '<span class="ng">失敗: ' +
      String(e && e.message ? e.message : e).replace(/[<>&]/g, "") + "</span>";
  } finally {
    for (const b of buttons) b.disabled = false;
  }
}`;
