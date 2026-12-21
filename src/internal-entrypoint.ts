/**
 * Workers RPC entrypoint (`WorkerEntrypoint`) — **service binding からしか呼べない**
 * 内部専用の口 (issue #483)。
 *
 * `export default { fetch }` (src/index.ts) は `auth.ippoan.org` の公開ハンドラと
 * **同一のもの**なので、binding 越しの呼び出しと公開 HTTPS を区別できない。
 * だから `/device-data-proxy` は「binding の内側にいるのに bearer (device JWT) を
 * 提示する」形になっていた (pairing・KV 投入・credential 管理が全部必要)。
 *
 * **RPC の名前付きメソッドは HTTP の面に出ない** — 呼べるのは
 * `[[services]] entrypoint = "InternalEntrypoint"` を宣言した同一アカウントの
 * worker だけで、呼び元はプラットフォーム保証。よって credential は要らない。
 * 残る境界は「このアカウントの、binding を宣言した worker なら呼べる」で、
 * 漏れうる bearer より強い (#434 の X-Tenant-ID 詐称懸念は RPC には当たらない)。
 *
 * ★ **汎用の転送口にしないこと。** allowlist は**引数ではなくこのファイルに埋める**
 * (`FORWARDABLE_PATHS`)。「任意 path を転送する」形にすると #482 と同じ穴を
 * 自分で開けることになる。
 *
 * 値 (OIDC / SA key) は log / 戻り値に出さない。
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./index";
import {
  alcRpcError as errorResult,
  forwardAlcTenantRequest,
  type AlcRpcResult,
} from "./lib/alc-tenant-forward";
import {
  deliverDeviceUpload,
  deliverReleasePending,
  deliverWorkflowRun,
  type DeviceUploadDelivery,
} from "./lib/mcp-device-events";

/**
 * rust-alc-api へ転送を許可する path。**この 8 本だけ** (呼び手は
 * dtako-scraper-relay と timecard-cf-worker の 2 worker)。
 *
 * - `/api/scraper/history` / `/api/dtako/events/etags` — スクレイプ履歴と etag
 *   (Refs ohishi-exp/nuxt-dtako-admin#931 / #933)。`/device-data-proxy` の
 *   `ROLE_PATH_ALLOWLIST[device-dtako-relay]` と同じ 2 本
 * - `/api/employees/bulk-by-code` — theearth の乗務員マスタを 1 日 5 回
 *   取り込む口 (Refs ippoan/alc-app-s3#125)。**書き込み (PUT) を通す唯一の path**
 * - `/api/dtako-logs/bulk` — theearth の車輌現在地 (199 台) を 10 分おきに
 *   取り込む口 (Refs ohishi-exp/nuxt-dtako-admin#1098)。取得元だった VPS を
 *   廃止した移行先。**根拠は `bulk-by-code` と同じで呼び手側にある** — relay の
 *   `runVehicleStateCron` は `VEHICLE_STATE_TARGETS` が名指しした `comp_id` を
 *   `DTAKO_ACCOUNTS` で引いた `tenant_id` しか渡さず、theearth の応答も request
 *   body も tenant を決める材料にしない。
 *
 *   ★ 旧経路は `/device-data-proxy` (device credential を KV に持ち
 *   `POST /device/token` で mint) だった。**ここへ移すと credential そのものが
 *   要らなくなる** — `alc-tenant-rpc.ts` が #950 で同じ理由で寄せたのと同型で、
 *   「直接呼べる相手に bearer を提示する」形を 1 つ減らす。
 * - `/api/timecard/cards/bulk-by-code` — 別システムのタイムカードが持つ IC カード
 *   台帳を `timecard_cards` へ初回移行する口 (Refs ippoan/rust-alc-api#644)。
 *   呼び手は dtako-scraper-relay ではなく **timecard-cf-worker** — オンプレ側
 *   (社内ネットワークの backend) に資格情報を置かない設計のため、台帳取得から
 *   投入まで Worker 経由に寄せた。tenant の根拠は他の path と同型で呼び手側にある。
 * - `/api/timecard/cards/delete-by-card` — IC カード台帳の継続同期で、外部の画面から
 *   カードが削除されたときに `timecard_cards` 側からも消す口 (Refs
 *   ippoan/rust-alc-api#644)。呼び手は `bulk-by-code` と同じ **timecard-cf-worker**
 *   1 つだけ、tenant の根拠も同型 (呼び手側にある)。**1 リクエストで消せるのは 1 枚だけ**
 *   (bulk 系と違い一括削除にはしていない)。
 *
 * - `/api/dtako-logs/current` / `/api/car-inspections/current` — 週 1 の車両点検メール
 *   (デジタコの通信が 2 か月以上途絶え、かつ車検が切れている車両の一覧) の読み取り 2 本。
 *   呼び手は dtako-scraper-relay だけ、tenant は `VEHICLE_STATE_TARGETS` の comp を
 *   `DTAKO_ACCOUNTS` で引いた tenant_id (dtako-logs/bulk と同じ根拠)。**読むだけ** —
 *   ここは method を見ないが、振り分けの表 (`alc-backend-route.ts`) の rpc 行が GET に
 *   絞っているので、GET 以外は binding に届かず 404。
 *
 * - `/api/dtako/print-docs` — 通常点呼の画面で印刷する日報・ETC利用明細書の PDF の保存 (Refs ippoan/alc-app#1191)。
 *   呼び手は dtako-scraper-relay だけ (動態の取り込みと同じ 10 分 tick)、tenant は `DTAKO_ACCOUNTS` の tenant_id
 *   (theearth の応答からは決めない)。1 運行 1 種類 1 回の POST。振り分けの表の rpc 行が POST に絞っているので、
 *   POST 以外は binding に届かず 404。
 *
 * **method は見ない** (`.has(path)` のみで判定、下の FORWARDABLE_PATHS 参照) —
 * `/api/scraper/history` の 1 行で GET (履歴を読む = #933) と POST (無人実行を
 * 載せる = #931) の両方が通る。読めない履歴に書いても意味が無いので意図的に
 * そうしている。★ `delete-by-card` も同じ理由で GET/PUT 等でも転送されてしまう —
 * **この口が安全なのは、受け側 (rust-alc-api) が `delete-by-card` を POST 以外
 * 405 で閉じているから**であり、ここでは method を絞っていないことを常に前提に
 * すること (allowlist を足す側と 405 を持つ側、両方読まないと「なぜ安全か」が
 * わからない設計になっている)。
 *
 * ★ 書き先の tenant は**呼び手が渡す `tenantId` そのもの**で、ここでは絞れない
 * (この口の identity は `X-Tenant-ID` 注入だけ)。`bulk-by-code` を足せる根拠は
 * 呼び手側にある — relay の `runDriverMasterSync` は `DTAKO_ACCOUNTS` が持つ
 * account の tenant_id しか渡さず、request body の tenant_id を読まない
 * (Refs ohishi-exp/nuxt-dtako-admin#1080)。**呼び手が任意 tenant を渡せる形に
 * 変わったら、この 1 行の前提が崩れる。**
 */
const FORWARDABLE_PATHS: ReadonlySet<string> = new Set([
  "/api/scraper/history",
  "/api/dtako/events/etags",
  "/api/employees/bulk-by-code",
  "/api/dtako-logs/bulk",
  "/api/timecard/cards/bulk-by-code",
  "/api/timecard/cards/delete-by-card",
  "/api/dtako-logs/current",
  "/api/car-inspections/current",
  "/api/dtako/print-docs",
]);

/** `forwardAlcTenantData` の引数。RPC 越しに渡るので serializable な素の値だけ。 */
export interface ForwardAlcTenantDataInput {
  /** 転送先に `X-Tenant-ID` として注入する tenant。空なら 400。 */
  tenantId: string;
  /** rust-alc-api 側の path。`FORWARDABLE_PATHS` に無ければ**転送せず** 403。 */
  path: string;
  method: string;
  /** `?a=1&b=2` (先頭 `?` は有っても無くても良い)。 */
  search?: string;
  body?: string;
  contentType?: string;
}

/**
 * `forwardAlcTenantData` の戻り値 (素の serializable オブジェクト。
 * 形は `lib/alc-tenant-forward.ts` の `AlcRpcResult`)。
 */
export type ForwardAlcTenantDataResult = AlcRpcResult;

export class InternalEntrypoint extends WorkerEntrypoint<Env> {
  /**
   * cf-alc-recorder が、端末の画面下の「ログ送信」「画面送信」を R2 に保存した
   * あとに呼ぶ。MCP events (`alc.device_upload`) の購読者の DO へ記録を渡す
   * (`lib/mcp-device-events.ts`)。中身は受け取らない。失敗は throw せず戻り値で返す。
   */
  async notifyDeviceUpload(notice: unknown): Promise<DeviceUploadDelivery> {
    return deliverDeviceUpload(this.env, notice);
  }

  /** ci-dashboard (CIDashboardHub) が、run が動き出した・完了した瞬間に呼ぶ (`github.workflow_run`)。 */
  async notifyWorkflowRun(notice: unknown): Promise<DeviceUploadDelivery> {
    return deliverWorkflowRun(this.env, notice);
  }

  /** ci-dashboard (ReleaseWaveHub) が、切り替え待ちが増えた・消えたときに呼ぶ (`release.pending_flip`)。 */
  async notifyReleasePending(notice: unknown): Promise<DeviceUploadDelivery> {
    return deliverReleasePending(this.env, notice);
  }

  /**
   * dtako-scraper-relay (service binding 越し) が rust-alc-api の tenant data 経路
   * (`require_tenant_header`) を叩くための転送。
   *
   * 失敗は **throw せず戻り値**で返す (呼び手が握り潰しにくい形にする — RPC の
   * throw は呼び元で `try {} catch {}` に消されがちで、403 が「取得 0 件」に
   * 化けるのが一番まずい)。
   */
  async forwardAlcTenantData(
    input: ForwardAlcTenantDataInput,
  ): Promise<ForwardAlcTenantDataResult> {
    // ── ① tenant (転送先の `require_tenant_header` に渡る唯一の identity) ──────
    const tenantId = input.tenantId || "";
    if (!tenantId) return errorResult(400, "tenant_id required");

    // ── ② path allowlist。★ ここより前に fetch を一切しない ────────────────────
    //     (allowlist 外は「転送しない」だけでなく、OIDC mint すらしない)
    //
    // ★ error は `"forbidden"` に**しない**。`device-data-proxy.ts:86` と
    // rust-alc-api 側の tenant 拒否がどちらも `403 {"error":"forbidden"}` を返すので、
    // 揃えると呼び手のログで
    //   (a) 呼び手が allowlist 外の path を渡した (= 呼び手のコードのバグ)
    //   (b) 上流がこの tenant を拒否した (= 運用・データ側の問題)
    // が 1 文字も違わなくなる。直し方が正反対なのに区別が付かない
    // (実際 ohishi-exp/nuxt-dtako-admin#933 の診断でこの文字列を追って時間を使った)。
    // **本文だけで「この 403 は allowlist が出した」と断定できる**固有語にしておく。
    const path = input.path || "";
    if (!FORWARDABLE_PATHS.has(path)) return errorResult(403, "path_not_forwardable");

    // ── ③〜⑤ env guard → OIDC mint → forward (`lib/alc-tenant-forward.ts`) ──
    return forwardAlcTenantRequest(this.env, {
      tenantId,
      path,
      method: input.method,
      search: input.search,
      body: input.body,
      contentType: input.contentType,
    });
  }
}

export { FORWARDABLE_PATHS as INTERNAL_ENTRYPOINT_FORWARDABLE_PATHS };
