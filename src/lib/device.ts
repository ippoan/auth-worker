/**
 * 無人デバイス (smb-watch 等) 向けの device credential + device JWT 発行 (Phase 2)。
 *
 * 設計 (ohishi-exp/smb-watch#1 Phase 2 / 案B):
 *   - pairing (browser・Google ログインで tenant 確定) で **長命 device credential**
 *     (device_id + device_secret) を 1 個発行し KV に保管する。secret は平文保存せず
 *     sha-256 ハッシュのみ持つ。revocable。
 *   - runtime (無人 box) は device credential を `/device/token` に提示し、**短命
 *     device JWT** を mint してもらう。JWT は `JWT_SECRET` (rust-alc-api と HS256 共有)
 *     で署名し、`/auth/introspect` が検証する通常の auth-worker JWT と同型。
 *   - device JWT の role は最小権限 (`DEVICE_ROLE`)。盗難時の blast radius を限定する。
 *
 * 署名様式は `internal-jwt.ts` の `signHs256` に合わせる (header {alg:HS256,typ:JWT}、
 * base64url、JWT_SECRET)。round-trip は `jwt.ts::verifyJwt` で検証できる。
 */

import { base64Encode } from "./lineworks-crypto";
import { resolveSecret, type SecretBinding } from "./secret";
import { verifyJwt } from "./jwt";

const TEXT_ENCODER = new TextEncoder();

/** KV key prefix。`device:<device_id>` に DeviceRecord(JSON) を格納する。 */
const KV_PREFIX = "device:";

/**
 * label 二次索引の KV key prefix。`device-label:<tenant_id>:<label>` →
 * device_id (プレーン文字列)。`createDeviceCredentialReplacingLabel` が
 * 同一 tenant+label の再発行時に旧 credential を引くために使う (Refs #495 PR2)。
 */
const LABEL_INDEX_PREFIX = "device-label:";

function labelIndexKey(tenantId: string, label: string): string {
  return `${LABEL_INDEX_PREFIX}${tenantId}:${label}`;
}

/** device JWT の既定 TTL (1h)。box は run のたびに mint する。 */
export const DEVICE_JWT_TTL_SECONDS = 3600;

/**
 * device JWT の既定 role。carins ファイル upload 専用の最小権限。
 * admin / 他 API を含めない (= 盗難時も「1 tenant の車検証 upload」に限定)。
 */
export const DEVICE_ROLE = "device-uploader";

/**
 * alc-app キオスク端末用 role。許可は `device-data-proxy.ts` の `KIOSK_ROUTES`
 * (method + path の許可表) だけが決める — rust 側では判定しない (Refs
 * ippoan/alc-app#227)。carins upload (`device-uploader`) とは blast radius を
 * 用途別に分離する (Refs rust-alc-api#434)。
 */
export const DEVICE_ROLE_KIOSK = "device-kiosk";

/**
 * Kagoya VPS 上の無人 dtako データ投入系サービス (browser-render-rust の
 * dtakolog cron / dtako-scraper の CSV アップロード) 共用 role。同一 VPS・同一
 * 運用チーム・同一機能ドメイン (dtako データの rust-alc-api への ingest) なので、
 * サービスごとに role を分けず 1 role に統一する (2026-07-01、dtako-scraper#14
 * 対応時に device-dtako-upload 単独 role 新設案から方針転換)。
 *
 * 許可 path は `device-data-proxy.ts` の `ROLE_PATH_ALLOWLIST` 側で管理
 * (`/api/dtako-logs/bulk` + `/api/upload`)。device credential (device_id/
 * device_secret) 自体はサービス・テナントごとに個別発行するため、rotate/revoke
 * の粒度は role 統一後も維持される (role は「できること」、credential は
 * 「誰が」の軸で直交する)。
 *
 * ── 2026-08-26 実測: **使われていないが、意図して残している** (Refs #481) ──
 * Kagoya VPS は停止中 (オーナー確認)、`dtako-scraper` / `browser-render-rust` の
 * 最終 push も 2026-07-08 / 2026-07-06 で止まっている。それでも撤去しないのは、
 * 本番 KV の device credential を全件 (37 件) 数えたところ **この role のものが
 * 4 本 `revoked: false` のまま live** だったため:
 * `dtako-scraper (Kagoya VPS)` × 3 / `browser-render-rust (Kagoya VPS)` × 1
 * (いずれも 2026-07-01 発行)。
 *
 * `DeviceRecord` は last_used 系のフィールドを持たないので、**KV から言えるのは
 * 「live な credential がある」までで「直近使われていない」は証明できない**。
 * この状態で role だけ先に消すと `/device/token` は素通し (mint は `DEVICE_ROLES`
 * を見ず `record.role` をそのまま載せる) のまま `device-data-proxy` だけが 403 を
 * 返す — **live な credential が残ったまま経路が死ぬ**形になる。撤去するなら
 * **先に上記 4 本を revoke してから** role を消すこと。
 */
export const DEVICE_ROLE_DTAKO_INGEST = "device-dtako-ingest";

/**
 * dtako-scraper-relay (Cloudflare Worker、無人 cron) がスクレイプ履歴を読み書き
 * するための role (Refs ohishi-exp/nuxt-dtako-admin#931 / #933)。
 *
 * **既存 role を再利用せず専用 role を新設した。** この repo の role 分割規則は
 * 「**箱 (どこで動くか) と capability (何ができるか) が両方そろって初めて 1 role に
 * まとめる**」で、relay は **Cloudflare Worker の無人 cron** (箱) が **スクレイプ
 * 履歴の読み書き** (capability) をする、という組み合わせを他のどの role とも共有
 * しない。dtako という**題材が同じだけでは共用の条件にならない**。
 *
 * 再利用は **どちらの role の側から見ても権限が広がる** — 相手側の device が
 * `/api/scraper/history` を書けるようになり、relay は要らない path
 * (ingest 系の `/api/upload` `/api/dtako-logs/bulk` 等) を持つ。role は
 * 「盗まれた 1 本の credential で何ができるか」の上限なので、**用途が 1 つ増えるたび
 * 全 credential の blast radius が広がる**方向には倒さない。
 *
 * 許可 path は `device-data-proxy.ts` の `ROLE_PATH_ALLOWLIST` 側で管理
 * (`/api/scraper/history` + `/api/dtako/events/etags`)。どちらも rust の
 * `tenant_router()` = data 経路なので、**`alc-internal-proxy` では通せない**
 * (shared secret だけで X-Tenant-ID を詐称できると #434 の再現になるため、
 * あちらは data 経路を意図的に allowlist から外している)。
 */
export const DEVICE_ROLE_DTAKO_RELAY = "device-dtako-relay";

/**
 * 旧システム (オンプレの nginx / CakePHP) のサーバーが、車検証のナンバーの移り変わりを
 * 読むための role (ETC カードを、ナンバー交換の旧車番から新車番へ引き継ぐ etc-check の候補)。
 *
 * **既存の role を再利用せず専用にした。** 箱 (オンプレの PHP サーバー) と capability
 * (車検証のナンバー履歴を読むだけ) の組み合わせを他のどの role とも共有しない
 * (上の `DEVICE_ROLE_DTAKO_RELAY` の doc と同じ規則)。車検証を書ける `device-uploader`
 * (`/api/files`) に相乗りすると、nginx の credential でファイルを上げられるようになる。
 *
 * 許可 path は `device-data-proxy.ts` の `ROLE_PATH_ALLOWLIST` の 1 本
 * (`/api/car-inspections/plate-history`。ippoan/alc-carins-worker の口で、返すのは
 * CarId とナンバー・交付日だけ)。tenant は pairing で確定した device record 由来。
 */
export const DEVICE_ROLE_CARINS_READER = "device-carins-reader";

/**
 * cf-flickr-cam-worker (Cloudflare Worker、無人 cron) 用 role。ohishi-logi
 * (Cloud Run、無状態 camera fetcher) の `/cam/*` RPC のみを許可する
 * (Refs ohishi-exp/ohishi-logi#1, ippoan/cf-flickr-cam-worker#1)。
 * 許可 path は `ohishi-logi-proxy.ts` 側で管理。
 */
export const DEVICE_ROLE_CAM_FLICKR = "device-cam-flickr";

/**
 * alc-app-s3 (M5Stack CoreS3) 組み込みハブ専用 role。cf-alc-recorder (WS 受口) が
 * introspect でこの role のみ accept し、hub は測定データ ingest 用途に限定する。
 * `device-kiosk` (ブラウザキオスク) とは blast radius を分離する
 * (Refs #363, ippoan/alc-app#106)。
 */
export const DEVICE_ROLE_HUB = "device-hub";

/**
 * alc-app-s3 (AtomS3 + PoE) 印刷ブリッジ専用 role (ippoan/alc-app-s3#38)。
 * cf-alc-recorder が hub と並んで accept する (下り print/ota command の待受)。
 * /device/setup の OTA gate は role で firmware を分けるため、hub と混ぜない。
 */
export const DEVICE_ROLE_PRINT = "device-print";

/**
 * 拠点ゲートウェイ (Windows alc-gw / Unit PoE-P4) 専用 role (Refs #406)。
 * `/device/hub-token` を mint できる role の一つ。WHIP 拠点トークンの mint も
 * 将来的にこの role の device credential に統合する設計 (site-device-auth-project)。
 */
export const DEVICE_ROLE_GATEWAY = "device-gateway";

/**
 * NFC タイムカード端末専用 role (ippoan/alc-app-s3#134)。
 * cf-alc-recorder が accept する (上り `kind: "timecard"` の打刻イベント +
 * 下り ota command の待受)。**印刷ブリッジと混ぜない** — /device/setup は
 * role で firmware を分けるので、混ぜると打刻機へ印刷ブリッジを push できてしまう。
 * `/device/hub-token` は mint できない (拠点デバイスではないため
 * HUB_TOKEN_ELIGIBLE_ROLES には入れない)。
 */
export const DEVICE_ROLE_TIMECARD = "device-timecard";

/**
 * 運行管理者席 (VoiceS3R を挿した PC) 専用 role (Refs ippoan/alc-app#337)。
 * `/device/alarm-token` に用途 `tenko-manager` で登録した鍵の署名を出したときだけ
 * mint される。`/device-data-proxy` で通せるのは点呼予定 (`/api/tenko/schedules*`)
 * だけで、`device-kiosk` (CoreS3 の運行者端末) とは blast radius を分離する —
 * **端末の鍵に予定 CRUD を与えない**のがこの role を足す理由そのもの。
 *
 * **意図して `DEVICE_ROLES` に入れていない。** あちらは pairing (`/device/pair` 等) で
 * 受理する role の allowlist で、この role は device credential を発行せず
 * 「登録済みの鍵で nonce に署名できる VoiceS3R が今繋がっている」ことだけを根拠に
 * 短命 JWT として出す (`device-alarm-token.ts` の設計)。入れると長寿命の
 * credential でも運行管理者の権限を持てるようになってしまう。
 *
 * 鍵が証明するのは「どの運行管理者席か」までで、人は alc-app 側の NFC/ID + 顔認証で
 * 特定する (ippoan/alc-app#337 の「承知しておくこと」)。
 */
export const DEVICE_ROLE_TENKO_MANAGER = "device-tenko-manager";

/**
 * 血圧測定台 (血圧計をつないだ PC、VoiceS3R を挿した第二の端末クラス) 専用 role
 * (Refs ippoan/alc-app#353)。`/device/alarm-token` に用途 `bp-station` で登録した鍵の
 * 署名を出したときだけ mint される。`/device-data-proxy` で通せるのは NFC 照会・
 * 顔データ同期・測定開始・測定更新・点呼の確定と、指静脈の登録画面が呼ぶ口 (登録と、
 * 社員番号から乗務員を選ぶための by-code) だけで (正本は `BP_STATION_ROUTES`)、
 * `device-kiosk` / `device-tenko-manager` とは blast radius を分離する。
 *
 * `DEVICE_ROLE_TENKO_MANAGER` と同じ理由で **意図して `DEVICE_ROLES` に入れていない。**
 * pairing で長命 credential を発行する role ではなく、alarm-key 経由の短命 JWT
 * (`device-alarm-token.ts`) だけで出す。
 */
export const DEVICE_ROLE_BP_STATION = "device-bp-station";

/**
 * 拠点 PC のカメラ配信の拡張 (ippoan/alc-cam の extension) 専用 role。点呼の PWA が
 * `/device/alarm-token` に用途 `cam-host` で、その PC に挿さった機体の鍵 (用途 `kiosk` の CoreS3 /
 * Vein Station か、用途 `bp-station` の測定台の ATOM S3) の署名を出して取り、
 * 拡張へ渡す。`/device-data-proxy` で通せるのは担当カメラの取得
 * (`GET /api/cam-clips/cameras/mine`) だけ (正本は `CAM_HOST_ROUTES`)。cam-room の配信は
 * DO が `/auth/introspect` でこの role を確かめる。
 *
 * **kiosk / bp-station の鍵を拡張に渡さないための role** — 拡張は点呼・測定・顔データの口を
 * 持たない。逆に kiosk / bp-station の鍵ではカメラの RTSP の資格情報 (`/cameras/mine`) は取れない。
 * sub は署名した鍵と同じ `alarm:<fp>` で、cam_camera_devices の紐づけ ID になる。
 *
 * `DEVICE_ROLE_TENKO_MANAGER` と同じ理由で **意図して `DEVICE_ROLES` に入れていない。**
 */
export const DEVICE_ROLE_CAM_HOST = "device-cam-host";

/**
 * 「スマホの画面を共有」の一時鍵の role (`handlers/device-phone-share-token.ts`)。機体の USB を抜いて会社の携帯を
 * つなぐ間だけ使う。通せるのは、つないだ 1 台の台帳・記録の口と、システム管理者に見せる画面共有の部屋だけ。
 * 上と同じ理由で `DEVICE_ROLES` に入れていない
 */
export const DEVICE_ROLE_PHONE_SHARE = "device-phone-share";

/**
 * CoreS3 が測定の記録を機体の鍵の ID で残すための証明の role。`/device/alarm-token` に用途
 * `hub-record` で、CoreS3 自身の鍵 (用途 `kiosk`) の署名を出して取る。cf-alc-recorder が WS 接続の
 * `X-Machine-Token` で受け、sub (`alarm:<fp>`) を `hub_measurements.device_id` に使う。
 *
 * **どの許可表にも入れない** (`device-data-proxy.ts` の表・recorder の `RECORDER_DEVICE_ROLES`・
 * `DEVICE_ROLES`)。この JWT 単独では何もできない。
 */
export const DEVICE_ROLE_HUB_RECORD = "device-hub-record";

/**
 * Chrome 拡張を入れたブラウザ (プロファイル単位) 用 role (ohishi-exp/ohishi-pwa)。
 * 拡張が `/device/pair/start` で pairing し、承認されたら credential を chrome.storage.local に保持する。
 * 拡張はこの credential で `/device/token` を取り、PWA の Worker へのリクエストにだけ付ける。
 *
 * **device-data-proxy の表には入れない** — この role の JWT が通るのは PWA の Worker だけで、
 * Worker は `BrowserDeviceEntrypoint.verify` (失効も毎回見る) で確かめる。pairing の扱い
 * (短い有効期限・承認依頼の通知・連打の抑止) は `lib/browser-device.ts`。
 */
export const DEVICE_ROLE_BROWSER = "device-browser";

/**
 * 会社の携帯の「遠隔サポート」アプリ (ippoan/AlcoholChecker の `:remote`) 用 role。`/device/pair/start` で登録し、
 * システム管理者が承認する。できるのは、自分の画面をシステム管理者に見せること (signaling の `screen-sys-` は
 * `device-` の role を受ける) だけ。**device-data-proxy の表には入れない**
 */
export const DEVICE_ROLE_PHONE_REMOTE = "device-phone-remote";

/** pairing / credential 発行で受理する device role の allowlist。 */
export const DEVICE_ROLES: ReadonlySet<string> = new Set([
  DEVICE_ROLE,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_DTAKO_INGEST,
  DEVICE_ROLE_DTAKO_RELAY,
  DEVICE_ROLE_CARINS_READER,
  DEVICE_ROLE_CAM_FLICKR,
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_PRINT,
  DEVICE_ROLE_GATEWAY,
  DEVICE_ROLE_TIMECARD,
  DEVICE_ROLE_BROWSER,
  DEVICE_ROLE_PHONE_REMOTE,
]);

/** `/device/hub-token` を mint できる role (拠点デバイスの相互認証、Refs #406)。 */
export const HUB_TOKEN_ELIGIBLE_ROLES: ReadonlySet<string> = new Set([
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_GATEWAY,
]);

/**
 * 端末に渡した JWT か。`aud` は device / hub / cam-relay などの端末用の token だけに付き、ブラウザの
 * session と dev-login の token には付かない。role も見るのは、`aud` が付く前に発行した分のため。
 * 画面・管理用の API は、これが true の token を受けない (alc-proxy・admin-proxy が使う)。
 */
export function isDeviceToken(claims: Readonly<Record<string, unknown>>): boolean {
  const { aud, role } = claims;
  return aud !== undefined || (typeof role === "string" && DEVICE_ROLES.has(role));
}

/**
 * 受け取った role 文字列を allowlist で検証して返す。未知 / 空は既定 (`DEVICE_ROLE`)。
 * device JWT の role は blast radius を決めるので、外部入力をそのまま信用せず必ず通す。
 */
export function normalizeDeviceRole(raw: unknown): string {
  return typeof raw === "string" && DEVICE_ROLES.has(raw) ? raw : DEVICE_ROLE;
}

/** KV に保管する device レコード。平文 secret は持たない。 */
export interface DeviceRecord {
  device_id: string;
  tenant_id: string;
  /** sha-256(device_secret) の hex。検証は hash 同士の定数時間比較で行う。 */
  secret_hash: string;
  /** 運用識別用ラベル (例: "ohishi-data smb-watch")。 */
  label: string;
  /**
   * device JWT に載せる role (blast radius)。旧レコードには無いので
   * `mintDeviceJwt` は `?? DEVICE_ROLE` で後方互換に倒す。
   */
  role?: string;
  /**
   * 開発用の鍵。この鍵で書いた記録は本番の記録簿に出ない。**発行時 (USB で鍵を書き込む時) に
   * 決まり、後から書き換える口は無い** — 切り替えは鍵の書き直し (旧 record は revoke)。
   * 未設定 = 非 dev。`token_kind=dev` の dev ログインとは別物。
   */
  dev_device?: boolean;
  /**
   * 拠点 ID (Refs #406)。`device-hub` / `device-gateway` の 1:1 束縛と
   * `/device/hub-token` の claim に使う。
   *
   * **既定は hub 自身の `device_id`** (2026-07-19 改訂): 拠点は物理的に
   * 1 hub = 1 site なので、`device-hub` credential は `createDeviceCredential`
   * が siteId 省略時に自動で `device_id` を site_id にする (人手採番不要)。
   * hub が交換され device_id が変われば site_id も変わり、GW 側の再ポイントで
   * 自然に追従する (「hub 交換 = 再接続」として扱う設計)。alc-app に将来
   * 拠点レジストリができた際は、その恒久 ID への置き換えを別途検討する。
   * 未設定の既存 (この改訂前に発行された) device-hub credential は
   * `/device/setup/site` や `/device/site/backfill` で事後付与する。
   */
  site_id?: string;
  /** 発行時刻 (unix 秒)。 */
  created_at: number;
  /** revoke 済みフラグ。true なら検証は常に失敗する。 */
  revoked: boolean;
}

/** KV binding だけを要求する env サブセット。 */
export interface DeviceKvEnv {
  AUTH_CONFIG: KVNamespace;
}

/** JWT 署名に要る env サブセット (`internal-jwt.ts` と同じ)。 */
export interface DeviceJwtEnv {
  JWT_SECRET: SecretBinding;
  WORKER_ENV: string;
}

/** pairing 発行結果。`device_secret` は平文で、この 1 回だけ呼び出し側に返る。 */
export interface NewDeviceCredential {
  device_id: string;
  device_secret: string;
  record: DeviceRecord;
}

/** crypto.getRandomValues ベースの base64url ランダムトークン。 */
function randomToken(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

/** sha-256 を hex 文字列で返す。 */
export async function sha256Hex(input: string | ArrayBuffer): Promise<string> {
  const bytes = typeof input === "string" ? TEXT_ENCODER.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * 新規 device credential を発行し KV に保管する。
 * 返り値の `device_secret` は平文で、発行時の 1 回だけ取得できる (KV には hash のみ)。
 */
export async function createDeviceCredential(
  env: DeviceKvEnv,
  tenantId: string,
  label: string,
  now: number,
  role: string = DEVICE_ROLE,
  siteId?: string,
  devDevice?: boolean,
): Promise<NewDeviceCredential> {
  const device_id = randomToken(16);
  const device_secret = randomToken(32);
  const normalizedRole = normalizeDeviceRole(role);
  // device-hub は 1 hub = 1 site が物理的な前提なので、siteId 省略時は自分の
  // device_id を site_id にする (人手採番不要、Refs #406 改訂)。gateway 等は
  // 対象 hub の device_id を明示的に渡す運用のため自動化しない。
  const resolvedSiteId = siteId ?? (normalizedRole === DEVICE_ROLE_HUB ? device_id : undefined);
  const record: DeviceRecord = {
    device_id,
    tenant_id: tenantId,
    secret_hash: await sha256Hex(device_secret),
    label,
    role: normalizedRole,
    ...(resolvedSiteId ? { site_id: resolvedSiteId } : {}),
    // 開発用の鍵は欄を立て、本番は欄ごと持たない (未設定 = 非 dev の表現を 1 つに保つ)。
    ...(devDevice === true ? { dev_device: true } : {}),
    created_at: now,
    revoked: false,
  };
  await env.AUTH_CONFIG.put(KV_PREFIX + device_id, JSON.stringify(record));
  return { device_id, device_secret, record };
}

/**
 * `createDeviceCredential` の label-aware 版 (Refs #495 PR2、kiosk 端末
 * re-pair 用)。同一 (tenant_id, label) で過去に発行した credential が
 * label 二次索引にあれば、新規 mint 前に revoke する。
 *
 * これにより「re-pair の度に旧 credential が dormant のまま残り続ける」
 * 問題を解消する — 索引が無かった旧 `createDeviceCredential` 単体呼び出し
 * (`/device/pair` browser flow 等) では蓄積していた。
 *
 * revoke 対象が既に無い/revoke 済みでも新規発行は続行する (冪等)。
 *
 * `devDevice` (開発用の鍵か、Refs ippoan/alc-app#387) は**明示されたときだけ**その値で書く。
 * 省略 (`undefined`) なら置き換え前の record の値を引き継ぐ (新規は非 dev) — 再認証で
 * 開発用の端末が黙って本番になることも、本番の端末が開発用になることも無い。
 * **既に失効している旧 record からは引き継がない** (新規と同じ非 dev): ラベル索引は失効しても
 * 残るので、引き継ぐと、開発用の端末を失効した後に同じラベルで登録した別の機体が黙って開発用になる。
 * 明示してよい呼び出し元かどうか (開発者の session か) の検査は呼び出し側の責務。
 */
export async function createDeviceCredentialReplacingLabel(
  env: DeviceKvEnv,
  tenantId: string,
  label: string,
  now: number,
  role: string = DEVICE_ROLE,
  siteId?: string,
  devDevice?: boolean,
): Promise<NewDeviceCredential> {
  const indexKey = labelIndexKey(tenantId, label);
  const previousDeviceId = await env.AUTH_CONFIG.get(indexKey);
  let carryDevDevice = false;
  if (previousDeviceId) {
    const previous = await getDeviceRecord(env, previousDeviceId);
    carryDevDevice = previous?.dev_device === true && previous.revoked !== true;
    await revokeDeviceCredential(env, previousDeviceId);
  }

  const cred = await createDeviceCredential(env, tenantId, label, now, role, siteId, devDevice ?? carryDevDevice);
  await env.AUTH_CONFIG.put(indexKey, cred.device_id);
  return cred;
}

/**
 * 既存 device credential (主に device-hub) に事後で site_id を付与する
 * (Refs #406: alc-app にまだ拠点レジストリが無いため、既に現場に出ている CoreS3
 * credential は provisioning 時ではなく事後 backfill で site_id を付ける)。
 * revoke 済み credential にも付与自体は許す (履歴保持のため forbid しない)。
 * 不在なら null。
 */
export async function setDeviceSiteId(
  env: DeviceKvEnv,
  deviceId: string,
  siteId: string,
): Promise<DeviceRecord | null> {
  const record = await getDeviceRecord(env, deviceId);
  if (!record) return null;
  record.site_id = siteId;
  await env.AUTH_CONFIG.put(KV_PREFIX + deviceId, JSON.stringify(record));
  return record;
}

/**
 * tenant に紐づく有効な (revoke されていない) device credential 一覧を
 * 発行日時降順で返す (Refs /device/setup の登録済み一覧)。
 * `includeRevoked: true` のときだけ失効済みも含める (既定 false。名前の表示用)。
 *
 * KV には tenant 二次索引が無いため `device:` prefix を全走査して filter する
 * (device 数は運用上小さい前提。list 上限 1000 keys を超える規模になったら
 * `device-tenant:<tenant>:` 二次索引の導入を検討する)。
 */
export async function listDeviceRecordsByTenant(
  env: DeviceKvEnv,
  tenantId: string,
  { includeRevoked = false }: { includeRevoked?: boolean } = {},
): Promise<DeviceRecord[]> {
  const listed = await env.AUTH_CONFIG.list({ prefix: KV_PREFIX, limit: 1000 });
  const records = await Promise.all(
    listed.keys.map((k) => getDeviceRecord(env, k.name.slice(KV_PREFIX.length))),
  );
  return records
    .filter((r): r is DeviceRecord => !!r && r.tenant_id === tenantId && (includeRevoked || !r.revoked))
    .sort((a, b) => b.created_at - a.created_at);
}

/** `listAllHubDeviceRecords` が返す最小限のフィールド (secret_hash 等の機微値は含めない)。 */
export interface HubDeviceRef {
  tenant_id: string;
  device_id: string;
}

/**
 * role=device-hub (CoreS3) の有効な device を tenant 横断で列挙する
 * (cf-alc-recorder cron の対象一覧、ippoan/alc-app#121 / #401)。
 *
 * `listDeviceRecordsByTenant` と同じ全走査 (device 数は運用上小さい前提)。
 * server-to-server 専用 (`GET /internal/hub-devices`) からのみ呼ばれるため、
 * 返り値は secret_hash / label を含まない最小限の参照だけに絞る。
 */
export async function listAllHubDeviceRecords(env: DeviceKvEnv): Promise<HubDeviceRef[]> {
  const listed = await env.AUTH_CONFIG.list({ prefix: KV_PREFIX, limit: 1000 });
  const records = await Promise.all(
    listed.keys.map((k) => getDeviceRecord(env, k.name.slice(KV_PREFIX.length))),
  );
  return records
    .filter((r): r is DeviceRecord => !!r && !r.revoked && r.role === DEVICE_ROLE_HUB)
    .map((r) => ({ tenant_id: r.tenant_id, device_id: r.device_id }));
}

/** device レコードを KV から読む。不在 / JSON 破損は null。 */
export async function getDeviceRecord(
  env: DeviceKvEnv,
  deviceId: string,
): Promise<DeviceRecord | null> {
  const raw = await env.AUTH_CONFIG.get(KV_PREFIX + deviceId);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as DeviceRecord;
  } catch {
    return null;
  }
}

/** `renameDeviceLabel` の結果。 */
export type RenameDeviceLabelResult =
  | { ok: true; record: DeviceRecord }
  | { ok: false; reason: "not_found" | "revoked" | "duplicate_label" };

/**
 * device の label を書き換え、label 二次索引を張り替える (Refs ippoan/alc-app-s3#352)。
 *
 * - record が無い・tenant 違い → `not_found` / 失効済み → `revoked`
 * - 新しい label の索引が**別の有効な** device (同じ tenant・未失効) を指していれば
 *   `duplicate_label`。失効済み・不在の device を指す索引は空きとして上書きする
 *   (索引は失効しても残るため。再発行でも同じ索引を上書きしている)
 * - 同じ label への改名は何も書かずに ok
 *
 * 書く順は「新索引 put → record put → 旧索引 delete」。途中で落ちても旧名・新名の
 * どちらかで必ず引ける (旧名で引けなくなる窓を作らない)。旧索引は自分を指すときだけ消す。
 */
export async function renameDeviceLabel(
  env: DeviceKvEnv,
  tenantId: string,
  deviceId: string,
  label: string,
): Promise<RenameDeviceLabelResult> {
  const record = await getDeviceRecord(env, deviceId);
  if (!record || record.tenant_id !== tenantId) return { ok: false, reason: "not_found" };
  if (record.revoked) return { ok: false, reason: "revoked" };
  if (record.label === label) return { ok: true, record };

  const newKey = labelIndexKey(tenantId, label);
  const holder = await env.AUTH_CONFIG.get(newKey);
  if (holder && holder !== deviceId) {
    const other = await getDeviceRecord(env, holder);
    if (other && other.tenant_id === tenantId && !other.revoked) return { ok: false, reason: "duplicate_label" };
  }

  const oldKey = labelIndexKey(tenantId, record.label);
  await env.AUTH_CONFIG.put(newKey, deviceId);
  record.label = label;
  await env.AUTH_CONFIG.put(KV_PREFIX + deviceId, JSON.stringify(record));
  if ((await env.AUTH_CONFIG.get(oldKey)) === deviceId) await env.AUTH_CONFIG.delete(oldKey);
  return { ok: true, record };
}

/** device を revoke する。存在して revoke できたら true、不在なら false。 */
export async function revokeDeviceCredential(
  env: DeviceKvEnv,
  deviceId: string,
): Promise<boolean> {
  const record = await getDeviceRecord(env, deviceId);
  if (!record) return false;
  record.revoked = true;
  await env.AUTH_CONFIG.put(KV_PREFIX + deviceId, JSON.stringify(record));
  return true;
}

/**
 * 長さ一致前提の定数時間比較 (hash は固定長 hex なので長さ差は即 false で良い)。
 * machine credential (`lib/machine-credential.ts`) の secret_hash 照合でも使う。
 */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * device_id + device_secret を検証し、有効なら DeviceRecord を返す。
 * 不在 / revoke 済み / secret 不一致はいずれも null (情報リークを避け区別しない)。
 */
export async function verifyDeviceCredential(
  env: DeviceKvEnv,
  deviceId: string,
  deviceSecret: string,
): Promise<DeviceRecord | null> {
  const record = await getDeviceRecord(env, deviceId);
  if (!record || record.revoked) return null;
  const hash = await sha256Hex(deviceSecret);
  if (!constantTimeEqual(hash, record.secret_hash)) return null;
  return record;
}

/** 通常の device JWT の `aud` (Refs #482)。`hub` / `cam-relay` と同じ作法で browser JWT と区別する。 */
export const DEVICE_JWT_AUDIENCE = "device";

/** device JWT の claims。introspect が読む tenant_id / role / env / exp を持つ。 */
export interface DeviceJwtClaims {
  sub: string;
  tenant_id: string;
  role: string;
  /**
   * 常に `"device"` (Refs #482)。**browser JWT と同じ `JWT_SECRET` で署名される**
   * ので、署名だけでは両者を区別できない。browser JWT 専用の route
   * (`/alc-proxy`) が「device 由来の token を弾く」判定に使える正のマーカーを
   * 持たせる。`hub-token` (`aud: "hub"`) / `cam-relay-token`
   * (`aud: "cam-relay"`) が既に取っている作法に揃える。
   *
   * browser JWT (`lib/access-token.ts` / `lib/dev-login.ts`) は `aud` を
   * 付けないので、`aud` の有無がそのまま「device 系かどうか」になる。
   */
  aud: typeof DEVICE_JWT_AUDIENCE;
  env: string;
  iat: number;
  exp: number;
  /**
   * 血圧計がボンドされているか (Refs #571)。`/device/alarm-token` が CoreS3 の署名
   * (nonce + ボンド状態) を検証できたときだけ `true`/`false` で載る。**claim が無い
   * (undefined) = 「不明」** — 古いファームの端末、または alarm 経路以外の device JWT。
   * `false` と「無い」を必ず区別できることが肝で、下流 (rust-alc-api) は「不明」を
   * 血圧必須側に倒す (`device-data-proxy.ts` はこの claim からヘッダを組み立てて転送する)。
   */
  bp_bonded?: boolean;
  /**
   * 開発用の鍵から出した token (登録簿の `dev_device`)。**true のときだけ載る**
   * (false / 未設定では claim 自体が無い)。`/device-data-proxy` が `X-Device-Dev` に写す。
   */
  dev_device?: boolean;
  [key: string]: unknown;
}

/**
 * device JWT を mint する (HS256 / JWT_SECRET)。`/auth/introspect` が
 * verifyJwt(JWT_SECRET, WORKER_ENV) + tenant_id + ACL で検証する。
 * `JWT_SECRET` 未設定なら throw (caller が 500 を返す前提)。
 *
 * claims には `aud: "device"` が入る (Refs #482)。browser JWT 専用の route が
 * device 由来 token を弾くための正のマーカーで、`aud` を読まない既存の受け口
 * (`/auth/introspect` / `/device-data-proxy` / `/ohishi-logi-proxy`) には影響しない。
 *
 * record は claims に載る 3 項目だけを要求する。`/device/alarm-token` (#551) は
 * device record を持たない端末 (警告デバイスの署名で認証した PC) 向けに、この 3 項目を
 * 組み立てて渡す。型引数にしてあるのは、DeviceRecord 全体を object literal で渡す
 * 既存の呼び出しが excess property check に掛からないようにするため。
 *
 * `opts.bpBonded` (Refs #571) は `bp_bonded` claim に載せるかどうか。`undefined` なら
 * claim 自体を付けない (「不明」)。既存の呼び出し (`/device/token`) は渡さないので
 * 影響しない。
 *
 * `opts.devDevice` は登録簿の `dev_device`。**`true` のときだけ** claim `dev_device: true`
 * を載せる (false / 未設定では claim 自体を付けない)。
 */
export async function mintDeviceJwt<R extends Pick<DeviceRecord, "device_id" | "tenant_id" | "role">>(
  env: DeviceJwtEnv,
  record: R,
  now: number,
  ttlSeconds: number = DEVICE_JWT_TTL_SECONDS,
  opts?: { bpBonded?: boolean; devDevice?: boolean },
): Promise<string> {
  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) {
    throw new Error("JWT_SECRET not configured");
  }
  const claims: DeviceJwtClaims = {
    sub: record.device_id,
    tenant_id: record.tenant_id,
    role: record.role ?? DEVICE_ROLE,
    aud: DEVICE_JWT_AUDIENCE,
    env: env.WORKER_ENV,
    iat: now,
    exp: now + ttlSeconds,
  };
  if (opts?.bpBonded !== undefined) claims.bp_bonded = opts.bpBonded;
  if (opts?.devDevice === true) claims.dev_device = true;
  return signHs256(claims, secret);
}

/** 空でない文字列であることを型ガード付きで判定する。 */
function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/**
 * device JWT を検証して claims を返す (`mintDeviceJwt` の逆、同じ `JWT_SECRET`)。
 *
 * `verifyJwt` (署名 + `exp` + `env` claim) に加えて **`aud === "device"` を要求する**のが
 * 肝で、これが無いと同じ secret で署名された browser JWT を device として受理してしまう
 * (`alc-proxy.ts` が逆向きに使っているのと同じマーカー、Refs #482)。
 *
 * `sub` (= device_id) / `tenant_id` / `role` が非空文字列であることまで確かめるので、
 * 呼び出し側は claims をそのまま権限判定に使える。いずれか欠ければ null (= 呼び出し側は 401)。
 * revoke 判定は KV を引く必要があるため**ここではしない** — `getDeviceRecord` を併用する。
 */
export async function verifyDeviceJwt(
  env: DeviceJwtEnv,
  token: string,
): Promise<DeviceJwtClaims | null> {
  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) return null;
  const payload = await verifyJwt(token, secret, env.WORKER_ENV);
  if (!payload) return null;
  if (payload.aud !== DEVICE_JWT_AUDIENCE) return null;
  if (!nonEmptyString(payload.sub)) return null;
  if (!nonEmptyString(payload.tenant_id)) return null;
  if (!nonEmptyString(payload.role)) return null;
  return payload as unknown as DeviceJwtClaims;
}

/** `/device/hub-token` の既定 TTL (60s)。GW/hub は必要な都度 nonce 付きで mint する。 */
export const HUB_TOKEN_TTL_SECONDS = 60;

/** `/device/hub-token` が発行する claims。`aud` で通常の device JWT と区別する。 */
export interface HubTokenClaims {
  sub: string;
  site_id: string;
  role: string;
  nonce: string;
  aud: "hub";
  env: string;
  iat: number;
  exp: number;
  [key: string]: unknown;
}

/** `/device/cam-relay-token` を mint できる role (拠点ゲートウェイのカメラ中継専用、Refs alc-gw-p4#2 / alc-app#129)。 */
export const CAM_RELAY_TOKEN_ELIGIBLE_ROLES: ReadonlySet<string> = new Set([
  DEVICE_ROLE_GATEWAY,
]);

/** `/device/cam-relay-token` の既定 TTL (1h)。device は再接続を挟まず持ち回すため hub-token より長く取る。 */
export const CAM_RELAY_TOKEN_TTL_SECONDS = 3600;

/** `/device/cam-relay-token` が発行する claims。`aud` で hub token と区別する。 */
export interface CamRelayTokenClaims {
  sub: string;
  site_id: string;
  role: string;
  aud: "cam-relay";
  env: string;
  iat: number;
  exp: number;
  [key: string]: unknown;
}

/**
 * site-scope の短命トークンを mint する共通ロジック (`mintHubToken` / `mintCamRelayToken` の実体)。
 * role が `eligibleRoles` に無い、または `record.site_id` が未設定なら null を返す
 * (呼び出し側は 403 相当を返す前提)。
 */
async function mintSiteScopedToken(
  env: DeviceJwtEnv,
  record: DeviceRecord,
  now: number,
  eligibleRoles: ReadonlySet<string>,
  aud: string,
  ttlSeconds: number,
  extraClaims?: Record<string, unknown>,
): Promise<string | null> {
  const role = record.role ?? DEVICE_ROLE;
  if (!eligibleRoles.has(role)) return null;
  if (!record.site_id) return null;

  const secret = await resolveSecret(env.JWT_SECRET);
  if (!secret) {
    throw new Error("JWT_SECRET not configured");
  }
  return signHs256(
    {
      sub: record.device_id,
      site_id: record.site_id,
      role,
      aud,
      env: env.WORKER_ENV,
      iat: now,
      exp: now + ttlSeconds,
      ...extraClaims,
    },
    secret,
  );
}

/**
 * hub token を mint する (HS256 / JWT_SECRET、`mintDeviceJwt` と同じ鍵)。
 * `record.role` が `HUB_TOKEN_ELIGIBLE_ROLES` (device-hub / device-gateway) に
 * 含まれない、または `record.site_id` が未設定なら null を返す (呼び出し側は
 * 403 相当を返す前提)。nonce は呼び出し元 (相手デバイス) が指定したものをそのまま
 * claim に束縛し、平文 LAN 上でも再生不能にする (site-device-auth-project 設計)。
 */
export async function mintHubToken(
  env: DeviceJwtEnv,
  record: DeviceRecord,
  nonce: string,
  now: number,
  ttlSeconds: number = HUB_TOKEN_TTL_SECONDS,
): Promise<string | null> {
  return mintSiteScopedToken(env, record, now, HUB_TOKEN_ELIGIBLE_ROLES, "hub", ttlSeconds, { nonce });
}

/**
 * カメラ中継 (cf-alc-signaling の DO へ device 役として接続する) 用の token を mint する
 * (HS256 / JWT_SECRET、`mintHubToken` と同じ鍵)。`record.role` が
 * `CAM_RELAY_TOKEN_ELIGIBLE_ROLES` (device-gateway) に含まれない、または
 * `record.site_id` が未設定なら null (呼び出し側は 403 相当を返す前提)。
 * hub token と異なり相手デバイスと直接やり取りしないため nonce は不要
 * (TLS 越しの cloud DO への Bearer header であり LAN 上の再生耐性は不要)。
 */
export async function mintCamRelayToken(
  env: DeviceJwtEnv,
  record: DeviceRecord,
  now: number,
  ttlSeconds: number = CAM_RELAY_TOKEN_TTL_SECONDS,
): Promise<string | null> {
  return mintSiteScopedToken(env, record, now, CAM_RELAY_TOKEN_ELIGIBLE_ROLES, "cam-relay", ttlSeconds);
}

async function signHs256(payload: Record<string, unknown>, secret: string): Promise<string> {
  const header = { alg: "HS256", typ: "JWT" };
  const headerSegment = base64UrlEncodeJson(header);
  const payloadSegment = base64UrlEncodeJson(payload);
  const signingInput = `${headerSegment}.${payloadSegment}`;
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(signingInput));
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function base64UrlEncodeJson(obj: unknown): string {
  return base64UrlEncode(TEXT_ENCODER.encode(JSON.stringify(obj)));
}

function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
