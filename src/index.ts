import { handleLoginPage } from "./handlers/login-page";
import { handleGoogleRedirect } from "./handlers/google-redirect";
import { handleGoogleCallback } from "./handlers/google-callback";
import { handleEgovRedirect } from "./handlers/egov-redirect";
import { handleEgovCallback } from "./handlers/egov-callback";
import { handleGhapiRedirect } from "./handlers/ghapi-redirect";
import { handleGhapiCallback } from "./handlers/ghapi-callback";
import { handleLineworksRedirect } from "./handlers/lineworks-redirect";
import { handleLineworksCallback } from "./handlers/lineworks-callback";
import { handleLineRedirect } from "./handlers/line-redirect";
import { handleLineCallback } from "./handlers/line-callback";
import { handleLineSelectTenant } from "./handlers/line-select-tenant";
import { handleAdminSsoPage, handleAdminSsoCallback } from "./handlers/admin-sso";
import { handleAdminUsersPage, handleAdminUsersCallback } from "./handlers/admin-users";
import { handleSsoList, handleSsoUpsert, handleSsoDelete } from "./handlers/api-sso";
import { handleAdminLineUsersPage, handleAdminLineUsersCallback } from "./handlers/admin-line-users";
import { handleLineUsersList, handleLineUserDelete } from "./handlers/api-line-users";
import { handleBotConfigList, handleBotConfigUpsert, handleBotConfigDelete, handleBotConfigExport } from "./handlers/api-bot-config";
import { handleMyOrgs } from "./handlers/api-my-orgs";
import { handleAlcProxy } from "./handlers/alc-proxy";
import { handleAlcInternalProxy } from "./handlers/alc-internal-proxy";
import { handleDeviceDataProxy } from "./handlers/device-data-proxy";
import { handleDeviceNotify } from "./handlers/device-notify";
import { handleOhishiLogiProxy } from "./handlers/ohishi-logi-proxy";
import { handleCfFlickrCamWorkerProxy } from "./handlers/cf-flickr-cam-worker-proxy";
import { handleAdminNotifyApi } from "./handlers/admin-notify-api";
import { handleMachineCredentials, MACHINE_CRED_API_PATH } from "./handlers/api-machine-credentials";
import { handleMachineRelay } from "./handlers/machine-relay";
import {
  handleRichMenuList, handleRichMenuCreate, handleRichMenuDelete,
  handleRichMenuImageUpload, handleRichMenuDefaultSet, handleRichMenuDefaultDelete,
} from "./handlers/api-rich-menu";
import { handleAdminRichMenuPage, handleAdminRichMenuCallback } from "./handlers/admin-rich-menu";
import { handleTopPage } from "./handlers/top-page";
import { handleAuthCallback } from "./handlers/auth-callback";
import { handleHealthProxy } from "./handlers/health";
import { handleHealthOAuth } from "./handlers/health-oauth";
import { handleSecretFingerprint } from "./handlers/health-fingerprints";
import {
  handleUsersList, handleInvitationsList, handleInviteUser,
  handleDeleteInvitation, handleDeleteUser, handleUserRolesList, handleUserRoleSet,
} from "./handlers/api-users";
import { handleLogout } from "./handlers/logout";
import { handleDeskSessionEnd, handleDeskSessionToken } from "./handlers/desk-session";
import { BT_PHONE } from "./lib/desk-session";
import { handleLogoutReturn } from "./handlers/logout-return";
import { handleJoinPage } from "./handlers/join-page";
import { handleJoinDone } from "./handlers/join-callback";
import { handleRedirect } from "./handlers/redirect";
import { handleAdminRequestsPage, handleAdminRequestsCallback } from "./handlers/admin-requests";
import { handleAdminNotifyPage, handleAdminNotifyCallback } from "./handlers/admin-notify";
import {
  handleAccessRequestCreate, handleAccessRequestList,
  handleAccessRequestApprove, handleAccessRequestDecline,
} from "./handlers/api-access-requests";
import { corsPreflight } from "./lib/errors";
import { handleLineworksHook } from "./handlers/lineworks-webhook";
import { handleLineWebhook } from "./handlers/line-webhook";
import { handleMcpAsMetadata } from "./handlers/mcp-as-metadata";
import { handleOidcJwks } from "./handlers/oidc-jwks";
import { handleOidcDiscovery } from "./handlers/oidc-discovery";
import { handleOidcAuthorize } from "./handlers/oidc-authorize";
import { handleOidcToken } from "./handlers/oidc-token";
import { handleOidcUserinfo } from "./handlers/oidc-userinfo";
import { handleMcpResourceMetadata } from "./handlers/mcp-resource-metadata";
import { handleMcpDeviceAuthorization } from "./handlers/mcp-device-authorization";
import { handleMcpDevicePage } from "./handlers/mcp-device-page";
import { handleMcpDeviceVerify } from "./handlers/mcp-device-verify";
import { handleMcpDeviceProceed } from "./handlers/mcp-device-proceed";
import { handleMcpDeviceCallback } from "./handlers/mcp-device-callback";
import { handleMcpToken } from "./handlers/mcp-token";
import { handleMcpIntrospect } from "./handlers/mcp-introspect";
import { handleAuthIntrospect } from "./handlers/auth-introspect";
import { handleInternalHubDevices } from "./handlers/internal-hub-devices";
import {
  handleInternalAlarmKeyLabel,
  handleInternalAlarmKeyPrinter,
  handleInternalAlarmKeyRename,
  handleInternalDeviceLabelRename,
  handleInternalDeviceLabels,
} from "./handlers/internal-device-labels";
import { handleInternalPrinterModelGet, handleInternalPrinterModelPost } from "./handlers/printer-models";
import { handleMcpJwtPickup } from "./handlers/mcp-jwt-pickup";
import { handleMcpRelayConnect } from "./handlers/mcp-relay-connect";
import { handleMcpRelayBridge, handleMcpRelaySse } from "./handlers/mcp-relay-bridge";
import { handleMcpRegister } from "./handlers/mcp-register";
import { handleMcpAuthorize } from "./handlers/mcp-authorize";
import {
  handleDevicePair,
  handleDevicePairInternal,
  handleDeviceToken,
  handleDeviceRevoke,
  handleDeviceHubToken,
  handleDeviceCamRelayToken,
  handleDeviceIntrospect,
  handleDeviceSiteBackfill,
} from "./handlers/device";
import {
  handleDevicePairStart,
  handleDevicePairApprovePage,
  handleDevicePairApprove,
  handleDevicePairToken,
} from "./handlers/device-pair";
import { handleBrowserDevicesPage, handleBrowserDeviceRevoke } from "./handlers/browser-devices";
import { handleDeviceClaimTicket } from "./handlers/device-claim-ticket";
import { handleDevicePhoneShareToken } from "./handlers/device-phone-share-token";
import { handleDevicePhoneContacts } from "./handlers/device-phone-contacts";
import { handleDevicePhoneStatus } from "./handlers/device-phone-status";
import { handleDevicePhoneSupportToken } from "./handlers/device-phone-support-token";
import {
  handleDeviceSetupPage,
  handleDeviceSetupPair,
  handleDeviceSetupList,
  handleDeviceSetupOta,
  handleDeviceSetupOtaStatus,
  handleDeviceSetupSerialOta,
  handleDeviceSetupConnected,
  handleDeviceSetupEvents,
  handleDeviceSetupVersion,
  handleDeviceSetupBattery,
  handleDeviceSetupGw,
  handleDeviceSetupBus5v,
  handleDeviceSetupBpStatus,
  handleDeviceSetupBpUnbond,
  handleDeviceSetupReboot,
  handleDeviceSetupSite,
  handleDeviceSetupLatest,
} from "./handlers/device-setup";
import { handleDeviceSetupC6Page, handleDeviceSetupVeinPage } from "./handlers/device-setup-vein";
import {
  handleMakerCertificationAttachment,
  handleMakerCertificationData,
  handleMakerCertificationForm,
  handleMakerCertificationPage,
  handleMakerCertificationOverviewSave,
  handleMakerCertificationSave,
} from "./handlers/maker-certification";
import {
  handleAlarmKeyRegister,
  handleAlarmKeyList,
  handleAlarmKeyRevoke,
  handleAlarmKeyRename,
  handleAlarmKeyPrinter,
} from "./handlers/alarm-key";
import { handleDeviceAlarmNonce, handleDeviceAlarmToken } from "./handlers/device-alarm-token";
import { handlePrintTestPdf } from "./handlers/print-test";
import { handleMcpAuthCallback } from "./handlers/mcp-auth-callback";
import { handleMcpAuthCallbackGoogle } from "./handlers/mcp-auth-callback-google";
import { handleMcpPairNew } from "./handlers/mcp-pair-new";
import { handleMcpPairClaim } from "./handlers/mcp-pair-claim";
import { handleMcpPairCallback } from "./handlers/mcp-pair-callback";
import { handleMcpPairGrant } from "./handlers/mcp-pair-grant";
import { handleMcpPairGrantViaGithub } from "./handlers/mcp-pair-grant-via-github";
import { handleMcpPairGrantViaOat } from "./handlers/mcp-pair-grant-via-oat";
import { handleMcpPairRegisterViaGithubComment } from "./handlers/mcp-pair-register-via-github-comment";
import { handleMcpTools } from "./handlers/mcp-tools";
import { handleMcpShot } from "./handlers/mcp-shot";
import { handleFilingUpload } from "./lib/filing-upload";
import { handleDevLoginToken } from "./handlers/dev-login-token";
import { CI_STAGING_TOKEN_PATH, handleCiStagingToken } from "./handlers/ci-staging-token";
import { handleMcpRevoke } from "./handlers/mcp-revoke";
import { handleGithubWebhook } from "./handlers/github-webhook";
import { handleMcpElevateStart, handleMcpElevateCallback } from "./handlers/mcp-elevate";
import { handleMcpAdminExec } from "./handlers/mcp-admin-exec";
import { handleDashboardBranchProtection } from "./handlers/dashboard-branch-protection";
import {
  handleApiDashboardListRepos,
  handleApiDashboardApplyProtection,
  handleApiDashboardRemoveProtection,
  handleApiDashboardFixRepoSettings,
} from "./handlers/api-dashboard-branch-protection";
export { LineworksWebhookDO } from "./durable_objects/lineworks-webhook-do";
export { McpSession } from "./durable_objects/mcp-session-do";
export { AlarmNonceDO } from "./durable_objects/alarm-nonce-do";
// issue #483: service binding 越しにしか呼べない内部 RPC の口。
// `[[services]] entrypoint = "InternalEntrypoint"` から解決されるので、
// **main module (ここ) から named export されている必要がある**。
// `export default { fetch }` (下) の挙動には一切影響しない — 追加だけ。
export { InternalEntrypoint } from "./internal-entrypoint";
// ohishi-exp/smb-watch#14: smb Worker 専用の RPC の口 (`ingestFile` / `notify`)。
// InternalEntrypoint と別 class にして、binding ごとに呼べるメソッドを分ける。
export { SmbIngestEntrypoint } from "./smb-ingest-entrypoint";
export { TimecardPdfWatchEntrypoint } from "./timecard-pdf-watch-entrypoint";
// ohishi-exp/rust-ichibanboshi#322: 給与大臣 Worker (ichibanboshi-kyuyo) と
// relay (dtako-scraper-relay) が呼ぶ認可の口 (`authorize`)。これも binding ごとに呼べるメソッドを閉じるため別 class。
export { KyuyoAuthEntrypoint } from "./kyuyo-auth-entrypoint";
// ohishi-exp/rust-ichibanboshi#322: 勤怠 Worker (ichibanboshi-kintai) 専用の alc 読みの口
// (`dtakoEtags` / `dtakoEvents`)。InternalEntrypoint の FORWARDABLE_PATHS を広げないため別 class。
export { KintaiAlcEntrypoint } from "./kintai-alc-entrypoint";
// ohishi-exp/rust-leave-worker#1: 機械用資格情報 (複合機の Basic) のチケットの口
// (`issueTicket` / `verifyTicket`)。nuxt-leave・rust-leave-worker・rust-fuel-worker と、nuxt-dtako-admin の `/dav/**`
// (etc-scan、ohishi-exp/nuxt-dtako-admin#1287) の binding だけが呼ぶので別 class。
export { MachineCredentialEntrypoint } from "./machine-credential-entrypoint";
// issue #691: /mcp/google-gcp でログインした人の GCP アクセストークンを consumer
// (secrets-inventory) に渡す口 (`accessToken`)。binding_jwt だけで取れる公開口にしないため RPC。
export { GoogleGcpTokenEntrypoint } from "./google-gcp-token-entrypoint";
// ippoan/rust-alc-api#680 (W6b-b): alc-devices-worker の kiosk 端末の再ペアリングが credential を発行する口 (`pairInternal`)。
// 共有の秘密を持たない binding だけが呼べるよう別 class。
export { DevicePairEntrypoint } from "./device-pair-entrypoint";
export { BrowserDeviceEntrypoint } from "./browser-device-entrypoint";
// ippoan/alc-vein-worker#53: alc-vein-worker の指静脈の日報が端末の名前 (label) を引く口 (`labelsInternal`)。
// 共有の秘密を持たない binding (本番だけ) が呼ぶので別 class。返すのは id と label だけ。
export { DeviceLabelsEntrypoint } from "./device-labels-entrypoint";
// ippoan/rust-alc-api#680 (W8c-2): alc-notify-worker が alc-redact (Cloud Run) の黒塗りと抽出を呼ぶ口 (`redact` / `extract`)。
// nuxt-dtako-admin も ETC カード発行明細書の OCR (`extractEtcCard`) で呼ぶ (ohishi-exp/nuxt-dtako-admin#1287)。
// alc-carins-worker も車両の書類の登録番号の読み取り (`extractVehicleDocument`) で呼ぶ (ippoan/nuxt-vehicle-maintenance#16)。
// ID token を作る SA の鍵を notify-worker に配らないため。body が ArrayBuffer なので既存の class と分ける。
export { AlcRedactEntrypoint } from "./alc-redact-entrypoint";
// ippoan/nuxt-vehicle-maintenance#16: 複合機の etc-scan の宛先に届いた、ETC の明細書でない PDF を車両の書類として取り込む口
// (`importVehicleDocument`)。nuxt-dtako-admin の `/dav/**` の binding だけが呼ぶので別 class。tenant はチケットから決める。
export { VehicleDocumentEntrypoint } from "./vehicle-document-entrypoint";

import type { SecretBinding } from "./lib/secret";
import type { BrowserWorker } from "@cloudflare/puppeteer";

/** `env-sensor` の `Alc` のうち、ここで呼ぶ口 (ippoan/env-sensor `src/index.ts` と揃える)。時刻は epoch ms */
export interface EnvSensorRpc {
  devices(tenantId: string): Promise<Array<{ id: string; name: string; last_seen_at: number | null }>>;
  /** 校正済みの [時刻, 温度, 湿度, 気圧]。`stepMs` ごとの平均。端末が無ければ null */
  history(tenantId: string, id: string, from: number, to: number, stepMs: number): Promise<
    Array<[number, number | null, number | null, number | null]> | null
  >;
}

export interface Env {
  /** Refs #206: `.dev.vars` 由来 prod secret 一式を CF Secrets Store binding に移行
   *  (PR #205)。`string` (vitest / `wrangler dev`) と `SecretsStoreSecret`
   *  (`.get()` 持ち) の両形態を `resolveSecret()` で `string | null` に正規化して
   *  使う。直接 `env.X` を string として読むと `[object Fetcher]` が漏れる。 */
  GOOGLE_CLIENT_ID: SecretBinding;
  GOOGLE_CLIENT_SECRET: SecretBinding;
  OAUTH_STATE_SECRET: string;
  AUTH_WORKER_ORIGIN: string;
  /** issue #433: JWT の `token_kind` claim が `"dev"` (dev-login、issue #423)
   *  の token で `/alc-proxy` に非 GET/HEAD/OPTIONS が来た時に許可する backend
   *  path prefix (comma-sep)。空/未設定 = 非GET全拒否 (fail-closed)。唯一の
   *  source of truth — consumer 側 (`@ippoan/auth-client` の
   *  `devLoginWriteAllowlist`) は将来的に冗長になる想定。 */
  ALC_PROXY_DEV_WRITE_ALLOWLIST?: string;
  VERSION: string;
  WORKER_ENV: string;
  /** `"true"` のとき admin proxy 等が網羅ログ (verify 結果 / 注入 claims / rust 応答) を
   *  emit する。staging の [vars] でのみ有効化 (Refs rust-alc-api#434 admin 401 調査)。 */
  DEBUG?: string;
  /** 機械用資格情報 (`lib/machine-credential.ts`) の KV の key に入れる環境名 (top-level `"prod"` /
   *  `[env.staging.vars]` `"staging"`)。`AUTH_CONFIG` は両 env で同じ namespace なので、これで分ける。
   *  未設定なら資格情報の発行・照合・チケットは全部失敗側に倒れ、管理 API は 503
   *  (Cloud Run 退避は W9 で撤去。Refs ohishi-exp/rust-leave-worker#1)。 */
  MACHINE_CRED_ENV?: string;
  /** staging の CI 用 dev token の発行口 (`handlers/ci-staging-token.ts`、Refs ippoan/ci-dashboard#520) の設定。
   *  `[env.staging.vars]` にだけ置く。どれか欠けたら (= 本番) 口は 404。
   *  `CI_TOKEN_ALLOWED_REPOS` は GitHub の `owner/name` のカンマ区切り (owner は `ippoan` に限る)、
   *  `CI_TOKEN_AUDIENCE` は OIDC ID token の `aud`、残りは発行する dev token の tenant / sub / email / role。 */
  CI_TOKEN_ALLOWED_REPOS?: string;
  CI_TOKEN_AUDIENCE?: string;
  CI_TOKEN_TENANT_ID?: string;
  CI_TOKEN_SUBJECT?: string;
  CI_TOKEN_EMAIL?: string;
  CI_TOKEN_ROLE?: string;
  AUTH_CONFIG: KVNamespace;
  /** HS256 JWT secret, shared with rust-alc-api. Used by /top to verify the
   *  `logi_auth_token` cookie before serving the page. Missing → /top
   *  redirects everyone to /login (fail-closed).
   *  Refs #206: Secrets Store binding 化済。`resolveSecret()` 経由でアクセス。 */
  JWT_SECRET: SecretBinding;
  /** rust-alc-api#434 step 3 (方式 B): run.invoker SA key (JSON)。`/alc-proxy/*`
   *  が Google OIDC ID token を mint して Cloud Run IAM lockdown 後の
   *  rust-alc-api に到達するために使う。Secrets Store binding、未設定なら
   *  `/alc-proxy` は 503 (fail-closed)。auth-worker のみ bind (SA key 集約)。 */
  ALC_API_PROXY_SA_KEY?: SecretBinding;
  /** ohishi-logi (Cloud Run、無状態 camera fetcher) の origin。`/ohishi-logi-proxy/*`
   *  が forward 先として使う。未設定なら 503 (fail-closed)。Refs
   *  ohishi-exp/ohishi-logi#1。新規 GCP project 確定後に投入する (2026-07-08
   *  時点は未デプロイのため未設定)。 */
  OHISHI_LOGI_ORIGIN?: string;
  /** alc-redact (Cloud Run、IAM の invoker で守る) の service URL。`AlcRedactEntrypoint` が
   *  aud = この値の ID token を `ALC_API_PROXY_SA_KEY` で mint して呼ぶ。未設定なら 503
   *  `redact_unconfigured` (fail-closed)。Refs ippoan/rust-alc-api#680 (W8c-2)。 */
  ALC_REDACT_ORIGIN?: string;
  /** `/ohishi-logi-proxy/*` が Google OIDC ID token を mint して Cloud Run IAM
   *  lockdown 後の ohishi-logi に到達するための run.invoker SA key (JSON)。
   *  ALC_API_PROXY_SA_KEY とは別の SA (ohishi-logi service 限定の run.invoker
   *  のみ付与、blast radius を分離)。Secrets Store binding、未設定なら
   *  `/ohishi-logi-proxy` は 503 (fail-closed)。 */
  OHISHI_LOGI_PROXY_SA_KEY?: SecretBinding;
  /** `/cf-flickr-cam-worker-proxy/*` の forward 先 (service binding)。
   *  Flickr OAuth1.0a callback (ブラウザ経由リダイレクト) と運用者向け UI だけを
   *  公開するための唯一の到達経路。cf-flickr-cam-worker 自体は `workers_dev: false`
   *  で完全非公開 (Refs ippoan/cf-flickr-cam-worker#3, #4)。SA key/OIDC 不要
   *  (Cloud Run ではなく同じ Cloudflare account 内 Worker 間の service binding)。
   *  未 bind なら `/cf-flickr-cam-worker-proxy/*` は 503 (fail-closed)。 */
  CF_FLICKR_CAM_WORKER?: Fetcher;
  /** rust-alc-api 移行先 vein worker (`alc-vein`) への service binding。定義されている時だけ
   *  `/api/vein/*` を alc-proxy / device-data-proxy が Cloud Run でなくここへ流す
   *  (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_VEIN?: Fetcher;
  /** rust-alc-api 移行先 dtako worker (`alc-dtako`) への service binding。定義されている時だけ
   *  `lib/alc-backend-route.ts` の表の行 (zip のアップロードと CSV の分割の口) を Cloud Run でなく
   *  ここへ流す。未定義なら 404。 */
  ALC_DTAKO?: Fetcher;
  /** 勤怠申請の worker (`rust-leave-worker`) への service binding。定義されている時だけ
   *  `/api/leave/*` を alc-proxy (画面用) が Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。
   *  未定義なら 404。 */
  ALC_LEAVE?: Fetcher;
  /** 点呼簿の worker (`rust-tenko-book-worker`) への service binding。定義されている時だけ
   *  `/api/tenko-book/*` を alc-proxy (画面用) がここへ流す (`lib/alc-backend-route.ts`)。
   *  未定義なら 404 (Refs ohishi-exp/nuxt-tenko-book#1)。 */
  ALC_TENKO_BOOK?: Fetcher;
  /** 休暇申請の画面 (`nuxt-leave`) への service binding。機械の入口 `/m/leave-scan/*`
   *  (`handlers/machine-relay.ts`) が、機械用資格情報の Basic を照合したあと `/dav/*` へ中継する。
   *  未定義なら `/m/leave-scan/*` は Basic が通っても 503 (Refs ohishi-exp/rust-leave-worker#1)。 */
  LEAVE_APP?: Fetcher;
  /** dtako 管理画面 (`dtako-admin` = ohishi-exp/nuxt-dtako-admin) への service binding。機械の入口 `/m/etc-scan/*`
   *  (`handlers/machine-relay.ts`) が、機械用資格情報の Basic を照合したあと `/dav/*` へ中継する。
   *  未定義なら `/m/etc-scan/*` は Basic が通っても 503 (Refs ohishi-exp/nuxt-dtako-admin#1287)。 */
  DTAKO_APP?: Fetcher;
  /** LINE WORKS の worker (`alc-lineworks`) への service binding。Client Secret と Private Key を扱うのは
   *  この worker だけ。`/api/internal/lineworks/send` (alc-internal-proxy と端末通知) を Cloud Run でなく
   *  ここへ流し (`lib/alc-backend-route.ts`)、Rich Menu と MCP の `lineworks_get` は access token を
   *  ここから取る (`lib/lineworks-bot-creds.ts`)。未定義なら送信は 404、token は取れない。 */
  ALC_LINEWORKS?: Fetcher;
  /** notify の worker (`alc-notify`) への service binding。定義されている時だけ、`/api/notify/` の宛先・グループ・
   *  LINE の設定・LINE WORKS のトークルームとメンバー・配信の口を、alc-proxy (画面用) と admin-notify-api・
   *  api-line-users (管理画面用) が Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。
   *  未定義なら 404。 */
  ALC_NOTIFY?: Fetcher;
  /** trouble の worker (`alc-trouble`) への service binding。定義されている時だけ、`/api/trouble/` の全部の口を alc-proxy (画面用) が、
   *  予約の発火 `/api/internal/trouble/schedules/{id}/fire` を alc-internal-proxy (内部用) が Cloud Run でなくここへ流す
   *  (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_TROUBLE?: Fetcher;
  /** 測定の worker (`alc-measurements`) への service binding。定義されている時だけ、`/api/measurements` 系の 7 口と
   *  `/api/upload/{face-photo,blow-video,report-audio}` を alc-proxy (画面用) と device-data-proxy (端末用) が Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_MEASUREMENTS?: Fetcher;
  /** 拠点カメラの SD 録画の切り出しの worker (`alc-cam-sd-ingest`、ippoan/alc-cam の ingest/) への service binding。
   *  定義されている時だけ、`/api/cam-clips/*` を alc-proxy (画面用) がここへ流す (`lib/alc-backend-route.ts`)。
   *  未定義なら 404。 */
  ALC_CAM_CLIPS?: Fetcher;
  /** 車検証・車両整備の worker (`alc-carins`、ippoan/alc-carins-worker) への service binding。定義されている時だけ、
   *  `/api/car-inspections/`・`/api/files`・`/api/nfc-tags/`・`/api/maintenance/` を alc-proxy (画面用)・device-data-proxy
   *  (端末用)・SmbIngest (RPC) が Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_CARINS?: Fetcher;
  /** 物品・携行品・伝達事項・指導記録の worker (`alc-records`、ippoan/alc-records-worker) への service binding。定義されている時だけ、
   *  `/api/items/`・`/api/item-files/`・`/api/carrying-items/`・`/api/communication-items/`・`/api/guidance-records/` を
   *  alc-proxy (画面用) が、`/api/carrying-items` を device-data-proxy (端末用) も Cloud Run でなくここへ流す
   *  (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_RECORDS?: Fetcher;
  /** 社員・タイムカードの worker (`alc-people`、ippoan/alc-people-worker) への service binding。定義されている時だけ、
   *  `/api/timecard/` を alc-proxy (画面用)・device-data-proxy (端末用)・InternalEntrypoint (RPC) が Cloud Run でなく
   *  ここへ流す (`lib/alc-backend-route.ts`)。未定義なら 404。 */
  ALC_PEOPLE?: Fetcher;
  /** 端末の登録・管理の worker (`alc-devices`、ippoan/alc-devices-worker) への service binding。定義されている時だけ、
   *  端末の管理・登録・報告の口 (W6b-a) を alc-proxy・device-data-proxy・alc-internal-proxy (登録の受け取り) が、
   *  `pairing-tenant` の問い合わせ (`lib/alc-internal.ts`) が Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。
   *  未定義なら 404。 */
  ALC_DEVICES?: Fetcher;
  /** 点呼の worker (`alc-tenko`、ippoan/alc-tenko-worker) への service binding。定義されている時だけ、
   *  点呼の読み取りと管理の口 (W7a) を alc-proxy・device-data-proxy・alc-internal-proxy (点呼の電話の登録・点呼) が
   *  Cloud Run でなくここへ流す (`lib/alc-backend-route.ts`)。点呼のセッション (W7b) は回さない。未定義なら 404。 */
  ALC_TENKO?: Fetcher;
  /** 燃料の worker (`rust-fuel-worker`、Refs yhonda-ohishi/nginx#814) への service binding。定義されている時だけ、
   *  `/api/fuel/*` を alc-proxy (画面用) が Cloud Run でなくここへ流し (`lib/alc-backend-route.ts`)、機械の入口
   *  `/m/fuel-utran/*` (`handlers/machine-relay.ts`) が Basic を照合したあと `/machine/fuel-utran/*` へ中継する。
   *  未定義なら `/api/fuel/*` は 404、`/m/fuel-utran/*` は Basic が通っても 503。 */
  FUEL_WORKER?: Fetcher;
  /** 環境センサーの worker (`env-sensor`) の RPC `Alc` への service binding。MCP `env_sensor_history` だけが呼ぶ。
   *  未定義 (staging) なら error を返す。 */
  ENV_SENSOR?: EnvSensorRpc;
  /** alc-auth-worker (`ippoan/alc-auth-worker`) への service binding。機械用資格情報
   *  (`lib/machine-credential.ts`) の表 `alc_api.machine_credentials` を内部口
   *  (`X-Internal-Shared-Secret` 付き) で読み書きする。未定義なら資格情報の発行・一覧・失効・照合は
   *  全部失敗側 (fail-closed。Refs ohishi-exp/rust-leave-worker#1)。 */
  ALC_AUTH?: Fetcher;
  /** `"1"` で、ログインの内部口 (`lib/alc-internal.ts` の sso-config・user の upsert・refresh-token・
   *  LINE の受信者) を Cloud Run でなく alc-auth-worker (`ALC_AUTH`) へ向ける。`ALC_AUTH` か
   *  `INTERNAL_SHARED_SECRET` が無ければ 404 (Cloud Run 退避は W9 で撤去。Refs ohishi-exp/rust-leave-worker#1)。 */
  ALC_AUTH_LOGIN?: string;
  /** `"1"` で、`/api/auth/me`・`/api/auth/logout`・`/api/my-orgs` を alc-auth-worker (`ALC_AUTH`) の内部口から
   *  組んで答える (`lib/alc-session.ts`)。本番・staging の両方に置く。無い・`ALC_AUTH`/secret が無ければ 404
   *  (Cloud Run 退避は W9 で撤去。Refs ohishi-exp/rust-leave-worker#1)。 */
  ALC_AUTH_SESSION?: string;
  /** cf-alc-recorder (CoreS3 測定データ WS 受口) への service binding。
   *  `/device/setup` の OTA トリガ/進捗ポーリングが recorder の内部 HTTP API
   *  (`Authorization: <INTERNAL_SHARED_SECRET>`) を叩く。未 bind なら OTA 系は
   *  503 (fail-closed)。 */
  ALC_RECORDER?: Fetcher;
  /** rust-alc-api#434 lockdown cutover フラグ。`"1"` で internal-auth 呼び出し
   *  (`lib/alc-internal.ts`) を HS256 internal JWT → Google OIDC (aud=alc-api-internal) mint に
   *  切替える。allUsers 削除 + Cloud Run `--add-custom-audiences=alc-api-internal` + rust 側
   *  dual-accept deploy が揃ってから立てる (それまでは未設定 = HS256 のまま、非破壊)。 */
  INTERNAL_AUTH_OIDC?: string;
  /** e-Gov (Keycloak) OAuth — all optional; handlers return 503 if unset. */
  EGOV_CLIENT_ID?: string;
  EGOV_CLIENT_SECRET?: string;
  EGOV_AUTH_BASE?: string;
  /** JSON map of github-org → allowlisted tenant_ids. Example:
   *  `{"ohishi-exp":["<uuid-1>","<uuid-2>"]}`.
   *  Missing / malformed → deny all ohishi-exp access (fail-closed). */
  TENANT_ACL?: string;
  /** JSON map of github-org → allowlisted user emails (lowercase). Example:
   *  `{"ohishi-exp":["alice@example.com"]}`.
   *  OR-composed with TENANT_ACL: a request is allowed if *either* the
   *  tenant_id or the email is in its org's allowlist. Useful when the
   *  tenant_id is not stable (e.g. staging DB with volatile UUIDs). */
  USER_ACL?: string;
  /** JSON config for per-app tenant ACL with optional global email bypass.
   *  Example:
   *  ```
   *  {
   *    "bypass_emails": ["m.tama.ramu@gmail.com"],
   *    "apps": {
   *      "https://ichibanboshi.ippoan.org":         ["<uuid>"],
   *      "https://ichibanboshi-staging.ippoan.org": ["<uuid>"]
   *    }
   *  }
   *  ```
   *  `bypass_emails` (typically set on staging only): a JWT whose `email`
   *  matches (case-insensitive) passes the app-level check for any origin.
   *  `apps`: per-origin tenant allowlist. Keys must match
   *  `new URL(redirectUri).origin` exactly (no trailing slash). Use `"*"`
   *  to allow any tenant. Origins not in `apps` pass (opt-in).
   *  Missing / malformed → pass (fail-open). Checked AFTER `checkOrgAccess`
   *  to partition tenants across apps within the same org. */
  APP_TENANT_ACL?: string;
  /** When set, /login delegates OAuth to the given auth-worker origin instead of
   *  running OAuth locally. Used by /wt-quick worktree tunnels whose random
   *  `*.trycloudflare.com` URLs cannot be registered in Google OAuth console. */
  LOGIN_DELEGATE_TO?: string;
  /** AES-256-GCM 鍵素材 (rust-alc-api と共有、GCP `sso-encryption-key` を Secrets Store
   *  binding として注入)。bot_secret_encrypted / LINE WORKS client_secret 復号 + MCP
   *  github-token 暗号化で SHA-256(SSO_ENCRYPTION_KEY) を 32B 鍵に使う。値は
   *  `resolveSecret()` で解決すること (legacy plain string でも Secrets Store でも可)。 */
  SSO_ENCRYPTION_KEY: SecretBinding;
  /** LINE Login (notify recipient OAuth) のグローバル channel (rust-alc-api#434 Phase 3、
   *  GCP `line-login-channel-{id,secret}` を Secrets Store binding として注入)。
   *  未設定なら `/oauth/line/*` は 503。`resolveSecret()` で解決する。 */
  LINE_LOGIN_CHANNEL_ID?: SecretBinding;
  LINE_LOGIN_CHANNEL_SECRET?: SecretBinding;
  /** LINE WORKS webhook 受信用 Durable Object Namespace (bot_id ごとに 1 instance)。 */
  LINEWORKS_WEBHOOK_DO: DurableObjectNamespace;
  /** `/device/alarm-nonce`・`/device/alarm-token` の nonce と回数制限 (全体で 1 instance、
   *  `lib/alarm-nonce.ts` の `alarmNonceStore`)。 */
  ALARM_NONCE_DO: DurableObjectNamespace<import("./durable_objects/alarm-nonce-do").AlarmNonceDO>;
  /** MCP OAuth Provider 用 GitHub OAuth App credentials.
   *  staging/prod で別 App (callback URL が異なるため)。
   *  Refs #206: Secrets Store binding 化済。`resolveSecret()` 経由でアクセス。 */
  GITHUB_MCP_CLIENT_ID?: SecretBinding;
  GITHUB_MCP_CLIENT_SECRET?: SecretBinding;
  /** HS256 secret for MCP access tokens (JWT)。既存 JWT_SECRET とは別管理。
   *
   *  2026-05-25 (Refs ippoan/ref-files-worker#6): `wrangler secret put` の
   *  Worker secret から **Secrets Store binding** に移行。auth-worker と
   *  ref-files-worker が同 entry `INTERNAL_SHARED_SECRET` を point して鍵を
   *  物理共有する設計に揃え、worker 間で HS256 鍵が drift しなくなる。
   *  - `string`            — vitest binding / 移行前互換
   *  - `SecretsStoreSecret` — 実 deploy 環境 (`.get()` 経由で値取得)
   *  値の取り出しは `resolveMcpJwtSecret(env.MCP_JWT_SECRET)` を必ず通すこと。 */
  MCP_JWT_SECRET?: string | SecretsStoreSecret;
  /** Cloudflare Access 向け OIDC surface (`/oidc/*`) の `id_token` を署名する
   *  **ES256 私有鍵**。値は私有 JWK の JSON 配列 (先頭 = 現用、以降は JWKS に
   *  出すだけの旧鍵) で、`resolveOidcSigningKeys()` 経由でのみ読む。
   *
   *  既存の HS256 系 (`JWT_SECRET` / `MCP_JWT_SECRET`) とは **用途も鍵も完全に
   *  別**。Access は id_token を JWKS で検証するため対称鍵が原理的に使えず、
   *  ここだけ非対称鍵を持つ。逆にこの鍵は id_token 以外の署名に使わないこと
   *  (`logi_auth_token` / MCP access token の形式は不変)。
   *
   *  未 bind / 壊れている場合は `/oidc/*` が 503 になるだけで、既存経路には
   *  一切影響しない (fail-closed かつ局所)。 */
  ACCESS_OIDC_SIGNING_KEY?: SecretBinding;
  /** Cloudflare Access 向け OIDC surface (`/oidc/*`) の client レジストリ。
   *  値は `{client_id, client_secret, redirect_uris[]}` の JSON 配列で、
   *  `resolveOidcClients()` 経由でのみ読む。
   *
   *  MCP surface の DCR (動的登録・public client) とは**別物**。Access は
   *  client_secret を持つ confidential client で、管理画面で 1 回設定して
   *  長期間動かす種類の client なので動的登録の利点が無い。未 bind なら
   *  `/oidc/authorize` `/oidc/token` が 503 になるだけ。 */
  ACCESS_OIDC_CLIENTS?: SecretBinding;
  /** PWA 用の OIDC client (ohishi-exp/ohishi-pwa)。`resolveAllOidcClients()` 経由でのみ読む。 */
  ACCESS_OIDC_CLIENTS_PWA?: SecretBinding;
  /** Cloudflare Access の team domain (`<team>.cloudflareaccess.com`)。
   *  `/logout` が cookie を捨てたあと Access のログアウトへ chain するためだけに
   *  使う (Refs #477)。**未設定なら chain せず従来どおりの遷移**になるので、
   *  この var を持たない env (ローカル / 新設 env) でも壊れない。
   *  秘密ではないので `[vars]` に平文で置く。 */
  ACCESS_TEAM_DOMAIN?: string;
  /** Rust binary (github-mcp-server-rs / ref-files-mcp-server-rs) が
   *  /mcp/introspect を叩く際の認証用。Bearer header で送られる固定共有鍵。
   *
   *  Two binding shapes are tolerated while we migrate to Cloudflare
   *  Secrets Store:
   *    - `string`     — legacy `wrangler secret put` (and mock-env tests).
   *    - `SecretsStoreSecret` — account-level Secrets Store binding via
   *                   `[[secrets_store_secrets]]`. Async `.get()`.
   *  The same store_id + secret_name is bound on ref-files-worker so the
   *  binary sees one physical value across both workers
   *  (Refs ippoan/ref-files-worker#4). `resolveAllSharedSecrets(env)` in
   *  mcp-introspect.ts iterates every `INTERNAL_SHARED_SECRET*` binding
   *  and normalises each to a string (issue #189). */
  INTERNAL_SHARED_SECRET?: string | SecretsStoreSecret;
  /** JSON array of github logins allowed to use MCP server.
   *  Example: `["yhonda-ohishi"]`. Missing / malformed → deny all (fail-closed).
   *  Refs #206: Secrets Store binding 化済。`resolveSecret()` 経由でアクセス。 */
  GITHUB_MCP_USER_ALLOWLIST?: SecretBinding;
  /** KV namespace for MCP OAuth state (device_codes, sessions, refresh tokens)。
   *  Phase 1+ で binding 参照開始。Phase 0 では wrangler.toml に binding 追加のみ。 */
  MCP_OAUTH_KV?: KVNamespace;
  /** Browser Run binding (`[browser]`) — MCP tool `verify_screenshot`
   *  (src/lib/verify-shot.ts) が PR merge 後の本番ページを dev JWT cookie 込みで
   *  screenshot するのに使う。未 bind なら tool は 503 (fail-closed)。 */
  BROWSER?: BrowserWorker;
  /** headless (ブラウザ同意なし) binding_jwt 発行/bind 経路 3 つ
   *  (`grant-via-oat` / `grant-via-github` / `register-via-github-comment`)
   *  の共通 kill switch (issue #432)。`"1"` の時のみ有効、それ以外 (未設定
   *  含む) は 503 で fail-closed。`isHeadlessGrantEnabled()`
   *  (`lib/mcp-github-grant.ts`) 経由でのみ読むこと。
   *  現状 staging の `[env.staging.vars]` にのみ `"1"` を設定 (staging を
   *  実運用として扱う MCP スタックの方針)。prod で立てる際は #432 の
   *  ロールアウト手順を踏むこと。 */
  MCP_HEADLESS_GRANT_ENABLED?: string;
  /** MCP relay 用 Durable Object Namespace (github_login ごとに 1 instance)。
   *  binary 側 (`github-mcp-server-rs`) からの outbound WebSocket を保持し、
   *  Claude Code Web からの bridge request を frame に変換して転送する。
   *  Phase 6 で binding 追加、Phase 7 で実 frame 変換を実装する (issue #117)。 */
  MCP_SESSION_DO?: DurableObjectNamespace;
  /** ADR-004: GitHub webhook の HMAC-SHA256 検証用共有 secret。public issue
   *  前提なので authentication ではなく spam 対策。全 repo の webhook 設定で
   *  同じ値を使う。
   *  Refs #206: Secrets Store binding 化済。`resolveSecret()` 経由でアクセス。 */
  GITHUB_WEBHOOK_SECRET?: SecretBinding;
  /** issue #144: 1-click pair flow 用の auth-worker ブラウザ session cookie 署名鍵。
   *  既存 `MCP_JWT_SECRET` と分けるのは scope を局所化するため (pair session が
   *  漏洩しても device-flow JWT には影響しない)。未設定 → /mcp/pair/* は 503。 */
  SESSION_COOKIE_SECRET?: string;
  /** Google Health API OAuth Client (= `ippoan/HealthConnectReaderWorker` 連携用)。
   *  既存ログイン用 (`GOOGLE_CLIENT_ID`) とは別 OAuth Client。Google Cloud で
   *  `${AUTH_WORKER_ORIGIN}/oauth/ghapi/callback` を redirect URI として登録した
   *  staging 側 client を bind する。未設定 → `/oauth/ghapi/*` は 503。
   *  Refs ippoan/HealthConnectReaderWorker#60, #61 */
  GOOGLE_HEALTH_CLIENT_ID?: SecretBinding;
  GOOGLE_HEALTH_CLIENT_SECRET?: SecretBinding;
  /** OAuth 認可リクエストで送る scope (space 区切り)。未設定なら handler 内
   *  default (openid email + Google Fit Exercise / heart_rate / location / body)
   *  を使う。Google Health Data Platform GA で scope 名が変わったら vars で上書く。 */
  GOOGLE_HEALTH_SCOPES?: string;
  /** hcreader-worker (`ippoan/HealthConnectReaderWorker`) の origin。
   *  ghapi callback 内部から `${HCREADER_WORKER_ORIGIN}/api/ghapi/store-tokens`
   *  に refresh_token を内部 POST するのに使う。
   *  例: `https://hcreader.ippoan.org` */
  HCREADER_WORKER_ORIGIN?: string;
}

function errorResponse(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/**
 * MCP relay route dispatcher (issue #117 / Phase 6 + ADR-003 user-less).
 *
 * `mcp.ippoan.org` / `mcp-staging.ippoan.org` host で来た request を以下に振り分ける:
 *
 * - `GET  /u/:user/connect` (WS upgrade)  — github-mcp-server-rs 互換 (Phase 6)
 * - `POST /u/:user/mcp`     (HTTP bridge) — github-mcp-server-rs 互換 (Phase 6)
 * - `GET  /connect`         (WS upgrade)  — ADR-003 user-less: DO id from JWT
 * - `POST /mcp`             (HTTP bridge) — ADR-003 user-less: DO id from JWT
 * - `POST /register`        (DCR)         — Phase 5 / #128
 * - `GET  /authorize`       (Auth Code)   — Phase 5 / #128
 *
 * マッチしなければ 404 を返す (auth routes は通さない)。戻り値が `null` なら
 * relay host ではなかったので caller は既存処理に進む。
 */
async function dispatchMcpRelay(
  request: Request,
  env: Env,
  url: URL,
): Promise<Response | null> {
  if (!url.host.startsWith("mcp.") && !url.host.startsWith("mcp-staging.")) {
    return null;
  }
  // [^/]+ で 1 文字以上を強制しているので、マッチ時は両 capture group が必ず存在する。
  const m = /^\/u\/([^/]+)\/(connect|mcp)$/.exec(url.pathname);
  if (m) {
    const user = m[1] as string;
    const action = m[2];
    if (action === "connect" && request.method === "GET") {
      return handleMcpRelayConnect(request, env, user);
    }
    if (action === "mcp" && request.method === "POST") {
      return handleMcpRelayBridge(request, env, user);
    }
    // ADR-004 Phase D: GET /u/:user/mcp → SSE stream (Streamable HTTP transport)。
    if (action === "mcp" && request.method === "GET") {
      return handleMcpRelaySse(request, env, user);
    }
  }
  // ADR-003 (ippoan/cc-relay#35): user-less variants. `.mcp.json` committed
  // to a consumer repo root can point at `/mcp` / `/connect` (no user
  // segment); the DO id is derived from the JWT's `github_login` claim
  // inside the handlers. The user-scoped routes above remain for
  // `github-mcp-server-rs` backward compatibility.
  if (url.pathname === "/mcp" && request.method === "POST") {
    return handleMcpRelayBridge(request, env, null);
  }
  // ADR-004 Phase D: GET /mcp → SSE stream (Streamable HTTP transport for
  // Anthropic Claude.ai / Claude Code Web `notifications/message` push)。
  if (url.pathname === "/mcp" && request.method === "GET") {
    return handleMcpRelaySse(request, env, null);
  }
  if (url.pathname === "/connect" && request.method === "GET") {
    return handleMcpRelayConnect(request, env, null);
  }
  // Phase 5 (issue #128): Browser-based MCP client (Anthropic Claude.ai 等) は
  // resource server URL の host (`mcp(-staging).ippoan.org`) 上で `/register`
  // (DCR, RFC 7591) と `/authorize` (Auth Code, RFC 6749) を期待する。
  // auth-worker は同 script なので、これらも relay host 上で受け付ける。
  if (url.pathname === "/register" && request.method === "POST") {
    return handleMcpRegister(request, env);
  }
  if (url.pathname === "/authorize" && request.method === "GET") {
    return handleMcpAuthorize(request, env);
  }
  // issue #144: 1-click pair の起点。binary が `POST /mcp/pair/new` を
  // mcp(-staging).ippoan.org に叩いて pair_code + pair_url を取得する。
  // 認証なしの匿名 endpoint だが rate-limit を入れる (mcp-pair-new.ts)。
  if (url.pathname === "/mcp/pair/new" && request.method === "POST") {
    return handleMcpPairNew(request, env);
  }
  // issue #157 Phase B: refresh_token → binding_jwt 交換 endpoint。
  // pair_url を browser で踏まずに次回 container を bootstrap するための path。
  // Authorization: Bearer <refresh_token>。relay host 経由 (binary 側) と
  // AS host 経由 (debug / curl) の両方で叩けるよう、auth-worker 側 POST
  // dispatcher にも下で同 case を入れる。
  if (url.pathname === "/mcp/pair/grant" && request.method === "POST") {
    return handleMcpPairGrant(request, env);
  }
  // issue ippoan/mcp-relay-rs#15: GitHub OAuth token を identity proof として
  // 受け取って binding_jwt を 1 発で mint する endpoint。CCoW container のように
  // browser cookie も pre-staged env も無い環境で bootstrap するための path。
  if (url.pathname === "/mcp/pair/grant-via-github" && request.method === "POST") {
    return handleMcpPairGrantViaGithub(request, env);
  }
  // issue ippoan/auth-worker#174: Anthropic OAT を identity proof として受け取り、
  // OAT_hash → github_login mapping を引いて binding_jwt を mint する。
  // 引けなかったら 404 + register_endpoint hint で setup フローへ誘導。
  if (url.pathname === "/mcp/pair/grant-via-oat" && request.method === "POST") {
    return handleMcpPairGrantViaOat(request, env);
  }
  // issue ippoan/auth-worker#174: GitHub issue comment の `comment.user.login` を
  // root-of-trust に OAT_hash → github_login mapping を KV に書く endpoint。
  // CCoW container 内 Claude が `mcp__github__add_issue_comment` で初回 1 回だけ
  // 叩く想定。
  if (url.pathname === "/mcp/pair/register-via-github-comment" && request.method === "POST") {
    return handleMcpPairRegisterViaGithubComment(request, env);
  }
  // ADR-004 (cc-relay/ARCHITECTURE.md): GitHub webhook を受け、既存
  // McpSession DO 経由で attached binary に broadcast する (multiplex)。
  if (url.pathname === "/webhooks/github" && request.method === "POST") {
    return handleGithubWebhook(request, env);
  }
  // issue #145: native MCP JSON-RPC endpoint (GitHub API proxy tools).
  // relay host 経由でも叩けるようにここでも受ける (binary 不要の "native mode")。
  if (url.pathname === "/mcp/tools" && request.method === "POST") {
    return handleMcpTools(request, env);
  }
  return errorResponse(404, "Not found");
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    console.log(JSON.stringify({
      event: "request",
      method: request.method,
      path: url.pathname,
      search: url.search,
    }));

    try {
      const relay = await dispatchMcpRelay(request, env, url);
      if (relay) return relay;

      // rust-alc-api#434 step 3 (方式 B): consumer の CF Worker が service binding
      // (AUTH_WORKER) で forward する rust-alc-api data-proxy。全 method・全 host
      // (binding 越し) で到達させたいので host 別 routing より前に置く。
      if (url.pathname.startsWith("/alc-proxy/")) {
        return handleAlcProxy(request, env);
      }

      // OTA 進捗ポーリング (/device/setup/ota/:id)。switch は完全一致なので
      // path param 付きはここで捌く (GET のみ)。
      const otaStatus = /^\/device\/setup\/ota\/([^/]+)$/.exec(url.pathname);
      if (otaStatus?.[1] && request.method === "GET") {
        return await handleDeviceSetupOtaStatus(request, env, decodeURIComponent(otaStatus[1]));
      }

      // rust-alc-api#434 step 3d (caller #4): browser JWT を持たない server-to-server
      // 内部呼び出し (email-receiver 等) 向け。shared-secret proof + path allowlist で
      // ingest 経路だけを OIDC mint して forward する (data 経路は /alc-proxy 専用)。
      if (url.pathname.startsWith("/alc-internal-proxy/")) {
        return handleAlcInternalProxy(request, env);
      }

      // rust-alc-api#434 followup: 無人デバイス (browser-render-rust の Kagoya VPS
      // cron 等) が device JWT (`/device/token` 発行) で data 経路 (require_tenant_header)
      // を叩く経路。tenant は device pairing 時に確定済み (client からは詐称不能)。
      if (url.pathname.startsWith("/device-data-proxy/")) {
        return handleDeviceDataProxy(request, env);
      }

      // ippoan/nuxt-pwa-carins#54: 無人 box (ohishi-exp/smb-watch) が device JWT だけで
      // LINE WORKS 通知を出す経路。宛先 (recipient_id) は AUTH_CONFIG KV の role→map
      // で固定し、内部 JWT の mint は auth-worker が代行する (共有 secret をオンプレへ
      // 置かないため)。path を後ろに繋げる設計ではないので prefix ではなく完全一致。
      if (url.pathname === "/device-notify") {
        return handleDeviceNotify(request, env);
      }

      // ohishi-exp/ohishi-logi#1 / ippoan/cf-flickr-cam-worker#1: cf-flickr-cam-worker
      // (無人 cron) が device JWT で ohishi-logi (無状態 camera fetcher) の
      // `/cam/*` RPC を叩く経路。device-data-proxy と同パターンだが tenant 束縛は無い。
      if (url.pathname.startsWith("/ohishi-logi-proxy/")) {
        return handleOhishiLogiProxy(request, env);
      }

      // ippoan/cf-flickr-cam-worker#3, #4: Flickr OAuth1.0a callback (ブラウザ
      // 経由リダイレクト) + 運用者向け UI を公開するための唯一の到達経路。
      // CF Access Application が edge で path-scoped 保護する (handler 側は
      // 認証を検証しない、境界は CF Access 側)。末尾スラッシュ無し (bare prefix) は
      // Access の対象外なので、handler が `/` 付きへ 308 で送り直す (中身は返さない)。
      if (
        url.pathname === "/cf-flickr-cam-worker-proxy" ||
        url.pathname.startsWith("/cf-flickr-cam-worker-proxy/")
      ) {
        return handleCfFlickrCamWorkerProxy(request, env);
      }

      // admin/notify ページ用 rust forward proxy (#434)。ページ client JS が
      // 同一オリジンで叩き、ここで JWT 検証 + X-Tenant-ID 注入して rust へ転送する。
      if (url.pathname.startsWith("/admin/notify/api/")) {
        return handleAdminNotifyApi(request, env);
      }

      // ohishi-exp/rust-leave-worker#1: 機械の入口 (複合機・PC の Basic)。用途ごとの転送先へ中継するだけで、
      // tenant は決めない (#434)。method は問わない (WebDAV の PUT 等)。
      if (url.pathname.startsWith("/m/")) {
        return handleMachineRelay(request, env);
      }

      // ohishi-exp/rust-leave-worker#1: 機械用資格情報の管理 API。nuxt-leave の設定画面が
      // cross-origin で叩く (OPTIONS も handler 内で捌く)。
      if (
        url.pathname === MACHINE_CRED_API_PATH ||
        url.pathname.startsWith(`${MACHINE_CRED_API_PATH}/`)
      ) {
        return handleMachineCredentials(request, env);
      }

      // Refs ippoan/ci-dashboard#520: staging の CI 用 dev token の発行口 (GitHub Actions の OIDC で認証)。
      // `CI_TOKEN_*` が揃う staging でだけ動き、それ以外は handler が 404 を返す (method も handler 内で見る)。
      if (url.pathname === CI_STAGING_TOKEN_PATH) {
        return await handleCiStagingToken(request, env);
      }

      // filing_archive_upload_url が発行する 1 回きりの控えの PUT 先 (lib/filing-upload.ts。method は handler が見る)
      if (url.pathname.startsWith("/mcp/filing-upload/")) {
        const uploadId = url.pathname.slice("/mcp/filing-upload/".length);
        if (uploadId && !uploadId.includes("/")) {
          return await handleFilingUpload(request, env, uploadId);
        }
        return errorResponse(404, "Not found");
      }

      if (request.method === "GET") {
        // issue #144: 1-click pair の claim endpoint。`/mcp/pair/<code>` を
        // ブラウザが踏むと cookie verify → KV approve → success HTML。
        // cookie 不在なら GitHub OAuth に飛ばし、`/mcp/pair_callback` で
        // cookie 確立後にこの URL に戻ってくる。
        if (url.pathname.startsWith("/mcp/pair/")) {
          const rest = url.pathname.slice("/mcp/pair/".length);
          // `/mcp/pair/new` は POST 専用 (relay host にも置いた)。GET で来たら 405。
          if (rest === "new") {
            return errorResponse(405, "Method not allowed");
          }
          if (rest && !rest.includes("/")) {
            return await handleMcpPairClaim(request, env, rest);
          }
          return errorResponse(404, "Not found");
        }
        // verify_screenshot (src/lib/verify-shot.ts) が発行する短命 PNG の
        // 配布口。予測不能 id + TTL 5 分 (mcp-shot.ts のコメント参照)。
        if (url.pathname.startsWith("/mcp/shot/")) {
          const shotId = url.pathname.slice("/mcp/shot/".length);
          if (shotId && !shotId.includes("/")) {
            return await handleMcpShot(request, env, shotId);
          }
          return errorResponse(404, "Not found");
        }
        // Dynamic path: /join/:slug and /join/:slug/done
        if (url.pathname.startsWith("/join/")) {
          const parts = url.pathname.split("/");
          const slug = parts[2];
          if (parts.length === 3 && slug) {
            return await handleJoinPage(request, env, slug);
          }
          if (parts.length === 4 && parts[3] === "done" && slug) {
            return handleJoinDone(slug);
          }
          return errorResponse(404, "Not found");
        }

        // Per-resource Protected Resource Metadata (RFC 9728) — switch では
        // 末尾 segment が動的なため prefix で先取りする (slug は handler 側で
        // MCP_RESOURCE_ORIGINS_ALLOWLIST 突合して 404 か正常応答かを判定)。
        // base path 単体は下の switch case でそのまま受ける。
        if (url.pathname.startsWith("/.well-known/oauth-protected-resource/")) {
          return handleMcpResourceMetadata(request, env);
        }

        switch (url.pathname) {
          case "/api/health":
            return await handleHealthProxy(env);
          // issue #209: OAuth client_id 死活チェック (Bearer JWT 必須)。
          // /api/health (ALC proxy) と分離した独立ハンドラ。
          case "/health/oauth":
            return await handleHealthOAuth(request, env);
          // Refs ippoan/auth-worker#274 / ippoan/email-receiver#1: 任意 env /
          // Secrets Store binding の sha256[0..8] が `expected` と一致するかを
          // {match: bool} で返す。CI drift-check (ippoan/ci-workflows
          // drift-check.yml) が GCP SM 値の hash を投げてくる入口。
          case "/health/secret-fingerprint":
            return await handleSecretFingerprint(request, env);
          // ロールの一覧 (POST は付け外し。Refs ohishi-exp/rust-leave-worker#1)
          case "/api/users/roles":
            return await handleUserRolesList(request, env);
          case "/login":
            return await handleLoginPage(request, env);
          case "/top":
            return await handleTopPage(request, env);
          case "/auth/callback":
            return handleAuthCallback();
          case "/oauth/google/redirect":
            return await handleGoogleRedirect(request, env);
          case "/oauth/google/callback":
            return await handleGoogleCallback(request, env);
          // 警告デバイス (VoiceS3R) の ed25519 署名で短命の端末 JWT
          // (device-kiosk 等) を出す口の nonce (Refs #551)。token は POST 側の
          // /device/alarm-token。**管理者 session を出す旧用途 (ブラウザ経由の
          // 管理者ログイン口、/auth/device-login) は使われていなかったため
          // 畳んだ (Refs ippoan/alc-app#353)。**
          case "/device/alarm-nonce":
            return await handleDeviceAlarmNonce(request, env);
          case "/oauth/egov/redirect":
            return await handleEgovRedirect(request, env);
          case "/oauth/egov/callback":
            return await handleEgovCallback(request, env);
          // Google Health API OAuth pass-through for hcreader-worker.
          // Refs ippoan/HealthConnectReaderWorker#60, #61
          case "/oauth/ghapi/redirect":
            return await handleGhapiRedirect(request, env);
          case "/oauth/ghapi/callback":
            return await handleGhapiCallback(request, env);
          case "/oauth/lineworks/redirect":
            return await handleLineworksRedirect(request, env);
          case "/oauth/lineworks/callback":
            return await handleLineworksCallback(request, env);
          case "/oauth/line/redirect":
            return await handleLineRedirect(request, env);
          case "/oauth/line/callback":
            return await handleLineCallback(request, env);
          case "/oauth/line/select-tenant":
            return await handleLineSelectTenant(request, env);
          case "/admin/sso":
            return await handleAdminSsoPage(request, env);
          case "/admin/sso/callback":
            return await handleAdminSsoCallback();
          case "/admin/users":
            return await handleAdminUsersPage(request, env);
          case "/admin/users/callback":
            return await handleAdminUsersCallback();
          case "/admin/rich-menu":
            return await handleAdminRichMenuPage(request, env);
          case "/admin/rich-menu/callback":
            return await handleAdminRichMenuCallback();
          case "/admin/requests":
            return await handleAdminRequestsPage(request, env);
          case "/admin/requests/callback":
            return await handleAdminRequestsCallback();
          case "/admin/notify":
            return await handleAdminNotifyPage(request, env);
          case "/admin/notify/callback":
            return await handleAdminNotifyCallback();
          case "/admin/line-users":
            return await handleAdminLineUsersPage(request, env);
          case "/admin/line-users/callback":
            return await handleAdminLineUsersCallback();
          case "/api/bot-config/export":
            return await handleBotConfigExport(request, env);
          case "/redirect":
            return await handleRedirect(request, env);
          case "/logout":
            return await handleLogout(request, env);
          // Access ログアウトからの戻りを最終先へ送り出す中継 (Refs #499)。
          case "/logout/return":
            return handleLogoutReturn(request);
          // Cloudflare Access 向け OIDC surface (issuer `<origin>/oidc`) の JWKS。
          // Access は IdP 登録の "Certs URL" にここを指し、id_token を検証する。
          // 既存 `/mcp/*` surface とは issuer も鍵も別 (HS256 経路には触らない)。
          case "/oidc/.well-known/jwks.json":
            return await handleOidcJwks(request, env);
          // discovery。issuer が `<origin>/oidc` なので OIDC 形 / RFC 8414 の
          // path-inserted 形の両方で引けるようにする (client 実装差の吸収)。
          case "/oidc/.well-known/openid-configuration":
          case "/.well-known/openid-configuration/oidc":
            return handleOidcDiscovery(request, env);
          // Access が user を送り込む認可 endpoint。既存 logi_auth_token が
          // あれば IdP に飛ばさずその場で code を返す (= 追加ログインゼロ)。
          case "/oidc/authorize":
            return await handleOidcAuthorize(request, env);
          case "/oidc/userinfo":
            return await handleOidcUserinfo(request, env);
          // MCP OAuth Provider — AS metadata (RFC 8414)
          case "/.well-known/oauth-authorization-server":
            return handleMcpAsMetadata(request, env);
          // issue #438: Google IdP surface (issuer `<origin>/mcp/google`) の
          // AS metadata。client 実装差を吸収するため RFC 8414 path-inserted 形 /
          // legacy post-path 形 / OIDC discovery 形の全 alias で同 variant を返す。
          case "/.well-known/oauth-authorization-server/mcp/google":
          case "/mcp/google/.well-known/oauth-authorization-server":
          case "/.well-known/openid-configuration/mcp/google":
          case "/mcp/google/.well-known/openid-configuration":
            return handleMcpAsMetadata(request, env, "google");
          // issue #691: GCP 委譲 surface (issuer `<origin>/mcp/google-gcp`)。alias は上と同じ 4 形
          case "/.well-known/oauth-authorization-server/mcp/google-gcp":
          case "/mcp/google-gcp/.well-known/oauth-authorization-server":
          case "/.well-known/openid-configuration/mcp/google-gcp":
          case "/mcp/google-gcp/.well-known/openid-configuration":
            return handleMcpAsMetadata(request, env, "google-gcp");
          // MCP OAuth Provider — Protected Resource metadata (RFC 9728, Phase 4 / issue #126)
          // client は MCP relay URL の 401 応答 `WWW-Authenticate.resource_metadata`
          // 経由で本 endpoint を踏み、authorization_servers から AS metadata を発見する
          case "/.well-known/oauth-protected-resource":
            return handleMcpResourceMetadata(request, env);
          // MCP OAuth Provider — Device authorization page (RFC 8628 §3.3)
          case "/device":
            return handleMcpDevicePage(request, env);
          // Phase 2.5 (ohishi-exp/smb-watch#1): headless pairing 承認ページ。
          case "/device/pair/approve":
            return await handleDevicePairApprovePage(request, env);
          // ブラウザ端末 (Chrome 拡張) の一覧と失効 (ohishi-exp/ohishi-pwa)
          case "/device/browsers":
            return await handleBrowserDevicesPage(request, env);
          // CoreS3 の USB provisioning ページ (WebSerial、Refs #365)。
          case "/device/setup":
            return await handleDeviceSetupPage(request, env);
          // Vein Station を運行者端末として用意する 1 本道のページ (Refs #776)。
          case "/device/setup/vein":
            return await handleDeviceSetupVeinPage(request, env);
          // Station C6 (指静脈の無い ESP32-C6 の端末) を運行者端末として用意する 1 本道のページ。
          case "/device/setup/c6":
            return await handleDeviceSetupC6Page(request, env);
          // 登録済みデバイス一覧 (cookie session、ページの表示用)。
          case "/device/setup/list":
            return await handleDeviceSetupList(request, env);
          // 登録済み警告デバイス (VoiceS3R) 公開鍵一覧 (Refs #521)。
          case "/device/setup/alarm-keys":
            return await handleAlarmKeyList(request, env);
          // WS 接続中デバイス一覧 (recorder /tenants/:t/devices 透過)。
          case "/device/setup/connected":
            return await handleDeviceSetupConnected(request, env);
          // 接続/切断の live push (recorder /tenants/:t/events の SSE 透過)。
          case "/device/setup/events":
            return await handleDeviceSetupEvents(request, env);
          // 一歩庵点呼の認定申請 (開発者専用。ページ・値・記入済みの様式)
          case "/maker/certification":
            return await handleMakerCertificationPage(request, env);
          case "/maker/certification/data":
            return await handleMakerCertificationData(request, env);
          case "/maker/certification/form":
            return await handleMakerCertificationForm(request, env);
          case "/maker/certification/attachment":
            return await handleMakerCertificationAttachment(request, env);
          // 公開中の最新 firmware バージョン (Pages manifest.json)。
          case "/device/setup/latest":
            return await handleDeviceSetupLatest(request, env);
          // role=device-hub の device を tenant 横断で返す internal API
          // (cf-alc-recorder cron 用、Refs ippoan/alc-app#121 / #401)。
          case "/internal/hub-devices":
            return await handleInternalHubDevices(request, env);
          // テナントの未失効の端末の id と label だけを返す internal API
          // (alc-app の端末一覧と報告の照合用、Refs ippoan/alc-app#403)。
          case "/internal/device-labels":
            return await handleInternalDeviceLabels(request, env);
          // 警告デバイスの鍵 1 本の label だけを返す internal API
          // (管理者でない画面の版表示用、Refs ippoan/alc-app-s3#352)。
          case "/internal/alarm-keys/label":
            return await handleInternalAlarmKeyLabel(request, env);
          // プリンターの機種ごとの共有設定を読む (shared-secret 認証、Refs ippoan/alc-app#1191)。
          case "/internal/printer-models":
            return await handleInternalPrinterModelGet(request, env);
          // 注: /device/setup/ota と /device/setup/version は **POST** なので
          // 下の POST 用 switch 側に置く (GET switch に入れると 404 になる)。
          // テスト用 PDF (公開 — デバイスは認証ヘッダを付けずに GET する)。
          // WebSerial のテスト印刷 UI は /device/setup に統合済み (旧
          // /device/print-test は撤去)。
          case "/print/test.pdf":
            return handlePrintTestPdf(request);
          // MCP OAuth Provider — GitHub OAuth callback (Phase 3, RFC 8628 §3.4)
          case "/mcp/device_callback":
            return await handleMcpDeviceCallback(request, env);
          // MCP OAuth Provider — Authorization Code flow start (Phase 5 / issue #128)
          case "/mcp/authorize":
            return await handleMcpAuthorize(request, env);
          // issue #438: Google IdP surface の authorize。claude.ai custom connector
          // は `resource` パラメータを送らないため、resource origin 判定では
          // Google IdP に振れない — この専用 path は resource 未指定でも Google 既定。
          // 既定 surface (`/mcp/authorize`) の GitHub 既定は不変 (既存 consumer 保護)。
          case "/mcp/google/authorize":
            return await handleMcpAuthorize(request, env, { idpDefault: "google" });
          // issue #691: GCP 委譲 surface の authorize。Google に cloud-platform + offline も求める。
          // callback は /mcp/auth_callback_google を共有 (auth request の issuer で区別)
          case "/mcp/google-gcp/authorize":
            return await handleMcpAuthorize(request, env, { idpDefault: "google-gcp" });
          // MCP OAuth Provider — Authorization Code GitHub OAuth callback (Phase 5)
          case "/mcp/auth_callback":
            return await handleMcpAuthCallback(request, env);
          // MCP OAuth Provider — Authorization Code Google OAuth callback (Google IdP追加)
          case "/mcp/auth_callback_google":
            return await handleMcpAuthCallbackGoogle(request, env);
          // MCP OAuth Provider — 1-click pair GitHub OAuth callback (issue #144)
          case "/mcp/pair_callback":
            return await handleMcpPairCallback(request, env);
          // Phase 1 admin auth (issue #42 follow-up) — browser elevate start
          case "/mcp/elevate":
            return await handleMcpElevateStart(request, env);
          // Phase 1 admin auth — browser elevate GitHub OAuth callback
          case "/mcp/elevate_callback":
            return await handleMcpElevateCallback(request, env);
          // issue #159 Phase 1: branch-protection dashboard.
          case "/dashboard/branch-protection":
            return await handleDashboardBranchProtection(request, env);
          case "/api/dashboard/repos":
            return await handleApiDashboardListRepos(request, env);
          default: {
            // issue #159 Phase 1: API path `/api/dashboard/repos/:owner/:repo/protection`
            // は default 句で dynamic match する。GET は未対応 (Phase 1 では POST/DELETE のみ)。
            if (url.pathname.startsWith("/api/dashboard/repos/")) {
              return errorResponse(405, "Method not allowed");
            }
            return errorResponse(404, "Not found");
          }
        }
      }

      if (request.method === "POST") {
        // issue #159 Phase 1: dashboard preset apply — POST
        // /api/dashboard/repos/:owner/:repo/protection
        {
          const m = /^\/api\/dashboard\/repos\/([^/]+)\/([^/]+)\/protection$/.exec(
            url.pathname,
          );
          if (m && m[1] && m[2]) {
            return await handleApiDashboardApplyProtection(request, env, m[1], m[2]);
          }
        }
        // issue #159 Phase 2 follow-up: turn on allow_auto_merge +
        // delete_branch_on_merge — POST /api/dashboard/repos/:o/:r/fix-settings
        {
          const m = /^\/api\/dashboard\/repos\/([^/]+)\/([^/]+)\/fix-settings$/.exec(
            url.pathname,
          );
          if (m && m[1] && m[2]) {
            return await handleApiDashboardFixRepoSettings(request, env, m[1], m[2]);
          }
        }
        // Dynamic path: /lineworks/hook/:識別子 (tenant と bot_id を暗号化した識別子の callback URL)
        if (url.pathname.startsWith("/lineworks/hook/")) {
          const hookId = url.pathname.slice("/lineworks/hook/".length);
          return await handleLineworksHook(request, env, hookId);
        }
        // LINE Messaging inbound webhook: LINE platform → auth-worker public 受け口 →
        // Service Binding ALC_NOTIFY で alc-notify-worker (/api/internal/notify/line/webhook)
        // へ raw body + x-line-signature を渡す (W8b)。署名検証は worker 側。
        if (url.pathname === "/line/webhook" && request.method === "POST") {
          return await handleLineWebhook(request, env);
        }

        switch (url.pathname) {
          case "/api/sso/list":
            return await handleSsoList(request, env);
          case "/api/sso/upsert":
            return await handleSsoUpsert(request, env);
          case "/api/sso/delete":
            return await handleSsoDelete(request, env);
          case "/api/line-users/list":
            return await handleLineUsersList(request, env);
          case "/api/line-users/delete":
            return await handleLineUserDelete(request, env);
          // Bot Config API
          case "/api/bot-config/list":
            return await handleBotConfigList(request, env);
          case "/api/bot-config/upsert":
            return await handleBotConfigUpsert(request, env);
          case "/api/bot-config/delete":
            return await handleBotConfigDelete(request, env);
          // User Management API
          case "/api/users/list":
            return await handleUsersList(request, env);
          case "/api/users/invitations":
            return await handleInvitationsList(request, env);
          case "/api/users/invite":
            return await handleInviteUser(request, env);
          case "/api/users/invite/delete":
            return await handleDeleteInvitation(request, env);
          case "/api/users/delete":
            return await handleDeleteUser(request, env);
          // ロールの付け外し (持ち主は alc-auth-worker。Refs ohishi-exp/rust-leave-worker#1)
          case "/api/users/roles":
            return await handleUserRoleSet(request, env);
          // Browser JWT introspection (issue #290) — server-proxy consumer 用に
          // 署名検証 + APP_TENANT_ACL 判定を auth-worker に集約する。
          case "/auth/introspect":
            return await handleAuthIntrospect(request, env);
          // Phase 2 (ohishi-exp/smb-watch#1): 無人デバイス向け device-token。
          // pair/revoke は operator の Bearer session、token は box の device credential。
          case "/device/pair":
            return await handleDevicePair(request, env);
          // rust-alc-api#434 caller #5: alc-app が claim 中に server-to-server で
          // device credential を発行する (operator session 不要、shared-secret 認証)。
          case "/device/pair-internal":
            return await handleDevicePairInternal(request, env);
          case "/device/token":
            return await handleDeviceToken(request, env);
          // 点呼受付の「翌朝まで保つ」ログイン: JWT の取り直しと終了 (cookie 認証、lib/desk-session.ts)
          case "/desk-session/token":
            return await handleDeskSessionToken(request, env);
          case "/desk-session/end":
            return await handleDeskSessionEnd(request, env);
          // 「スマホでログイン」: 上と同じ口の別の種類 (Refs ippoan/alc-app#1228)
          case "/bt-login/token":
            return await handleDeskSessionToken(request, env, BT_PHONE);
          case "/bt-login/end":
            return await handleDeskSessionEnd(request, env, BT_PHONE);
          // 警告デバイスの署名 → 短命の端末 JWT (Refs #551)。応答は /device/token と同じ形。
          case "/device/alarm-token":
            return await handleDeviceAlarmToken(request, env);
          case "/device/revoke":
            return await handleDeviceRevoke(request, env);
          // 拠点デバイス相互認証 (Refs #406, site-device-auth-project): hub/gateway
          // credential → nonce 束縛の短命 hub token。平文 LAN でもリプレイ不能。
          case "/device/hub-token":
            return await handleDeviceHubToken(request, env);
          // カメラ中継 (cf-alc-signaling DO) 接続用の gateway 拠点トークン (Refs alc-gw-p4#2)。
          case "/device/cam-relay-token":
            return await handleDeviceCamRelayToken(request, env);
          // hub token の検証代行 (ESP32 は JWKS 検証を実装しないため REST で代替)。
          case "/device/introspect":
            return await handleDeviceIntrospect(request, env);
          // 現場稼働中の device-hub credential へ事後で site_id を付与する
          // (shared-secret 認証、server-to-server 専用)。
          case "/device/site/backfill":
            return await handleDeviceSiteBackfill(request, env);
          // 登録簿の device の label を書き換える (shared-secret 認証、server-to-server 専用。
          // 管理画面「端末のファーム」の改名、Refs ippoan/alc-app-s3#352)。
          case "/internal/device-labels/rename":
            return await handleInternalDeviceLabelRename(request, env);
          // 警告デバイスの鍵の label を書き換える (shared-secret 認証、server-to-server 専用。
          // 管理画面「端末のファーム」の改名、Refs ippoan/alc-app-s3#352)。
          case "/internal/alarm-keys/rename":
            return await handleInternalAlarmKeyRename(request, env);
          // 端末の鍵のプリンターの宛先を書き換える (shared-secret 認証、server-to-server 専用。
          // 管理画面「プリンター」の保存、Refs ippoan/alc-app#1191)。
          case "/internal/alarm-keys/printer":
            return await handleInternalAlarmKeyPrinter(request, env);
          // プリンターの機種ごとの共有設定を書き換える (shared-secret 認証、Refs ippoan/alc-app#1191)。
          case "/internal/printer-models":
            return await handleInternalPrinterModelPost(request, env);
          // CoreS3 の USB provisioning: browser (cookie session) からの credential mint。
          case "/device/setup/pair":
            return await handleDeviceSetupPair(request, env);
          // 警告デバイス (VoiceS3R) の公開鍵登録・失効 (Refs #521)。ログイン
          // (nonce署名) は別 issue — ここは登録・一覧・失効の管理者操作のみ。
          case "/device/setup/alarm-key":
            return await handleAlarmKeyRegister(request, env);
          case "/device/setup/alarm-key/revoke":
            return await handleAlarmKeyRevoke(request, env);
          // 鍵の label だけを書き換える (管理画面「端末のファーム」の改名、Refs ippoan/alc-app-s3#352)。
          case "/device/setup/alarm-key/rename":
            return await handleAlarmKeyRename(request, env);
          // 端末のプリンターの宛先 (管理画面の端末の鍵の欄、Refs ippoan/alc-app#1191)。
          case "/device/setup/alarm-keys/printer":
            return await handleAlarmKeyPrinter(request, env);
          // 一歩庵点呼の認定申請の申請者を保存 (開発者専用)。POST。
          case "/maker/certification/applicant":
            return await handleMakerCertificationSave(request, env);
          // 様式2 の文面 (機器の概要・導入費用・運用費用) を保存 (開発者専用)。POST。
          case "/maker/certification/overview":
            return await handleMakerCertificationOverviewSave(request, env);
          // OTA トリガ (cookie session → recorder の下り command)。POST。
          case "/device/setup/ota":
            return await handleDeviceSetupOta(request, env);
          // Vein Station (USB 経由) のシリアル OTA をテナント内の全キオスクへ
          // 一斉指示 (recorder の serial-ota API、Refs alc-app-s3#279)。POST。
          case "/device/setup/serial-ota":
            return await handleDeviceSetupSerialOta(request, env);
          // バージョン照会トリガ (recorder command {action:version})。POST。
          case "/device/setup/version":
            return await handleDeviceSetupVersion(request, env);
          // 電源/バッテリー照会トリガ (recorder command {action:battery})。POST。
          case "/device/setup/battery":
            return await handleDeviceSetupBattery(request, env);
          // Windows GW (alc-gw) URL の設定/照会トリガ
          // (recorder command {action:gw_url|gw_status})。POST。
          case "/device/setup/gw":
            return await handleDeviceSetupGw(request, env);
          // M-Bus 5V 出力状態の照会トリガ (recorder command {action:bus5v_status})。POST。
          case "/device/setup/bus5v":
            return await handleDeviceSetupBus5v(request, env);
          // 血圧計ボンド状態の照会トリガ (recorder command {action:bp_status})。POST。
          // (Refs #574, ippoan/alc-app-s3#250)
          case "/device/setup/bp_status":
            return await handleDeviceSetupBpStatus(request, env);
          // 血圧計のボンドを外す指示 (recorder command {action:bp_unbond})。POST。
          // 書き込み系 (読み取り専用 token は拒否)。(Refs ippoan/alc-app#401)
          case "/device/setup/bp_unbond":
            return await handleDeviceSetupBpUnbond(request, env);
          // 再起動トリガ (recorder command {action:reboot})。POST。
          case "/device/setup/reboot":
            return await handleDeviceSetupReboot(request, env);
          // 登録済み device-hub の site_id をブラウザから設定 (Refs #406)。
          case "/device/setup/site":
            return await handleDeviceSetupSite(request, env);
          // Phase 2.5 (ohishi-exp/smb-watch#1): headless pairing (box ↔ operator)。
          case "/device/pair/start":
            return await handleDevicePairStart(request, env);
          case "/device/pair/approve":
            return await handleDevicePairApprove(request, env);
          case "/device/pair/token":
            return await handleDevicePairToken(request, env);
          case "/device/browsers/revoke":
            return await handleBrowserDeviceRevoke(request, env);
          // Refs #519: CoreS3 (device-hub JWT) が端末登録の一回券を取る。券は上の
          // /device/pair/token でそのまま引き換えられる (= 管理者ログイン不要の端末登録)。
          case "/device/claim-ticket":
            return await handleDeviceClaimTicket(request, env);
          // 機体の JWT → 「スマホの画面を共有」の一時鍵 (USB の口を携帯に譲る間だけ使う)
          case "/device/phone-share-token":
            return await handleDevicePhoneShareToken(request, env);
          // 社員証の代わりに登録した携帯が、その登録だけで「サポートを受ける」の鍵を取る
          case "/device/phone-support-token":
            return await handleDevicePhoneSupportToken(request, env);
          // 登録した携帯が、会社の連絡先 (名前・番号・LINE WORKS のログイン ID) を読む
          case "/device/phone-contacts":
            return await handleDevicePhoneContacts(request, env);
          // 登録した携帯が、アプリを開いたときに自分の状態を知らせる
          case "/device/phone-status":
            return await handleDevicePhoneStatus(request, env);
          // Rich Menu API
          case "/api/richmenu/list":
            return await handleRichMenuList(request, env);
          case "/api/richmenu/create":
            return await handleRichMenuCreate(request, env);
          case "/api/richmenu/delete":
            return await handleRichMenuDelete(request, env);
          case "/api/richmenu/image":
            return await handleRichMenuImageUpload(request, env);
          case "/api/richmenu/default/set":
            return await handleRichMenuDefaultSet(request, env);
          case "/api/richmenu/default/delete":
            return await handleRichMenuDefaultDelete(request, env);
          // Access Request API
          case "/api/access-requests/create":
            return await handleAccessRequestCreate(request, env);
          case "/api/access-requests/list":
            return await handleAccessRequestList(request, env);
          case "/api/access-requests/approve":
            return await handleAccessRequestApprove(request, env);
          case "/api/access-requests/decline":
            return await handleAccessRequestDecline(request, env);
          // Organization API
          case "/api/my-orgs":
            return await handleMyOrgs(request, env);
          // MCP OAuth Provider — Device Authorization (RFC 8628 §3.1)
          case "/mcp/device_authorization":
            return await handleMcpDeviceAuthorization(request, env);
          // MCP OAuth Provider — Device verify / proceed (RFC 8628 §3.3)
          case "/device/verify":
            return await handleMcpDeviceVerify(request, env);
          case "/device/proceed":
            return await handleMcpDeviceProceed(request, env);
          // MCP OAuth Provider — Token endpoint (Phase 3 device_code/refresh + Phase 5 authorization_code)
          // Cloudflare Access 向け OIDC surface の token endpoint。
          // client_secret を持つ confidential client 用で、返すのは ES256 の
          // id_token (MCP surface の public client / HS256 とは別物)。
          case "/oidc/token":
            return await handleOidcToken(request, env);
          case "/mcp/token":
            return await handleMcpToken(request, env);
          // MCP OAuth Provider — Dynamic Client Registration (Phase 5 / issue #128, RFC 7591)
          case "/mcp/register":
            return await handleMcpRegister(request, env);
          // MCP OAuth Provider — Token Introspection (Phase 5, RFC 7662 + GitHub token 返却)
          case "/mcp/introspect":
            return await handleMcpIntrospect(request, env);
          // MCP OAuth Provider — Binary recovery pickup for elevated JWTs.
          // `/mcp/elevate` 完了時に mint された fresh pair を、binary が
          // (signature-only verified) JWT で 1 回だけ取りに来る用。
          case "/mcp/jwt/pickup":
            return await handleMcpJwtPickup(request, env);
          // MCP OAuth Provider — Token Revocation (RFC 7009, issue #145)
          case "/mcp/revoke":
            return await handleMcpRevoke(request, env);
          // issue #157 Phase B: refresh_token → binding_jwt 交換 endpoint
          // (debug / curl 用に auth host にも置く。binary は通常 relay host 経由)。
          case "/mcp/pair/grant":
            return await handleMcpPairGrant(request, env);
          // issue ippoan/mcp-relay-rs#15: GitHub OAuth token → binding_jwt
          // (debug / curl 用に auth host にも置く。binary は relay host 経由)。
          case "/mcp/pair/grant-via-github":
            return await handleMcpPairGrantViaGithub(request, env);
          // issue ippoan/auth-worker#174: Anthropic OAT → binding_jwt (KV-bound)
          // (debug / curl 用に auth host にも置く。binary は relay host 経由)。
          case "/mcp/pair/grant-via-oat":
            return await handleMcpPairGrantViaOat(request, env);
          // issue ippoan/auth-worker#174: register OAT_hash → github_login via
          // GitHub issue-comment identity proof (debug / curl 用 dual placement)。
          case "/mcp/pair/register-via-github-comment":
            return await handleMcpPairRegisterViaGithubComment(request, env);
          // MCP OAuth Provider — Native MCP JSON-RPC tools (issue #145)
          // auth host 上でも受けることで binary なしで MCP server として機能する。
          // 同じ handler は dispatchMcpRelay (mcp.ippoan.org host) 経由でも到達可能。
          case "/mcp/tools":
            return await handleMcpTools(request, env);
          // issue #438: Google IdP surface の MCP data plane。handler は native
          // tools (`/mcp/tools`) と同一 — 差分は 401 時の WWW-Authenticate が
          // surface 専用 PRM を指すことだけ (handler 内で path から判定)。
          // claude.ai custom connector にはこの URL (`<origin>/mcp/google`) を
          // 直接入力させる。
          case "/mcp/google":
            return await handleMcpTools(request, env);
          // issue #423/#424: dev-login one-time code → dev JWT 交換
          // (consumer 側 `__dev/callback`、issue #425 が server-to-server で叩く)。
          case "/dev-login/token":
            return await handleDevLoginToken(request, env);
          // Phase 1 admin auth (issue #42 follow-up) — binary-facing admin proxy。
          // MCP JWT + KV elevate flag で gate して GitHub App installation token
          // 経由で branch protection 系を実行する。
          case "/mcp/admin/exec":
            return await handleMcpAdminExec(request, env);
          default:
            return errorResponse(404, "Not found");
        }
      }

      // CORS preflight
      if (request.method === "OPTIONS") {
        return corsPreflight();
      }

      // issue #159 Phase 1: dashboard preset remove — DELETE
      // /api/dashboard/repos/:owner/:repo/protection
      if (request.method === "DELETE") {
        const m = /^\/api\/dashboard\/repos\/([^/]+)\/([^/]+)\/protection$/.exec(
          url.pathname,
        );
        if (m && m[1] && m[2]) {
          return await handleApiDashboardRemoveProtection(request, env, m[1], m[2]);
        }
        return errorResponse(404, "Not found");
      }

      return errorResponse(405, "Method not allowed");
    } catch (err) {
      console.error(JSON.stringify({
        event: "unhandled_error",
        method: request.method,
        path: url.pathname,
        error: err instanceof Error ? err.message : String(err),
        stack: err instanceof Error ? err.stack : undefined,
      }));
      return errorResponse(
        500,
        err instanceof Error ? err.message : "Internal server error",
      );
    }
  },
};
