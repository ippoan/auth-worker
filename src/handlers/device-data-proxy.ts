/**
 * `/device-data-proxy/*` — 無人デバイス (browser-render-rust の Kagoya VPS cron 等)
 * が device JWT で rust-alc-api の data 経路 (`require_tenant_header`) を叩くための
 * proxy (rust-alc-api#434 followup)。
 *
 * `/alc-proxy` (browser JWT + app origin ACL) でも `/alc-internal-proxy`
 * (shared-secret + path allowlist、data 経路は明示的に非対応) でもなく、
 * `/device/token` で mint した **device JWT** (`lib/device.ts::mintDeviceJwt`)
 * を検証入力にする第三の経路。device JWT は通常の browser JWT と同じ
 * `verifyJwt` (HS256/JWT_SECRET) で検証でき、`tenant_id` は pairing 時に
 * 確定済みで client からは詐称不能 — shared secret だけで任意 tenant の
 * X-Tenant-ID を詐称できてしまう問題が起きない (alc-internal-proxy.ts が
 * data 経路を弾いている理由そのものを、device 単位の tenant 束縛で解消する)。
 *
 *   ① `Authorization: Bearer <device JWT>` を `verifyJwt` で検証。
 *   ② `payload.role` を `ROLE_PATH_ALLOWLIST` に照合し、この role が転送を
 *      許可された path だけを通す (盗難時の blast radius を role 単位で限定)。
 *   ③ `payload.tenant_id` (= device record 由来、client 入力ではない) を
 *      X-Tenant-ID として注入し、domain worker (Service Binding、`ALC_BINDING_ROUTES`) へ forward する。
 *
 * W9 (Refs ippoan/rust-alc-api#680): Cloud Run (rust-alc-api) への fallback・OIDC mint は撤去した。
 * binding 表に当たらない path は 404。
 *
 * 下流は通常の `require_tenant_header` data 経路をそのまま
 * 叩くだけで良い (proxy が identity 検証済みという #434 の dumb backend 前提を維持)。
 *
 * 値 (device JWT) は log / response に出さない。
 */
import type { Env } from "../index";
import { extractToken } from "../lib/errors";
import { verifyJwt } from "../lib/jwt";
import { resolveSecret } from "../lib/secret";
import { resolveKvTenantList } from "../lib/alc-tenant-forward";
import {
  forwardViaAlcBinding,
  isUnsafeBackendPath,
  resolveAlcBinding,
} from "../lib/alc-backend-route";
import {
  DEVICE_ROLE,
  DEVICE_ROLE_DTAKO_INGEST,
  DEVICE_ROLE_DTAKO_RELAY,
  DEVICE_ROLE_CARINS_READER,
  DEVICE_ROLE_KIOSK,
  DEVICE_ROLE_TENKO_MANAGER,
  DEVICE_ROLE_BP_STATION,
  DEVICE_ROLE_CAM_HOST,
  DEVICE_ROLE_PHONE_SHARE,
} from "../lib/device";
import { getAlarmKeyRecord, type PrinterProtocol, type PrinterSides } from "./alarm-key";

/** `/device/alarm-token` が出す端末の token の sub の頭 (`alarm:<fingerprint>`。alarm-key.ts の一覧の `sub` と同じ形)。 */
const ALARM_SUB_PREFIX = "alarm:";

const ROUTE_PREFIX = "/device-data-proxy";

/**
 * device JWT の role → 転送を許可する rust-alc-api path の allowlist。
 * 新しい role / path を足す時はここに 1 行追加するだけで良い。role を
 * 割り当てない device は何も転送できない (デフォルト拒否)。
 */
const ROLE_PATH_ALLOWLIST: Readonly<Record<string, ReadonlySet<string>>> = {
  // Kagoya VPS の dtako ingest 系。**VPS は 2026-08-26 時点で停止中だが、この行は
  // 意図して残している** — 本番 KV に `device-dtako-ingest` の credential が 4 本
  // live で残っており、この行だけ先に消すと mint は通ったまま転送だけ 403 になる。
  // 経緯と撤去条件 (先に 4 本を revoke) は `lib/device.ts` の
  // `DEVICE_ROLE_DTAKO_INGEST` の doc を見ること (Refs #481)。
  [DEVICE_ROLE_DTAKO_INGEST]: new Set(["/api/dtako-logs/bulk", "/api/upload"]),
  // dtako-scraper-relay (無人 cron) のスクレイプ履歴 (Refs
  // ohishi-exp/nuxt-dtako-admin#931 = 無人実行が履歴に載らない / #933 = 履歴の
  // 読みが 403)。どちらも rust の `tenant_router()` = `require_tenant_header` の
  // data 経路なので `alc-internal-proxy` では通せない (あちらは data 経路を
  // 意図的に allowlist から外している — #434 の X-Tenant-ID 詐称対策)。
  //
  // **この allowlist は method を見ない** (下の `allowed.has(backendPath)`) ので、
  // `/api/scraper/history` の 1 行で **GET (履歴を読む) と POST (無人実行を
  // 載せる) の両方**が通る。**意図的にそうしている** — 読めない履歴に書いても
  // 意味が無く、#931 と #933 は同じ 1 経路で直る。
  [DEVICE_ROLE_DTAKO_RELAY]: new Set(["/api/scraper/history", "/api/dtako/events/etags"]),
  // 旧システム (オンプレの nginx) が ETC カードの引き継ぎの候補 (ナンバー交換の旧ナンバー) を
  // 引く読み取りの 1 本 (ippoan/alc-carins-worker の plate-history。`?suffix=` は query なので
  // pathname の完全一致のまま通る)。method は見ないが、worker 側にこの path の POST は無い (405)。
  [DEVICE_ROLE_CARINS_READER]: new Set(["/api/car-inspections/plate-history"]),
  // carins (nuxt-pwa-carins) の車検証ファイル upload。ohishi-data の無人 box
  // (ohishi-exp/smb-watch) と、ブラウザからの share_target 経由の人間操作が
  // どちらもこの 1 path に集まる。rust の `require_tenant_header` data 経路
  // なので `alc-internal-proxy` では通らない (Refs ippoan/nuxt-pwa-carins#54)。
  //
  // 上の relay 行と同じく **method を見ない**ので `/api/files` は GET (保存済み
  // ファイルの一覧) と POST (upload) の両方が通る。**意図的にそうしている** —
  // carins は同じ path から一覧も取るため。path はこの 1 本だけに絞る
  // (`lib/device.ts` の `DEVICE_ROLE` doc = 盗難時も「1 tenant の車検証
  // upload」に blast radius を限定する前提)。AlcoholChecker の報告の口は
  // method まで縛って `UPLOADER_ROUTES` に置く。
  [DEVICE_ROLE]: new Set(["/api/files"]),
};

/** 「スマホの画面を共有」が使う口: つないだ携帯 1 台の台帳と記録。一時鍵 (`device-phone-share`) に通すのはこれだけ */
const PHONE_SHARE_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: "POST", pattern: /^\/api\/company-phones$/ },
  { method: "GET", pattern: /^\/api\/company-phones\/[0-9a-f-]{36}\/events$/i },
  { method: "POST", pattern: /^\/api\/company-phones\/[0-9a-f-]{36}\/events$/i },
];

const UUID_SEGMENT = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

/**
 * `device-kiosk` role (alc-app キオスク端末) 専用の method + path 許可表
 * (ippoan/alc-app#227)。`ROLE_PATH_ALLOWLIST` は method を見ない設計だが、
 * kiosk は打刻以外の読み書き (employees 照会 / measurements / tenko / upload 等)
 * を広く開ける必要があり、method を見ずに path だけで許可すると
 * 例えば `/api/employees/{id}` の GET (照会) しか要らない口から DELETE
 * (削除) まで通ってしまう。そのため kiosk だけ method も照合する。
 *
 * pattern は両端を `^…$` で固定し、可変 segment は `[^/]+` のみ許可する
 * (segment 過多・末尾スラッシュ等の紛れ込みを防ぐ)。照合対象は pathname
 * (`backendPath`、query を含まない) と `request.method`。
 *
 * 管理画面系 (employees の作成・削除・免許・NFC 更新、schedules の CRUD、
 * records、webhooks 等) や、rust 側が AuthUser 必須の経路
 * (`/api/tenko/sessions/{id}/resume`。中断で終了 `…/close-interrupted` も同じ)、マスタ更新用の
 * `/api/carrying-items/{id}` はここに入れない — kiosk が実際に呼ぶ経路だけ。
 *
 * 点呼の dashboard / sessions 一覧・詳細・中断 (Refs ippoan/alc-app#227
 * フォローアップ) は、kiosk の「管理者タブ」(RoleAuthGate の manager 要件 =
 * NFC + 顔認証で通過、Google ログイン不要) が既定表示で呼ぶ経路なので含める。
 * resume・close-interrupted は上のとおり対象外 (キオスクからは再開も終了もさせない)。
 *
 * 管理者タブの「測定履歴」(一覧) と、点呼詳細から開く測定詳細 (測定 1 件・
 * 顔写真・動画) も、同じ理由で含める (Refs ippoan/alc-app-s3#135)。
 * **server は manager かどうかを検査しない** (RoleAuthGate の NFC + 顔認証は
 * クライアント側の判定)。よってこの 4 本は **kiosk JWT の保持者全員に、
 * tenant の全測定・顔写真・動画 (生体の個人情報を含む) を開く**。これは
 * 意図した判断 (先例: `GET /api/employees/face-data` は既に開いている)。
 * 他の管理者タブの GET はここに入れない。
 *
 * 車検期限の照合 (body に管理番号 / 車両 ID、Refs ippoan/alc-app-s3#110)。応答は
 * 期限・matched_by・登録番号だけで、所有者・住所は rust 側が返さない。
 *
 * NFC 照会 (Refs ippoan/rust-alc-api#644)。旧い GET エンドポイントは、免許証 IC 由来の
 * 16 桁 ID を URL パスに載せていたため、アクセスログ・Referer・devtools に平文で
 * 残っていた。rust-alc-api 側が `POST /api/employees/lookup` (body に `nfc_id`) へ
 * 移したのに合わせ、こちらも同じ形に置き換える (追加ではなく差し替え。旧 GET entry は
 * 残さない)。読み取り専用の口 (body で照会するだけ) で、`/api/car-inspections/lookup`
 * と同型。
 *
 * 指静脈テンプレートの登録・1:N 照合 (Refs ippoan/vein-match#20)。**登録は顔
 * (`PUT /api/employees/{id}/face`) と同じ扱いにする、というユーザー判断**
 * (2026-09-25) で、`PUT /api/vein/templates/{employee_id}` (上書き登録) と
 * `POST /api/vein/identify` (1:N 照合、当たった人の学習後テンプレートをサーバーが
 * 書き戻す) をここに入れる。`GET /api/vein/templates` (オフライン照合用の
 * テンプレート一覧) は **tenant 全員の指静脈テンプレート = 生体情報を開く口**で、
 * `GET /api/employees/face-data` と同じ判断でここに入れる。**削除
 * (`DELETE /api/vein/templates/{employee_id}`) は入れない** — 顔にもキオスクの
 * 削除口は無く (管理者の browser JWT だけ)、指静脈もそれに揃える。
 *
 * 指静脈モジュールの記録 (照合を端末のモジュールへ移す M-b、Refs ippoan/alc-app#436):
 * `PUT /api/vein/templates/{employee_id}/module` (モジュールが作った記録全体の預け入れ) と
 * `GET /api/vein/module-templates` (承認済みの記録の一覧。端末が自分のモジュールへ書き戻す)
 * を入れる。後者は `GET /api/vein/templates` と同じ到達面 (tenant の承認済み生体記録を
 * キオスクへ) で、**alc-vein-worker は tenant ヘッダーだけを信じるので、認可はこの表だけで
 * 決まる**。本番・開発用の端末とも使う (alc-app の `usesVeinModule`)。測定台の鍵にも同じ 2 本を
 * 開ける (下の `BP_STATION_ROUTES`)。
 *
 * 運行管理者による承認 (Refs ippoan/alc-app#436): `GET /api/vein/module-templates/pending`
 * (承認待ちの記録の一覧。名前・版・登録した端末の id だけで、記録の中身は返さない) と
 * `POST /api/vein/templates/{employee_id}/approve-by-employee` を入れる。**管理者のログインが
 * 無い端末の口を開けて良い理由**: 承認者は端末の画面で管理者自身が指静脈を照合して決まる社員
 * (`approver_employee_id`) で、利用者の権限ではない。alc-vein-worker が承認者の役割
 * (manager か admin)・承認者自身の承認済みの登録・自己承認でないことを毎回検査して拒否する
 * (403 `approver_not_manager` / `approver_not_enrolled` / `self_approval`)。版 (`updated_at`)
 * が違えば 409 で書かない。端末が書けるのは「承認待ち → 承認済み」だけで、削除・内容の書き換えは
 * できない。管理者のログインの口 (`GET /api/vein/templates/pending`・`POST …/approve`) は別で、
 * 端末の表には入れない。測定台の鍵にも同じ 2 本を開ける。
 *
 * 未承認の顔の承認 (Refs ippoan/alc-app#1033、2026-12-14 ユーザー決定): 指静脈と同じ形で、
 * `POST /api/employees/{id}/face/approve-by-employee` と、承認する前に本人かを見る登録の顔写真
 * `GET /api/employees/{id}/face-photo` を開ける (`{id}` は UUID の形に限る)。承認者は端末で運行管理者が
 * 顔 (1:1) か指静脈 (1:N) で確かめて決まる社員で、alc-people-worker が役割 (manager か admin)・
 * 確かめた方法の登録が承認済みか・自己承認でないかを毎回検査する (403 `approver_not_manager` /
 * `approver_not_enrolled` / `self_approval`)。版 (`face_embedding_at`) が違えば 409。書けるのは
 * 「承認待ち → 承認済み」だけで、却下 (`PUT …/face/reject`)・管理者の承認 (`PUT …/face/approve`) は開けない。
 * 承認待ちの一覧は既存の `GET /api/employees` (`face_approval_status`) で引く。キオスク・測定台・席の鍵の 3 表に同じ 2 本。
 *
 * 端末で撮った記録の追加 (`PUT /api/vein/templates/{employee_id}/module/devices`、Refs ippoan/alc-app#558):
 * 乗務員がほかの端末で「この端末の指を足す」と、その端末のモジュールが作った記録を預ける
 * (同じ端末なら差し替え)。撮った端末は auth-worker が付ける `X-Device-Id` (token の sub) で決まり、
 * 端末が名乗る値ではない。足せるのは承認済みの記録を持つ乗務員だけで (alc-vein-worker が 409)、
 * 足した記録は承認を挟まずにその端末向けの記録へ組まれる (オーナー決定 2026-10-31)。
 * `GET /api/vein/module-templates` は端末の token なら、その端末向けに組んだ記録を返す。
 * 測定台と運行管理者席の鍵にも同じ 1 本を開ける。
 *
 * 照合が通った後の入れ替え (`POST /api/vein/templates/{employee_id}/module/devices/rotate`):
 * 指静脈の照合が通った直後にその端末で撮った 1 本で、その端末へ配っている記録の一番古い 1 本を入れ替え、
 * その端末の記録として預ける (上の PUT と同じ行を差し替える)。書けるのは上の PUT と同じ範囲
 * (撮った端末は `X-Device-Id`、承認済みの記録を持つ乗務員だけ) で、返すのはその端末へ配る記録 =
 * `GET /api/vein/module-templates` で既に読める範囲。新しい種類の到達面ではない。
 * 測定台と運行管理者席の鍵にも同じ 1 本を開ける。
 *
 * 枠の覚えの照らし合わせ (`POST /api/vein/templates/{employee_id}/module/devices/study-check`、Refs ippoan/alc-app#817):
 * 端末のモジュールの id の枠に覚えさせた各件が、持ち主の指か・他の誰と合うかを返す。書き換えない
 * (遠隔命令 `vein_study_check` が呼ぶ)。読むのはその端末へ配っている記録の範囲で、rotate と同じ端末に開ける。
 *
 * 指静脈の認証ログ (`POST /api/vein/auth-shots` と `GET /api/vein/auth-log/enabled`、Refs ippoan/alc-app-s3#352):
 * 照合の後に裏で、その場の撮影と認証の状態を alc-vein-worker へ預ける口。撮影は生体データなので、
 * **検証用テナントだけ** (AUTH_CONFIG KV `vein_auth_log_tenants` の一覧に鍵のテナントが載っているときだけ)
 * 転送し、載っていなければ転送せず 204 で捨てる。保存は alc-vein-worker が暗号化して行う。
 * `GET /api/vein/auth-log/enabled` は転送せず auth-worker が同じ KV だけを見て `{"enabled": bool}` を返す
 * (載っていない・KV が空・壊れている = false)。どちらも端末が自分のテナントについて書く・訊くだけで、
 * 読み出しの口は無く、他テナントや他人の記録へは届かない。新しい種類の到達面ではない。
 * 測定台と運行管理者席の鍵にも同じ 2 本を開ける。
 *
 * 本人が決まった照合のあとの 1:1 の確かめ (`POST /api/vein/verify-shot`、body `{employee_id, shot}`、Refs ippoan/alc-app-s3#352):
 * 免許証などで本人が決まった照合でモジュールが外れたときに、その場の撮影を **その人の承認済みの記録とだけ**
 * 比べて `{matched, rule, scores}` を返す。返すのは合否と点数だけで生体記録は返さず、保存もしない。
 * `POST /api/vein/identify` (1:N、tenant 全員の記録に当てて人を探す) と違い相手は 1 人に限るので、
 * 新しい種類の到達面ではない (alc-vein-worker 側は tenant ヘッダーを信じ、認可はこの表だけ)。
 * 測定台と運行管理者席の鍵にも同じ 1 本を開ける。
 *
 * 照合の結果 (`POST /api/vein/match-events`、Refs ippoan/alc-app#813): 照合 1 回ごとに、モジュールの判定
 * (成功・不一致、当たった枠と持ち主、静脈の層・指紋互換の層の番号と点数、撮影の明るさ、覚えに書かれた枠) を
 * alc-vein-worker へ 1 行預ける。毎朝の指静脈の日報で、端末ごと・人ごとの成否と不一致の型を分析するため。
 * 生体データ (記録・撮影) は送らない。書くのは自分のテナント・自分の端末 (`X-Device-Id`) の行だけで、
 * 読み出しの口は無い。認証ログ (`auth-shots`) と違い撮影を含まないので、テナントの一覧で絞らない。
 * 測定台と運行管理者席の鍵にも同じ 1 本を開ける。
 *
 * 顔認証の結果 (`POST /api/vein/face-events`、Refs ippoan/alc-app#975): 顔認証 (1:1) の照合・登録が終わるたびに、結果
 * (通った・通らなかった・理由・一致度・画面が既存の `POST /api/upload/face-photo` で上げた写真の URL) を alc-vein-worker へ
 * 1 行預ける。不一致が続いたとき・登録の結果のメールと、毎朝の日報・認証の一覧に使う。書くのは自分のテナント・自分の端末
 * (`X-Device-Id`) の行だけで、読み出しの口は無い (一覧は管理者のログインと運行管理者席の鍵の `GET /api/vein/auth-log`。キオスク・測定台の鍵には開けない)。乗務員 ID はワーカーが
 * そのテナントの社員か確かめる。match-events と同じく 3 つの鍵 (キオスク・運行管理者席・測定台) に開ける。
 *
 * 登録の重複の通知 (`POST /api/vein/enroll-collisions`、Refs ippoan/alc-app#745): 指静脈の登録がモジュールの
 * 重複検査で止まったとき、端末が alc-vein-worker に管理者へのメールを送らせる。生体記録は返さず、書くのは通知の
 * 記録だけ。運行管理者席の鍵にも同じ 1 本を開ける (席の画面の「指静脈の登録」から呼ばれるため)。**同じ件で足した
 * 「端末の一時除外の管理」の口は管理者の口で、端末の表には入れない** (管理者の browser JWT だけ)。
 *
 * 登録の終わりの結果のメール (`POST /api/vein/enroll-reports`、Refs ippoan/alc-app#745 #813): 指静脈の登録が成功・失敗のどちらで
 * 終わっても、端末が alc-vein-worker に管理者へのメールを 1 通送らせる。本文は結果・枚ごとの判定・似ていた相手の乗務員 ID
 * (氏名はサーバーで引く) だけで、生体データは含まず、サーバーは保存もしない。enroll-collisions と同じく運行管理者席・測定台の鍵にも開ける
 * (登録の画面が同じ composable を使うため)。
 * 同じ path の `GET /api/vein/enroll-reports?employee_id=<uuid>&limit=<1..50>` (Refs ippoan/alc-app-s3#390) は、端末の画面の
 * 「指静脈の診断」が、その人の 24 時間以内の登録の失敗の履歴 (結果・点数など) を読む口。撮影は返さない。端末の前に居る人なら
 * 誰でも見られる・どの会社でも、がオーナー決定で、認証ログ (`vein_auth_log_tenants`) のテナントの一覧では絞らない。
 * 読むのは鍵のテナントの行だけ (alc-vein-worker は tenant ヘッダーを信じる)。3 つの鍵 (キオスク・運行管理者席・測定台) に開ける。
 *
 * 指静脈の診断の結果の送信 (`POST /api/vein/diagnosis-reports`、Refs ippoan/alc-app-s3#390): 診断の画面の「結果を送信」で、
 * 各回の点数・記録の各枚との比べ・CAPLOG / MATCHLOG の行を alc-vein-worker に預ける (撮影は含まない。R2 に 1 日)。書くだけの口で、
 * 同じ path の GET (テナント全体の点数を返す) は開発者の MCP 用で、**端末の鍵には開けない**。3 つの鍵に開ける (診断の画面が同じため)。
 * 記録の置き換え (`POST /api/vein/diagnosis-reports/replace`、同 #390): 診断の結果から、記録の弱い 1 枚を診断の撮影で置き換える
 * 提案と実行。alc-vein-worker が「その端末が送った診断だけ」に縛る。3 つの鍵に開ける。
 *
 * 端末が指静脈の記録をモジュールの枠に書き直したことの報告 (`POST /api/vein/device-sync-reports`、Refs ippoan/alc-app#745):
 * 乗務員・枠・記録の hash と版・書いた時刻だけで、生体データは送らない。管理者の「人ごとのタブ」が「その人の記録が各端末に届いたか」を
 * 見るのに使う。enroll-reports と同じく運行管理者席・測定台の鍵にも開ける (同期の composable が同じため)。
 *
 * カードの持ち主の照会 (`POST /api/timecard/cards/lookup`、body に `card_id`、
 * Refs ippoan/alc-app#387)。運転者の端末 (ブラウザ) に USB で繋いだ機体が社員証を読んだとき、
 * 画面が「このカードは誰のものか」をサーバーに引くのに使う。**読み取りだけの照会**で、
 * `GET /api/timecard/cards` (台帳の全件)・`POST /api/employees/lookup` (NFC の id から
 * 同じ社員の情報) が既に在るため、新しく見える情報・新しく出来る操作は無い。**この開け方は
 * backend のこの口が打刻を書かないことに依存している** (rust-alc-api の
 * `crates/alc-misc/src/timecard.rs` の doc「この口に書き込みを足すな」)。書き込みを足す
 * 変更が入るなら、この行も見直すこと。`TENKO_MANAGER_ROUTES` の同じ行と pattern を揃えてある。
 * 測定台の鍵 (`bp-station`) には開けない。
 *
 * 機器故障の記録 (`POST /api/tenko/equipment-failures`) は、キオスクが機器の接続・読取、記録・写真の保存、
 * 通信の失敗を自動で残すための口 (自動点呼の認定要件 業務前 二十一 / 業務後 十二)。書けるのは新しい行だけで、
 * 解決の記録 (`PUT …/{id}`) は開けない。車両 (`PUT …/sessions/{id}/vehicle`) は点呼の段と同じ扱い
 * (車検証の読取か入力で、そのセッションの自動車登録番号を決める)。車両番号の候補 (`GET …/sessions/{id}/vehicle-candidates`)
 * はその段でテンキーの数字から候補を引く読み取りの口 (この端末の営業所の車両を先に並べる。`X-Device-Id` を使う)。
 *
 * 点検用の社員 (`POST /api/employees/inspection`、body なし): 通常点呼のハンバーガーの「点検」(アルコール検知器の点検) で
 * 測定の名義にする社員 (社員番号 99999「点検用」) を引き、テナントに居なければ alc-people-worker がその場で作る。
 * 管理画面の社員の作成 (`POST /api/employees`) は開けないまま — この口で作れるのは社員番号・名前・役割が固定の 1 人だけで、
 * 端末の送る値では何も決まらない。キオスクの鍵だけ (測定台・運行管理者席には開けない)。
 *
 * 日報・ETC利用明細書の印刷 (Refs ippoan/alc-app#1191): 通常点呼の画面が、端末の営業所の車両のうち直近に読み取った運行を
 * 表にして印刷する。読むだけの GET 4 本 — この端末の営業所の車両の登録番号 (`GET /api/tenko/device-vehicles`。営業所は
 * `X-Device-Id` から measurements が決める。vehicle-candidates と同じ判定)、PDF の一覧
 * (`GET /api/dtako/print-docs/recent`)、PDF 1 件 (`GET /api/dtako/print-docs/{unko_no}/{daily|etc}`、運行 NO は数字に固定)、
 * この端末のプリンター (`GET /api/device/printer`。転送せず auth-worker が鍵の記録から返す。下の `handleDevicePrinter`)。
 * **キオスクの鍵だけ** — 運行管理者席・測定台の鍵には開けない。
 *
 * 点呼の設定 (`GET /api/tenko/settings`、Refs yhonda-ohishi-alc/alc-app#676): 企業設定「体温・血圧が許容幅外のときの動き」
 * (中断 / 自動で遠隔点呼へ / 取り消し) をキオスクが読み、中断の画面のボタンを出し分ける。**読むだけ** — 設定の変更
 * (`PUT /api/tenko/settings`) は運行管理者席の鍵 (`TENKO_MANAGER_ROUTES`) だけに残す。
 *
 * 携帯で点呼 (Refs ippoan/alc-app#1237): 点呼端末が電波で出す値 (`GET /api/phone-tenko/values`) と、机に置いた携帯の答えの
 * 検算 (`POST /api/phone-tenko/verify`)。検算は署名の合った答えにだけ、鍵のテナントの社員の id・名前・免許証の番号を返す
 * (どれも `GET /api/employees` で既に見える)。携帯の登録は、1 回限りのコードを出す口
 * (`POST /api/employee-phones/register-codes`) だけを開ける (Refs ippoan/alc-app#1250)。キオスクが免許証と顔認証で本人を
 * 確かめてから呼ぶ。サーバーはその確認を見ないので、信頼の置き方は IC カードの登録 (`POST /api/timecard/cards`) と同じ。
 * 携帯の一覧と削除は開けない。**この 3 本だけ**。値と検算は運行管理者席と血圧測定台の鍵にも開ける (`TENKO_MANAGER_ROUTES`・`BP_STATION_ROUTES`)、コードを出す口はキオスクの鍵だけ
 */
const KIOSK_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: "GET", pattern: /^\/api\/employees$/ },
  { method: "POST", pattern: /^\/api\/employees\/inspection$/ },
  // 携帯で点呼 (上の doc)
  { method: "GET", pattern: /^\/api\/phone-tenko\/values$/ },
  { method: "POST", pattern: /^\/api\/phone-tenko\/verify$/ },
  { method: "POST", pattern: /^\/api\/employee-phones\/register-codes$/ },
  // 携帯の橋渡し (ESP32) をつないだキオスクが、着信を自動で残す 2 本だけ (書くだけ。一覧・書き直し・削除・電話帳は席の鍵だけ)。
  // 本文が `relink` の history は alc-tenko-worker が断る
  { method: "PUT", pattern: new RegExp(`^/api/tenko/phone-calls/${UUID_SEGMENT}$`) },
  { method: "POST", pattern: /^\/api\/tenko\/phone-calls\/history$/ },
  { method: "POST", pattern: /^\/api\/employees\/lookup$/ },
  { method: "GET", pattern: /^\/api\/employees\/by-code\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/employees\/face-data$/ },
  { method: "PUT", pattern: /^\/api\/employees\/[^/]+\/face$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/vein\/templates$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/rotate$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/study-check$/ },
  { method: "POST", pattern: /^\/api\/vein\/auth-shots$/ },
  { method: "POST", pattern: /^\/api\/vein\/verify-shot$/ },
  { method: "POST", pattern: /^\/api\/vein\/match-events$/ },
  // 顔認証の結果 (照合・登録 1 回 = 1 行。KIOSK_ROUTES の doc。Refs ippoan/alc-app#975)
  { method: "POST", pattern: /^\/api\/vein\/face-events$/ },
  { method: "GET", pattern: /^\/api\/vein\/auth-log\/enabled$/ },
  { method: "GET", pattern: /^\/api\/vein\/module-templates$/ },
  { method: "GET", pattern: /^\/api\/vein\/module-templates\/pending$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/approve-by-employee$/ },
  // 未承認の顔の承認 (運行管理者が端末で顔か指静脈で確かめて承認する。KIOSK_ROUTES の doc。Refs ippoan/alc-app#1033)
  { method: "POST", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face\/approve-by-employee$/i },
  { method: "GET", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face-photo$/i },
  { method: "POST", pattern: /^\/api\/vein\/identify$/ },
  { method: "POST", pattern: /^\/api\/vein\/enroll-collisions$/ },
  { method: "POST", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「登録の失敗の履歴」(読み取りだけ。上の doc の enroll-reports の段)
  { method: "GET", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「結果を送信」(書くだけ。GET は開けない。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports$/ },
  // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (worker 側で「その端末が送った診断だけ」に縛る。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports\/replace$/ },
  { method: "POST", pattern: /^\/api\/vein\/device-sync-reports$/ },
  { method: "GET", pattern: /^\/api\/employees\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/timecard\/punches$/ },
  { method: "GET", pattern: /^\/api\/timecard\/punches\/csv$/ },
  { method: "GET", pattern: /^\/api\/timecard\/cards$/ },
  { method: "POST", pattern: /^\/api\/timecard\/cards$/ },
  { method: "DELETE", pattern: /^\/api\/timecard\/cards\/[^/]+$/ },
  { method: "POST", pattern: /^\/api\/measurements$/ },
  { method: "POST", pattern: /^\/api\/measurements\/start$/ },
  { method: "PUT", pattern: /^\/api\/measurements\/[^/]+$/ },
  { method: "POST", pattern: /^\/api\/measurements\/[^/]+\/tenko$/ },
  { method: "GET", pattern: /^\/api\/measurements$/ },
  { method: "GET", pattern: /^\/api\/measurements\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/measurements\/[^/]+\/face-photo$/ },
  { method: "GET", pattern: /^\/api\/measurements\/[^/]+\/video$/ },
  { method: "POST", pattern: /^\/api\/upload\/face-photo$/ },
  { method: "POST", pattern: /^\/api\/upload\/blow-video$/ },
  { method: "POST", pattern: /^\/api\/upload\/report-audio$/ },
  // 遠隔点呼の通話の録画を上げる (運転者の端末の側。一覧・再生の GET は開けない。Refs ippoan/alc-app#870)
  {
    method: "POST",
    pattern: /^\/api\/tenko-call-recordings\/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/,
  },
  { method: "GET", pattern: /^\/api\/tenko\/schedules\/pending\/[^/]+$/ },
  { method: "POST", pattern: /^\/api\/tenko\/sessions\/start$/ },
  {
    method: "PUT",
    pattern:
      /^\/api\/tenko\/sessions\/[^/]+\/(medical|self-declaration|daily-inspection|instruction-confirm|report|carrying-items|vehicle)$/,
  },
  { method: "GET", pattern: /^\/api\/tenko\/sessions\/[^/]+\/vehicle-candidates$/ },
  { method: "POST", pattern: /^\/api\/tenko\/sessions\/[^/]+\/cancel$/ },
  // 故障の自動記録 (上の doc)
  { method: "POST", pattern: /^\/api\/tenko\/equipment-failures$/ },
  { method: "GET", pattern: /^\/api\/carrying-items$/ },
  { method: "GET", pattern: /^\/api\/devices\/settings\/[^/]+$/ },
  // 会社の携帯を USB でつないで設定する画面の記録。つないだ 1 台だけ (一覧の GET は開けない)
  ...PHONE_SHARE_ROUTES,
  { method: "PUT", pattern: /^\/api\/devices\/update-last-login$/ },
  { method: "GET", pattern: /^\/api\/tenko\/driver-info\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/tenko\/dashboard$/ },
  // 企業設定「体温・血圧が許容幅外のときの動き」を読んで中断ボタンを出し分ける (上の doc。読むだけで PUT は開けない)
  { method: "GET", pattern: /^\/api\/tenko\/settings$/ },
  { method: "GET", pattern: /^\/api\/tenko\/sessions$/ },
  { method: "GET", pattern: /^\/api\/tenko\/sessions\/[^/]+$/ },
  { method: "POST", pattern: /^\/api\/tenko\/sessions\/[^/]+\/interrupt$/ },
  { method: "POST", pattern: /^\/api\/tenko\/sessions\/[^/]+\/self-resume$/ },
  // 体温・血圧の許容幅外で中断した自動点呼から運転者が「遠隔点呼へ移行」を選ぶ (alc-measurements-worker が中断の理由で絞る。
  // Refs yhonda-ohishi-alc/alc-app#676)
  { method: "PUT", pattern: /^\/api\/tenko\/sessions\/[^/]+\/escalate-remote$/ },
  { method: "POST", pattern: /^\/api\/car-inspections\/lookup$/ },
  { method: "POST", pattern: /^\/api\/timecard\/cards\/lookup$/ },
  // 通常点呼の画面の印刷の表 (上の doc。Refs ippoan/alc-app#1191): この端末の営業所の車両・日報と ETC の PDF の一覧と 1 件・この端末のプリンター
  // (営業所の一覧 `GET /api/tenko/offices` は画面が使わなくなったので開けない)
  { method: "GET", pattern: /^\/api\/tenko\/device-vehicles$/ },
  { method: "GET", pattern: /^\/api\/dtako\/print-docs\/recent$/ },
  { method: "GET", pattern: /^\/api\/dtako\/print-docs\/[0-9]{1,32}\/(daily|etc)$/ },
  { method: "GET", pattern: /^\/api\/device\/printer$/ },
];

/**
 * `device-tenko-manager` role (運行管理者席の VoiceS3R を挿した PC) 専用の
 * method + path 許可表 (Refs ippoan/alc-app#337)。
 *
 * **入れるのは点呼予定の CRUD (`/api/tenko/schedules*`) と、遠隔点呼モニター
 * (alc-app の `TenkoRemoteAdminView.vue`) と IT点呼の受け画面が実際に呼ぶ口だけ**
 * (Refs ippoan/alc-app#387): 読み取り 6 本 (`GET /api/employees`、`GET /api/employees/{id}`、
 * `GET /api/employees/by-code/{code}`、`GET /api/tenko/sessions` (一覧)、
 * `GET /api/tenko/sessions/{id}`、`GET /api/tenko/driver-info/{id}`) と、判定 1 本
 * (`POST /api/tenko/sessions/{id}/judgment`)。足りない口が出たらその都度ここに 1 行足す (既定拒否)。
 *
 * 一覧 (`GET /api/tenko/sessions`) は、IT点呼の受け画面が「未完了の IT点呼」を
 * `?tenko_method=…&judgment_pending=true` で引く口 (query は照合に入らずそのまま転送される)。
 * 開発用の鍵に限らず席の鍵すべてに開く。同じ正規表現の GET は `KIOSK_ROUTES` に既に在り、
 * 新しい種類の到達面ではない。開くのはこの GET 1 本だけで、`/sessions/start` や `PUT`・`POST` は開けない。
 *
 * カードから社員を返す口 (`POST /api/timecard/cards/lookup`、body に `card_id`) は、IT点呼の
 * 受け画面 (ログインなし) が IC カード・免許証のタッチで「この席の運行管理者」を登録するのに使う。
 * backend 側は読み取り専用 (照会するだけで打刻しない)。開発用の鍵に限らず席の鍵すべてに開く。
 * 開くのはこの POST 1 本だけ (両端固定)。
 *
 * カメラの一覧 (`GET /api/cam-clips/cameras`) は、遠隔点呼の画面が乗務員の端末からカメラを引いて
 * 映像 (cam-room) を開くのに使う (ippoan/alc-cam の ingest。Service Binding `ALC_CAM_CLIPS`)。
 * 一覧の応答は録画の設定を除いた `id`・`name`・`device_ids` だけ (ingest が絞る)。
 *
 * **運行管理者の画面の「拠点カメラの録画」(ippoan/alc-app#674)**: 管理者ログインの無い席でも、その日の
 * イベント (`GET /api/cam-clips/events`、query は照合に入らずそのまま転送) と切り出しの再生
 * (`GET /api/cam-clips/clips/{tenant}/{camera_id}/{開始}_{終了}.mp4`) を読めるようにした。見るだけで、
 * 切り出し (`POST /api/cam-clips/clips`)・自動切り出しの実行・カメラの登録/更新・端末の候補・鍵の状態は開けない
 * (管理者だけ)。点呼の詳細の本人確認の録画 (`GET /api/cam-clips/tenko-identity?session_id=`、自己点検表 ト①。
 * Refs ippoan/alc-app#720) も同じく読み取りだけで開く。ingest 側も席の鍵にはこの GET 4 本だけを許し、切り出しは
 * キーの頭が鍵のテナントのものだけ返す。
 *
 * 指静脈の照合データの読み取り 2 本 (`GET /api/vein/module-templates`・`GET /api/vein/templates`) は、
 * 運行管理者の入口の指静脈ログインが、席の機体 (Vein Base) のモジュールと手元の写しを揃えるのに使う。
 * Vein Base を運行管理者席の鍵にした PC にはキオスクの鍵が無く、これが無いと照合データを取れない。
 * どちらも `KIOSK_ROUTES` に同じ正規表現で在る口 (tenant の承認済みの生体記録を端末へ) で、新しい種類の
 * 到達面ではない。開くのは読み取りの GET 2 本と、席の機体で撮った記録の追加
 * (`PUT /api/vein/templates/{employee_id}/module/devices`)・照合が通った後の入れ替え
 * (`POST …/module/devices/rotate`)・枠の覚えの照らし合わせ (`POST …/module/devices/study-check`)・認証ログ (`POST /api/vein/auth-shots` / `GET /api/vein/auth-log/enabled`。
 * 理由はどれも `KIOSK_ROUTES` の doc)・本人が決まった照合の 1:1 の確かめ (`POST /api/vein/verify-shot`)・
 * 指静脈の診断の登録の失敗の履歴 (`GET /api/vein/enroll-reports`。理由は `KIOSK_ROUTES` の doc)・
 * 診断の結果の送信 (`POST /api/vein/diagnosis-reports`。書くだけで GET は開けない。理由は `KIOSK_ROUTES` の doc)・
 * 記録の置き換えの提案と実行 (`POST /api/vein/diagnosis-reports/replace`。理由は `KIOSK_ROUTES` の doc) だけ (両端固定)。
 * 照合 (`POST /api/vein/identify`) は開けない。
 *
 * **席の画面の「未承認の指静脈」(オーナー決定 2026-12-02)**: 運行管理者の画面のハンバーガーから、運行管理者が
 * 席の機体 (Vein Base) で指を置いて承認待ちの指静脈を承認する。そのために承認の 2 本
 * (`GET /api/vein/module-templates/pending`・`POST /api/vein/templates/{employee_id}/approve-by-employee`) を開ける。
 * 開けて良い理由・書ける範囲は `KIOSK_ROUTES` の doc の「運行管理者による承認」と同じ (承認者は照合で決まった社員で、
 * alc-vein-worker が役割・承認者自身の登録・自己承認を毎回検査する)。キオスクと測定台の鍵に同じ正規表現で在る口で、
 * 新しい種類の到達面ではない。管理者のログインの口 (`GET /api/vein/templates/pending`・`POST …/approve`) は開けない。
 *
 * **席の画面の「顔の登録」(alc-app#975、2026-12-13 ユーザー決定)**: 運行管理者の画面のハンバーガーの「顔の登録」から
 * 顔を保存するため、`PUT /api/employees/{id}/face` (`{id}` は UUID の形に限る) と `POST /api/upload/face-photo` を開ける。
 * どちらも `KIOSK_ROUTES` に在る口で、新しい種類の到達面ではない。
 *
 * **全員の顔の特徴量 (ippoan/alc-app#1015、2026-12-14 ユーザー決定)**: `GET /api/employees/face-data`
 * (全員の顔の特徴量) を席の鍵に開ける。席の PC の顔認証は端末の IndexedDB の特徴量と比べるため、
 * これが無いと必ず一致度 0 で落ちる (2026-12-14 本社の IT点呼 PC で実害)。開けるのは GET だけで、
 * 顔の書き込みは上の `PUT /api/employees/{id}/face` 以外を開けない。`KIOSK_ROUTES` に同じ正規表現で在る口。
 *
 * **席の画面の「指静脈の登録」(オーナー決定 2026-11-06)**: 運行管理者の画面のハンバーガーから、運行者の
 * 画面と同じ登録画面を席の機体 (Vein Base) で使う。そのために登録の預け入れ 2 本
 * (`PUT /api/vein/templates/{employee_id}`・`PUT …/module`) と、NFC の id から乗務員を返す
 * `POST /api/employees/lookup` を開ける。どれも `KIOSK_ROUTES` に同じ正規表現で在る口で、新しい種類の
 * 到達面ではない。預けた記録は承認待ちで、管理者が承認するまで照合に使われない (承認の口は開けない)。
 *
 * **運行管理者のダッシュボードの読み取り専用の画面を席で開く (オーナー決定 2026-10-31)**: 席は指静脈で
 * ログインし、管理者の Google ログインは無い。その席でダッシュボード・測定の 1 件 (顔写真・動画を含む)・
 * 点呼記録と機器故障の CSV・健康の基準値・携行品・車検証の車両区分・乗務員・日別の労働時間・タイムカード
 * (カード台帳・打刻と CSV)・端末の一覧と承認待ちを **GET だけ** 読めるようにした。これにより健康・生体
 * (顔写真・動画)・労務 (労働時間・打刻) の情報が、席の鍵から tenant 単位で読めるようになる (承知の上の判断)。
 * 書き込み (登録・更新・削除・承認など) は開けない — 管理者の Google ログインだけ。`{id}` は UUID の形に限る
 * (`GET /api/measurements/start` などを拾わない)。一覧 (`GET /api/measurements`) は入れていない。
 * backend が `X-Device-Role` で role を絞る口があれば、そちらの変更が別途要る (PR 本文の表を参照)。
 *
 * **認証の履歴 (`GET /api/vein/auth-log`、2026-12-15 ユーザー決定。Refs yhonda-ohishi-alc/alc-app#676)**: 運行管理者の画面
 * (`?role=manager`) のタブで、何時に・どの端末で・誰が指静脈と顔で照合したか (本人も不一致も、写真の URL を含む) を
 * 読む。**管理者のログインが無い席の鍵だけでも見せる** (ユーザーの決定)。読み取りの GET 1 本だけで、書き込みは無い。
 * 見えるのは鍵のテナントの行だけ (alc-vein-worker は tenant ヘッダーで絞る)。alc-vein-worker は端末の鍵なら
 * 種類を問わず通すので、**どの鍵に見せるかの絞り込みはこの表だけが担う**。キオスク (`KIOSK_ROUTES`) と測定台
 * (`BP_STATION_ROUTES`) の鍵には入れない — 乗務員が触る端末から、他の乗務員の認証の記録と写真を読ませないため
 * (`GET /api/vein/auth-log/enabled` は別の口で、そちらは 3 つの鍵に在る)。
 * 履歴の 1 行の写真 (`GET /api/auth-log/{vein|face}/{id}/photo`。`{id}` は履歴の行の id で UUID の形に限る) も同じ理由で
 * 運行管理者席の鍵にだけ開ける。写真の URL は置き場の内部の URL で画面から直接は読めないため、置き場を持つ
 * alc-measurements の口から読む (見えるのは鍵のテナントの写真だけ)。
 *
 * **入れない口 (モニターが呼ばない、または席が行を持たない)**:
 * - `GET /api/devices/settings/{id}` — 運行管理者席は devices に行を持たない。
 * - `/api/timecard/cards` の書き込み (登録 POST・`{id}` の DELETE・bulk)、`{id}` の GET、
 *   `/api/timecard/punch` — 席はカードの管理も打刻もしない
 *   (カード台帳と打刻の一覧・CSV の GET は上のオーナー決定で開けた)。
 *
 * **判定の POST は運行管理者の鍵すべてに通す。** 「dev の鍵だけ」に絞るのは backend
 * (rust-alc-api) の仕事で、`X-Device-Role` と `X-Device-Dev` を見て判断する。ここでは
 * dev を条件にしない。
 *
 * **運行管理者の点呼の一覧の取り消し・中断・再開・中断で終了** (`POST /api/tenko/sessions/{id}/cancel`・
 * `…/interrupt`・`…/resume`・`…/close-interrupted`) も、判定と同じく運行管理者の鍵すべてに通す。席の PC は管理者の
 * ログインが無く、一覧 (GET) は席の鍵で読めるのに操作だけ送れなかったため。触れる点呼の範囲は
 * 判定と同じで (開発用の席の鍵はどの点呼も、本番の席の鍵は IT点呼 だけ。2026-11-02 ユーザー決定)、
 * 絞るのは alc-measurements-worker (`X-Device-Role` と `X-Device-Dev` を見る)。
 *
 * `{id}` は UUID の形に限る (`UUID_SEGMENT`)。`KIOSK_ROUTES` の `GET /api/employees/{id}` は
 * `[^/]+` で `face-data` にも当たるが (kiosk は face-data を別途許可している)、こちらで
 * 真似すると `by-code` など他の固定 path や、今後足される固定 path まで拾ってしまうため
 * (face-data は上の別の行で明示的に開けている)。
 *
 * **`ROLE_PATH_ALLOWLIST` (method を見ない Set) ではなくこちらの方式にした理由**:
 * 予定の取得・更新・削除は `/api/tenko/schedules/{id}` で **path が可変**なので、
 * 完全一致の Set では表現できない。regex が要る以上、ついでに method も照合して
 * おく方が安い (kiosk と同じ理由 — 一覧しか要らない口から DELETE まで通さない)。
 *
 * rust-alc-api 側は `crates/alc-tenko/src/tenko_schedules.rs` の `tenant_router()`
 * (= `require_tenant_header` の data 経路、`AuthUser` 不要) で、この 3 path に
 * create / batch_create / list / get / update / delete が載っている。
 * `/api/tenko/schedules/pending/{employee_id}` は運行者端末 (kiosk) の口なので
 * 対象外 (2 segment なので下の `[^/]+$` にも当たらない)。
 *
 * `batch` は `{id}` の pattern にも当たる (GET/PUT/DELETE も通る) が、予約語として
 * 除外はしていない — 転送先は同じ予定リソースで、rust 側は `batch` に POST しか
 * 生やしていないので 405 になるだけ。許可の範囲は広がらない。
 */
/*
 * アルコール検知メールの宛先 (alc-app の運行管理者の画面の「アルコール検知メールの宛先」): メールのある宛先の一覧 (`GET /api/notify/alert-mail`)・
 * メールの宛先の追加 (`POST`)・グループ「アルコール検知」への出し入れ (`PUT /api/notify/alert-mail/{uuid}`) と、テスト送信
 * (`POST /api/measurements/alert-test`) を運行管理者席の鍵に開ける (ユーザー決定 2026-12-05)。見えるのはメールのある宛先の名前とメール、
 * 書けるのはメールの宛先の追加とこのグループの出し入れだけ。**汎用の宛先・グループの口 (`/api/notify/recipients`・`/api/notify/groups`) は
 * 開けない** (電話番号や他のグループに届かない)。キオスク・測定台の鍵には開けない。口の実体は ippoan/alc-notify-worker、
 * テスト送信の席の鍵の判定は ippoan/alc-measurements-worker。
 *
 * 名前の無い着信の LINE WORKS の知らせの宛先 (運行管理者の画面のタブ「LINE WORKS 通知」。Refs ippoan/alc-app#1130): 宛先の一覧
 * (`GET /api/notify/lineworks-notice`)・グループ「着信の名前なし」への出し入れ (`PUT`)・LINE WORKS のメンバーの候補
 * (`GET /api/notify/lineworks-notice/candidates`) も運行管理者席の鍵に開ける (ユーザー決定 2026-12-20。席でもメンバーから選んで足せる)。
 * 見えるのは名前と LINE WORKS の user_id だけで、メール・電話番号は応答に無い (alc-notify-worker が載せない)。
 * **ただし `?group=bug-report` (不具合の報告の宛先。システム管理者の画面だけで扱う) は席の鍵では 403**
 * ({@link isBugReportNoticeGroup}。Refs ippoan/alc-app#1182)。`group` が 1 つでも bug-report (大文字小文字を
 * 無視) なら拒む — 重ねた `group` や大文字違いで alc-notify-worker の解釈とずれても席から届かない。
 */
const TENKO_MANAGER_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: "GET", pattern: /^\/api\/tenko\/schedules$/ },
  { method: "POST", pattern: /^\/api\/tenko\/schedules$/ },
  { method: "POST", pattern: /^\/api\/tenko\/schedules\/batch$/ },
  { method: "GET", pattern: /^\/api\/tenko\/schedules\/[^/]+$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/schedules\/[^/]+$/ },
  { method: "DELETE", pattern: /^\/api\/tenko\/schedules\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/employees$/ },
  { method: "GET", pattern: new RegExp(`^/api/employees/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: /^\/api\/employees\/by-code\/[^/]+$/ },
  // 登録済みの携帯の全員分 (名前・機種・アプリの状態。見るだけ。ユーザー決定 2026-12-24、Refs ippoan/alc-app#1250)
  { method: "GET", pattern: /^\/api\/employee-phones\/overview$/ },
  // 席でかざした携帯 (社員アプリ) で運行管理者を決める: 携帯に聞く値と、答えの検算 (Refs ippoan/alc-app#1250)。
  // 検算は署名の合った答えにだけ、席の鍵で既に見える社員の id・名前を返す。登録のコードを出す口は開けない
  { method: "GET", pattern: /^\/api\/phone-tenko\/values$/ },
  { method: "POST", pattern: /^\/api\/phone-tenko\/verify$/ },
  // 席の画面の「指静脈の登録」が NFC で乗務員を決める (下の doc)
  { method: "POST", pattern: /^\/api\/employees\/lookup$/ },
  // 席の画面の「顔の登録」(alc-app#975、2026-12-13 ユーザー決定。上の doc)
  { method: "PUT", pattern: new RegExp(`^/api/employees/${UUID_SEGMENT}/face$`) },
  { method: "POST", pattern: /^\/api\/upload\/face-photo$/ },
  // 席の PC の顔認証が全員の顔の特徴量を端末に持つ (alc-app#1015、2026-12-14 ユーザー決定。上の doc)
  { method: "GET", pattern: /^\/api\/employees\/face-data$/ },
  { method: "GET", pattern: /^\/api\/tenko\/sessions$/ },
  { method: "GET", pattern: new RegExp(`^/api/tenko/sessions/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: new RegExp(`^/api/tenko/driver-info/${UUID_SEGMENT}$`) },
  { method: "POST", pattern: new RegExp(`^/api/tenko/sessions/${UUID_SEGMENT}/judgment$`) },
  // 対面点呼に切り替えた点呼の判定の前に、車両と運行管理者の所属営業所の照合を見る (判定の画面が表示する)
  { method: "GET", pattern: new RegExp(`^/api/tenko/sessions/${UUID_SEGMENT}/in-person-scope$`) },
  // IT点呼の画面の「遠隔点呼の試験」が相手の営業所を選び、その営業所の端末の拠点カメラを出す (一覧の GET だけ。書き込みは開けない)
  { method: "GET", pattern: /^\/api\/tenko\/offices$/ },
  // IT点呼の受け画面が「この席の運行管理者」を登録したことを交代の記録に残す (席は X-Device-Id。読むのは admin だけ)
  { method: "POST", pattern: /^\/api\/tenko\/seat-manager-changes$/ },
  // 携帯への電話の着信履歴 (点呼受付の画面が自動で残し、人が手で足す・書き直す。携帯の名前・電話帳・電話の時の位置も)
  { method: "GET", pattern: new RegExp(`^/api/tenko/phone-calls(/phone-book|/${UUID_SEGMENT}/(positions|lineworks-owner))?$`) },
  { method: "POST", pattern: /^\/api\/tenko\/phone-calls(\/history|\/phone-book)?$/ },
  // 着信の番号の持ち主 (LINE WORKS の人) と社員を結び付ける。だれを結び付けてよいかは alc-tenko が決める
  // (血圧の通知の設定 /api/bp-notify は席の鍵に開けない。結び付けは device-admin の権限の判定に使うため)
  { method: "POST", pattern: new RegExp(`^/api/tenko/phone-calls/${UUID_SEGMENT}/link$`) },
  { method: "PUT", pattern: new RegExp(`^/api/tenko/phone-calls/${UUID_SEGMENT}$`) },
  { method: "PATCH", pattern: new RegExp(`^/api/tenko/phone-calls/${UUID_SEGMENT}$`) },
  { method: "DELETE", pattern: new RegExp(`^/api/tenko/phone-calls/(phone-book/)?${UUID_SEGMENT}$`) },
  { method: "PUT", pattern: /^\/api\/tenko\/phone-call-phones\/[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/ },
  // 検知器の測定に付ける始業・中間・終業の印と、その頃の車両 (引くのは POST。測定の組を本文で渡すため)
  { method: "PUT", pattern: /^\/api\/tenko\/measurement-marks$/ },
  { method: "POST", pattern: /^\/api\/tenko\/measurement-marks\/lookup$/ },
  // 着信履歴に出す営業所の略称 (一覧と登録)
  { method: "GET", pattern: /^\/api\/tenko\/office-short-names$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/office-short-names$/ },
  // 点呼簿 (Excel) の振り分けの、日ごとの実行の記録 (Refs ippoan/alc-app#1214)
  { method: "GET", pattern: /^\/api\/tenko\/sheet-runs$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/sheet-runs$/ },
  // 運行管理者の略称 (一覧と登録。Refs ippoan/alc-app#1196)
  { method: "GET", pattern: /^\/api\/tenko\/manager-short-names$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/manager-short-names$/ },
  // 遠隔点呼の乗務員ごとの指示事項 (点呼受付の一覧・登録・更新・削除。Refs ippoan/alc-app#1317)
  { method: "GET", pattern: /^\/api\/tenko\/employee-instructions$/ },
  { method: "POST", pattern: /^\/api\/tenko\/employee-instructions$/ },
  { method: "PUT", pattern: new RegExp(`^/api/tenko/employee-instructions/${UUID_SEGMENT}$`) },
  { method: "DELETE", pattern: new RegExp(`^/api/tenko/employee-instructions/${UUID_SEGMENT}$`) },
  // その登録 (共通・乗務員ごと) の履歴
  { method: "GET", pattern: /^\/api\/tenko\/instruction-history$/ },
  // 運行管理者の勤務割 (勤務の型の一覧・登録・更新・削除と、日ごとの割り当て。Refs ippoan/alc-app#1196)
  { method: "GET", pattern: /^\/api\/tenko\/manager-shifts$/ },
  { method: "POST", pattern: /^\/api\/tenko\/manager-shifts$/ },
  { method: "PUT", pattern: new RegExp(`^/api/tenko/manager-shifts/${UUID_SEGMENT}$`) },
  { method: "DELETE", pattern: new RegExp(`^/api/tenko/manager-shifts/${UUID_SEGMENT}$`) },
  { method: "POST", pattern: /^\/api\/tenko\/manager-shift-groups$/ },
  { method: "PUT", pattern: new RegExp(`^/api/tenko/manager-shift-groups/${UUID_SEGMENT}$`) },
  { method: "DELETE", pattern: new RegExp(`^/api/tenko/manager-shift-groups/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: /^\/api\/tenko\/manager-roster$/ },
  // 運行の一覧 (alc-dtako。クエリ date_from・date_to・page・per_page は pattern の外)。点呼簿 (Excel) が運行の時間帯で車両の行を決めるため (Refs ippoan/alc-app#1214)
  { method: "GET", pattern: /^\/api\/operations$/ },
  // 位置のログの読み取り 3 口 (alc-dtako。クエリは pattern の外)。点呼簿 (Excel) の車両の行に動態を出すため (Refs ippoan/alc-app#1214)。current/select・by-date・bulk は開けない
  { method: "GET", pattern: /^\/api\/dtako-logs\/by-date-range$/ },
  { method: "GET", pattern: /^\/api\/dtako-logs\/current$/ },
  { method: "GET", pattern: /^\/api\/dtako-logs\/added$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/manager-roster$/ },
  // 運行管理者の点呼タブ (alc-app の `HubMeasurementsViewer.vue`。管理画面と同じ点呼の表) の一覧 (GET だけ。取り込みは開けない)
  { method: "GET", pattern: /^\/api\/hub\/measurements$/ },
  // 運行管理者の点呼の一覧 (alc-app の `TenkoSessionMonitor.vue`) の取り消し・中断・再開・中断で終了 (上の doc)
  { method: "POST", pattern: new RegExp(`^/api/tenko/sessions/${UUID_SEGMENT}/(cancel|interrupt|resume|close-interrupted)$`) },
  { method: "POST", pattern: /^\/api\/timecard\/cards\/lookup$/ },
  { method: "GET", pattern: /^\/api\/cam-clips\/cameras$/ },
  // 運行管理者の画面の「拠点カメラの録画」(一覧と再生だけ。下の doc)
  { method: "GET", pattern: /^\/api\/cam-clips\/events$/ },
  // 点呼の詳細の「本人確認のときの録画」(点呼 1 件の本人確認と切り出し。Refs ippoan/alc-app#720)
  { method: "GET", pattern: /^\/api\/cam-clips\/tenko-identity$/ },
  {
    method: "GET",
    pattern: new RegExp(`^/api/cam-clips/clips/${UUID_SEGMENT}/${UUID_SEGMENT}/[0-9]{8}T[0-9]{6}_[0-9]{8}T[0-9]{6}\\.mp4$`),
  },
  { method: "GET", pattern: /^\/api\/vein\/module-templates$/ },
  { method: "GET", pattern: /^\/api\/vein\/templates$/ },
  // 席の画面の「未承認の指静脈」(運行管理者が席の機体で指を置いて承認する。下の doc)
  { method: "GET", pattern: /^\/api\/vein\/module-templates\/pending$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/approve-by-employee$/ },
  // 未承認の顔の承認 (運行管理者が端末で顔か指静脈で確かめて承認する。KIOSK_ROUTES の doc。Refs ippoan/alc-app#1033)
  { method: "POST", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face\/approve-by-employee$/i },
  { method: "GET", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face-photo$/i },
  // 席の画面の「指静脈の登録」(承認待ちとして預ける。下の doc)
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module$/ },
  // 登録がモジュールの重複検査で止まったときの管理者への通知 (KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/enroll-collisions$/ },
  { method: "POST", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「登録の失敗の履歴」(読み取りだけ。上の doc の enroll-reports の段)
  { method: "GET", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「結果を送信」(書くだけ。GET は開けない。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports$/ },
  // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (worker 側で「その端末が送った診断だけ」に縛る。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports\/replace$/ },
  { method: "POST", pattern: /^\/api\/vein\/device-sync-reports$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/rotate$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/study-check$/ },
  { method: "POST", pattern: /^\/api\/vein\/auth-shots$/ },
  { method: "POST", pattern: /^\/api\/vein\/verify-shot$/ },
  { method: "POST", pattern: /^\/api\/vein\/match-events$/ },
  // 顔認証の結果 (照合・登録 1 回 = 1 行。KIOSK_ROUTES の doc。Refs ippoan/alc-app#975)
  { method: "POST", pattern: /^\/api\/vein\/face-events$/ },
  { method: "GET", pattern: /^\/api\/vein\/auth-log\/enabled$/ },
  // 認証の履歴 (指静脈と顔) の一覧を運行管理者の画面のタブで出す (読み取りだけ。上の doc の「認証の履歴」)
  { method: "GET", pattern: /^\/api\/vein\/auth-log$/ },
  { method: "GET", pattern: new RegExp(`^/api/auth-log/(vein|face)/${UUID_SEGMENT}/photo$`) },
  // アルコール検知メールの宛先 (運行管理者の画面。上の doc の「アルコール検知メールの宛先」)
  { method: "GET", pattern: /^\/api\/notify\/alert-mail$/ },
  { method: "POST", pattern: /^\/api\/notify\/alert-mail$/ },
  { method: "PUT", pattern: new RegExp(`^/api/notify/alert-mail/${UUID_SEGMENT}$`) },
  { method: "POST", pattern: /^\/api\/measurements\/alert-test$/ },
  // 名前の無い着信の LINE WORKS の知らせの宛先 (上の doc)
  { method: "GET", pattern: /^\/api\/notify\/lineworks-notice$/ },
  { method: "PUT", pattern: /^\/api\/notify\/lineworks-notice$/ },
  { method: "GET", pattern: /^\/api\/notify\/lineworks-notice\/candidates$/ },
  // 運行管理者のダッシュボードの読み取り専用の画面 (オーナー決定 2026-10-31。上の doc)
  { method: "GET", pattern: /^\/api\/tenko\/dashboard$/ },
  { method: "GET", pattern: new RegExp(`^/api/measurements/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: new RegExp(`^/api/measurements/${UUID_SEGMENT}/face-photo$`) },
  { method: "GET", pattern: new RegExp(`^/api/measurements/${UUID_SEGMENT}/video$`) },
  // 遠隔点呼の通話の録画 (席の側が上げる POST と、点呼の詳細の一覧・再生の GET。Refs ippoan/alc-app#870)
  { method: "POST", pattern: new RegExp(`^/api/tenko-call-recordings/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: new RegExp(`^/api/tenko-call-recordings/${UUID_SEGMENT}$`) },
  { method: "GET", pattern: new RegExp(`^/api/tenko-call-recordings/${UUID_SEGMENT}/[A-Za-z0-9.-]+$`) },
  // 点呼の詳細の本人確認のときの顔写真 (自己点検表 ト①。Refs ippoan/alc-app#720)
  { method: "GET", pattern: new RegExp(`^/api/tenko/identity-events/${UUID_SEGMENT}/face-photo$`) },
  // 業務後点呼の運行報告の音声 (点呼の詳細で再生。Refs yhonda-ohishi-alc/alc-app#676)
  { method: "GET", pattern: new RegExp(`^/api/tenko/sessions/${UUID_SEGMENT}/report-audio/(vehicle_road|driver_alternation)$`) },
  // 点呼記録の一覧 (測定詳細に指示事項を出す。読み取りだけ。Refs yhonda-ohishi-alc/alc-app#676)
  { method: "GET", pattern: /^\/api\/tenko\/records$/ },
  { method: "GET", pattern: /^\/api\/tenko\/records\/csv$/ },
  { method: "GET", pattern: /^\/api\/tenko\/health-baselines$/ },
  { method: "GET", pattern: /^\/api\/tenko\/equipment-failures$/ },
  { method: "GET", pattern: /^\/api\/tenko\/equipment-failures\/csv$/ },
  { method: "GET", pattern: new RegExp(`^/api/tenko/equipment-failures/${UUID_SEGMENT}/history$`) },
  // 予定超過とする分数 (「予定管理」の画面。予定の CRUD と同じく席の鍵から読み書きする)
  { method: "GET", pattern: /^\/api\/tenko\/settings$/ },
  { method: "PUT", pattern: /^\/api\/tenko\/settings$/ },
  { method: "GET", pattern: /^\/api\/carrying-items$/ },
  { method: "GET", pattern: /^\/api\/car-inspections\/vehicle-categories$/ },
  { method: "GET", pattern: /^\/api\/drivers$/ },
  { method: "GET", pattern: /^\/api\/daily-hours$/ },
  { method: "GET", pattern: /^\/api\/timecard\/cards$/ },
  { method: "GET", pattern: /^\/api\/timecard\/punches$/ },
  { method: "GET", pattern: /^\/api\/timecard\/punches\/csv$/ },
  { method: "GET", pattern: /^\/api\/devices$/ },
  { method: "GET", pattern: /^\/api\/devices\/pending$/ },
];

/**
 * dev の鍵 (`dev_device === true` の `device-kiosk`) が、その鍵で書いた記録を見るための口と、
 * 開発用のキオスクの管理画面が読む GET (測定の一覧・端末・承認待ち端末・点呼の乗務員)。
 * backend は `X-Device-Dev` で dev の行だけを返すので、本番の記録は見えない。
 * `KIOSK_ROUTES` に入れないのは、本番のキオスクにこれらを開けないため。
 * path は `url.pathname` で照合するので query は含まれない (完全一致で足りる)。
 *
 * role で引く表ではなく **claim を見る別次元の判定**なので、`METHOD_ROUTE_TABLES` には
 * 入れず `handleDeviceDataProxy` 内で明示的に分岐する (GET のみ。表は下の
 * `DEV_EXTRA_GET_ROUTES` から引く)。
 */
const DEV_KIOSK_RECORD_ROUTES: ReadonlyArray<RegExp> = [
  /^\/api\/tenko\/records$/,
  /^\/api\/tenko\/records\/csv$/,
  /^\/api\/tenko\/records\/[^/]+$/,
  // 開発用のキオスクの管理画面の読み取り (これまで 403 forbidden だった GET)
  /^\/api\/hub\/measurements$/,
  /^\/api\/devices$/,
  /^\/api\/devices\/pending$/,
  /^\/api\/tenko-call\/drivers$/,
];

/**
 * role → dev の鍵 (`dev_device === true`) にだけ追加で開く GET の表。`METHOD_ROUTE_TABLES` が
 * 通さなかった要求についてだけ引く。ここに無い role の dev の鍵は、追加の口を持たない。
 */
const DEV_EXTRA_GET_ROUTES: ReadonlyMap<string, ReadonlyArray<RegExp>> = new Map([
  [DEVICE_ROLE_KIOSK, DEV_KIOSK_RECORD_ROUTES],
]);

/**
 * `device-bp-station` role (血圧計をつないだ PC、血圧だけを測る測定台 PWA を開く
 * 第二の端末クラス) 専用の method + path 許可表 (Refs ippoan/alc-app#353)。
 *
 * 許可するのは `alc-app` の `BloodPressureMeasurement.vue` から実際に辿った経路
 * (NFC 読取 → 従業員照会、顔認証用の顔データ同期、測定開始、測定更新 (測定値の保存)、
 * 点呼の確定) と、指静脈の登録画面が呼ぶ口 (下記) だけ (既定拒否)。
 *
 * **`GET /api/devices/settings/[^/]+` は入れない。** 測定台は端末レコードを持たず
 * `deviceId` が構造的に空なので、この口は呼ばれない (呼ばれない口を既定拒否の外に
 * 出さない)。
 *
 * **`GET /api/employees/face-data` はこの role にも入れる ── ここが tenant の全顔
 * データ (生体情報) を開く口である点は `KIOSK_ROUTES` の doc と同じ**。測定台は
 * 無人になりうる第二の端末クラスだが、NFC が使えない/失敗した従業員を顔認証で
 * 特定する必要があるため、kiosk と同じ範囲をここでも開く判断である。他の管理者向け
 * GET はここに入れない。
 *
 * `ROLE_PATH_ALLOWLIST` (method を見ない Set) には入れない — あちらに置くと
 * `/api/measurements/{id}` のような GET/POST 混在 path で、意図しない method まで
 * 同時に開いてしまう。`KIOSK_ROUTES` / `TENKO_MANAGER_ROUTES` と同じ
 * `{ method, pattern }` 方式にし、pattern は両端を `^…$` で固定、可変 segment は
 * `[^/]+` のみ許可する。
 *
 * **`PUT /api/vein/templates/{employee_id}` (指静脈テンプレートの上書き登録) も入れる**
 * (Refs ippoan/alc-app#437, ippoan/vein-match#20)。血圧測定タブに指静脈の登録画面が
 * 付き、測定台の URL から開いたときもこの鍵で登録を呼ぶため。登録は顔
 * (`PUT /api/employees/{id}/face`) と同じ扱いにする、というユーザー判断 (2026-09-25) が
 * あり、`KIOSK_ROUTES` の同じ行と method・pattern を揃えてある。**それ以外の指静脈の口は
 * 入れない** — 削除 (`DELETE`) は kiosk にも無く、テンプレート一覧 (`GET`、tenant 全員の
 * 生体情報) と 1:N 照合 (`POST /api/vein/identify`) は測定台が呼ばないので既定拒否のまま。
 *
 * **モジュール記録の 2 本 (`PUT …/{employee_id}/module`・`GET /api/vein/module-templates`) と、
 * 照合で当たった乗務員を引く `GET /api/employees/{id}` は入れる** (Refs ippoan/alc-app#436)。
 * 指静脈の登録・照合・同期は測定台でも端末のモジュールで行う、というユーザー判断 (2026-10-22)。
 * モジュール形式で登録した人はサーバーの照合 (`POST /api/vein/identify`) に載らないので、
 * 測定台だけサーバーの照合のままだと、そこから先は一人も特定できない。
 * `GET /api/vein/module-templates` は tenant の承認済みの記録 (生体情報) を測定台へ開く口になる点は
 * `GET /api/employees/face-data` と同じ扱い。`GET /api/employees/{id}` は `{id}` を UUID の形に限る
 * (`UUID_SEGMENT`) — `[^/]+` だと `GET /api/employees/face-data` 以外の固定 path (`by-code` など) の
 * 形にも当たりうるため、`TENKO_MANAGER_ROUTES` と同じ書き方にする。
 * 承認待ちの一覧 (`GET /api/vein/templates/pending`) と承認
 * (`POST /api/vein/templates/{employee_id}/approve`) は管理者のログインだけの口で、
 * **どの端末の鍵の表にも入れない** (Refs ippoan/alc-app#436)。ただし運行管理者の指静脈の照合で
 * 承認する別の 2 本 (`GET /api/vein/module-templates/pending`・
 * `POST /api/vein/templates/{employee_id}/approve-by-employee`) は入れる — 承認者は照合で決まり、
 * サーバーが役割・登録・自己承認を検査する (理由は `KIOSK_ROUTES` の doc)。
 *
 * **`GET /api/employees/by-code/{code}` (社員番号から乗務員を引く) も入れる**
 * (Refs ippoan/alc-app#436)。指静脈の登録画面で、NFC を使わずに社員番号のキーパッドから
 * 乗務員を選ぶため。`KIOSK_ROUTES` / `TENKO_MANAGER_ROUTES` の同じ行と method・pattern を
 * 揃えてある。社員番号の総当たりで名前が引ける点はキオスクと同じで、rate limit は
 * 足さない (指の登録は管理者の承認で止まる)。
 *
 * **`GET /api/measurements/bp-count` (乗務員の有効時間内の血圧の数) も入れる** (Refs ippoan/alc-app#676)。
 * 静脈認証が通った直後に問い、2 回に達していれば測定に進ませない (保存の 422 は残る)。返すのは数と有効時間だけ。
 * キオスクは既存の `GET /api/measurements/{id}` の行 (`[^/]+`) が同じ path に当たる。
 *
 * **指静脈の診断の結果の送信 (`POST /api/vein/diagnosis-reports`) も入れる** (Refs ippoan/alc-app-s3#390)。書くだけで、
 * 同じ path の GET (テナント全体の点数) は開発者の MCP 用なので入れない。理由は `KIOSK_ROUTES` の doc。
 * 記録の置き換えの提案と実行 (`POST /api/vein/diagnosis-reports/replace`) も同じ理由で入れる。
 *
 * **顔の登録 (alc-app#975、2026-12-13 ユーザー決定)**: 測定台のメニューの「顔の登録」から顔を保存するため、
 * `PUT /api/employees/{id}/face` (`{id}` は UUID の形に限る) と `POST /api/upload/face-photo` を入れる。
 * どちらも `KIOSK_ROUTES` に在る口で、新しい種類の到達面ではない。
 */
const BP_STATION_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  // かざした携帯 (社員アプリ) で測る人を決める: 携帯に聞く値と、答えの検算 (KIOSK_ROUTES の doc。Refs ippoan/alc-app#1250)
  { method: "GET", pattern: /^\/api\/phone-tenko\/values$/ },
  { method: "POST", pattern: /^\/api\/phone-tenko\/verify$/ },
  { method: "POST", pattern: /^\/api\/employees\/lookup$/ },
  { method: "GET", pattern: /^\/api\/employees\/by-code\/[^/]+$/ },
  { method: "GET", pattern: /^\/api\/employees\/face-data$/ },
  // 顔の登録 (alc-app#975、2026-12-13 ユーザー決定。上の doc)
  { method: "PUT", pattern: new RegExp(`^/api/employees/${UUID_SEGMENT}/face$`) },
  { method: "POST", pattern: /^\/api\/upload\/face-photo$/ },
  { method: "POST", pattern: /^\/api\/measurements\/start$/ },
  // 静脈認証が通った直後の血圧の回数の問い合わせ (Refs ippoan/alc-app#676)
  { method: "GET", pattern: /^\/api\/measurements\/bp-count$/ },
  { method: "PUT", pattern: /^\/api\/measurements\/[^/]+$/ },
  { method: "POST", pattern: /^\/api\/measurements\/[^/]+\/tenko$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module$/ },
  { method: "PUT", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/rotate$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/module\/devices\/study-check$/ },
  { method: "POST", pattern: /^\/api\/vein\/auth-shots$/ },
  { method: "POST", pattern: /^\/api\/vein\/verify-shot$/ },
  { method: "POST", pattern: /^\/api\/vein\/match-events$/ },
  // 顔認証の結果 (照合・登録 1 回 = 1 行。KIOSK_ROUTES の doc。Refs ippoan/alc-app#975)
  { method: "POST", pattern: /^\/api\/vein\/face-events$/ },
  { method: "POST", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「登録の失敗の履歴」(読み取りだけ。上の doc の enroll-reports の段)
  { method: "GET", pattern: /^\/api\/vein\/enroll-reports$/ },
  // 指静脈の診断の「結果を送信」(書くだけ。GET は開けない。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports$/ },
  // 診断の撮影で記録の弱い 1 枚を置き換える提案と実行 (worker 側で「その端末が送った診断だけ」に縛る。KIOSK_ROUTES の doc)
  { method: "POST", pattern: /^\/api\/vein\/diagnosis-reports\/replace$/ },
  { method: "POST", pattern: /^\/api\/vein\/device-sync-reports$/ },
  { method: "GET", pattern: /^\/api\/vein\/auth-log\/enabled$/ },
  { method: "GET", pattern: /^\/api\/vein\/module-templates$/ },
  { method: "GET", pattern: /^\/api\/vein\/module-templates\/pending$/ },
  { method: "POST", pattern: /^\/api\/vein\/templates\/[^/]+\/approve-by-employee$/ },
  // 未承認の顔の承認 (運行管理者が端末で顔か指静脈で確かめて承認する。KIOSK_ROUTES の doc。Refs ippoan/alc-app#1033)
  { method: "POST", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face\/approve-by-employee$/i },
  { method: "GET", pattern: /^\/api\/employees\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/face-photo$/i },
  { method: "GET", pattern: new RegExp(`^/api/employees/${UUID_SEGMENT}$`) },
];

/**
 * `device-cam-host` role (拠点 PC のカメラ配信の拡張、`DEVICE_ROLE_CAM_HOST` の doc) 専用の
 * method + path 許可表。通すのは担当カメラの取得 (`GET /api/cam-clips/cameras/mine`) の
 * 1 本だけ (両端固定)。ingest (alc-cam-sd-ingest) は `X-Device-Role: device-cam-host` と
 * `X-Device-Id` (= sub) で cam_camera_devices を引き、そのカメラの RTSP の接続先と
 * 資格情報を返す。カメラ一覧 (`/cameras`) を含め他の口は開けない。
 *
 * 逆に `/cameras/mine` は **この role の表にだけ置く** (kiosk・運行管理者席・測定台の鍵では
 * 403) — RTSP の資格情報を返す口なので、拡張に渡す鍵以外から取らせない。
 */
const CAM_HOST_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: "GET", pattern: /^\/api\/cam-clips\/cameras\/mine$/ },
];

/**
 * AlcoholChecker (Android) が自分の宛先・版・見張りの状態と、席の警報が「届いた」「止めた」を報告し、設定を読む口 (Refs ippoan/alc-app#1340)。
 * 端末登録で出る鍵の role は既定の `device-uploader` で、車検証の取り込みの鍵と同じ。`/alc-proxy` は端末の鍵を
 * 401 にするので、ここに開けないと着信の宛先 (FCM) も登録できない。**取り込みの鍵でもこの 5 つが通る**うえ、本文・path の
 * device_id が鍵の持ち主の端末かはここで照合していない。method まで縛るため `ROLE_PATH_ALLOWLIST` (`/api/files`) と分ける。
 */
const UPLOADER_ROUTES: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: "PUT", pattern: /^\/api\/devices\/(register-fcm-token|report-version|report-watchdog|seat-alarm-receipt)$/ },
  { method: "GET", pattern: new RegExp(`^/api/devices/settings/${UUID_SEGMENT}$`) },
];

/**
 * method + path で照合する role → 許可表。表に無い口は `ROLE_PATH_ALLOWLIST`
 * (method を見ない Set 完全一致) も引く。どちらにも
 * 無い role は何も転送できない (既定拒否)。
 *
 * `Map` にしてあるのは、role が検証済み JWT 由来とはいえ `Object.prototype` の
 * key (`toString` 等) を引かせないため。
 */
const METHOD_ROUTE_TABLES: ReadonlyMap<string, ReadonlyArray<{ method: string; pattern: RegExp }>> =
  new Map([
    [DEVICE_ROLE_KIOSK, KIOSK_ROUTES],
    [DEVICE_ROLE_TENKO_MANAGER, TENKO_MANAGER_ROUTES],
    [DEVICE_ROLE_BP_STATION, BP_STATION_ROUTES],
    [DEVICE_ROLE_CAM_HOST, CAM_HOST_ROUTES],
    [DEVICE_ROLE_PHONE_SHARE, PHONE_SHARE_ROUTES],
    [DEVICE_ROLE, UPLOADER_ROUTES],
  ]);

/** 認証ログを預けてよいテナントの一覧 (UUID 文字列の JSON 配列) を置く AUTH_CONFIG KV の key。値は repo に書かない。 */
const VEIN_AUTH_LOG_TENANTS_KEY = "vein_auth_log_tenants";

/** 鍵のテナントが一覧に載っているか。無い・空・壊れている = false (fail-closed)。 */
async function isVeinAuthLogTenant(env: Env, tenantId: string): Promise<boolean> {
  const list = await resolveKvTenantList(env, VEIN_AUTH_LOG_TENANTS_KEY);
  const t = tenantId.trim().toLowerCase();
  return list !== null && list.some((id) => id.toLowerCase() === t);
}

/**
 * lineworks-notice の口への要求が「不具合報告」グループ宛てか (上の TENKO_MANAGER_ROUTES の doc)。
 * `searchParams` が URL エンコードを戻した値で比べる。前後の空白と大文字小文字は無視する。
 */
function isBugReportNoticeGroup(backendPath: string, url: URL): boolean {
  return (
    backendPath.startsWith("/api/notify/lineworks-notice") &&
    url.searchParams.getAll("group").some((g) => g.trim().toLowerCase() === "bug-report")
  );
}

/** 端末が自分のプリンターを読む口 (auth-worker 自身が応える。KIOSK_ROUTES の doc)。 */
const DEVICE_PRINTER_PATH = "/api/device/printer";

/**
 * 検証済みの端末の token の sub (`alarm:<fingerprint>`) が指す**その端末自身の**鍵の記録の printer・sides・fit・auto・protocol を返す。
 * 他の端末を指す引数は無い。sub が鍵の形でない・記録が無い・他テナント・失効済みは
 * `{ printer: null, sides: "one-sided", fit: true, auto: false, protocol: "ipp" }`。未設定の欄は printer = null・
 * sides = `"one-sided"`・fit = `true`・auto = `false`・protocol = `"ipp"`。
 */
async function readOwnDevicePrinter(
  env: Env,
  sub: unknown,
  tenantId: string,
): Promise<{ printer: string | null; sides: PrinterSides; fit: boolean; auto: boolean; protocol: PrinterProtocol }> {
  const none = { printer: null, sides: "one-sided" as const, fit: true, auto: false, protocol: "ipp" as const };
  if (typeof sub !== "string" || !sub.startsWith(ALARM_SUB_PREFIX)) return none;
  const record = await getAlarmKeyRecord(env, sub.slice(ALARM_SUB_PREFIX.length));
  if (!record || record.tenant_id !== tenantId || record.revoked_at !== undefined) return none;
  return {
    printer: record.printer ?? null,
    sides: record.printer_sides ?? "one-sided",
    fit: record.printer_fit ?? true,
    auto: record.printer_auto ?? false,
    protocol: record.printer_protocol ?? "ipp",
  };
}

function jsonNoStore200(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function jsonError(status: number, error: string): Response {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

export async function handleDeviceDataProxy(request: Request, env: Env): Promise<Response> {
  // ── env guard ────────────────────────────────────────────────────────────
  const jwtSecret = await resolveSecret(env.JWT_SECRET);
  if (!jwtSecret) return jsonError(503, "server_error");

  // ── ① device JWT 検証 (browser JWT と同じ検証関数・同じ HS256 secret) ────────
  const token = extractToken(request) ?? "";
  if (!token) return jsonError(401, "Unauthorized");
  const payload = await verifyJwt(token, jwtSecret, env.WORKER_ENV);
  if (!payload) return jsonError(401, "Unauthorized");

  const tenantId = (payload.tenant_id as string | undefined) || "";
  const role = (payload.role as string | undefined) || "";
  if (!tenantId || !role) return jsonError(401, "Unauthorized");

  // ── ② role → path allowlist (盗難時の blast radius を role 単位で限定) ──────
  const url = new URL(request.url);
  const backendPath = url.pathname.slice(ROUTE_PREFIX.length) || "/";
  const methodRoutes = METHOD_ROUTE_TABLES.get(role);
  if (methodRoutes) {
    // kiosk / tenko-manager は method + path で判定 (上の各 doc を参照)。
    const matched = methodRoutes.some(
      (r) => r.method === request.method && r.pattern.test(backendPath),
    );
    // dev の鍵にだけ開く GET (キオスクの記録簿) は、role の許可表が false のときだけ見る (既存の判定順は不変)。
    const devExtra =
      !matched &&
      payload.dev_device === true &&
      request.method === "GET" &&
      (DEV_EXTRA_GET_ROUTES.get(role) ?? []).some((p) => p.test(backendPath));
    // device-uploader だけは method を見ない表 (`/api/files`) も持つ。
    const byPath = ROLE_PATH_ALLOWLIST[role]?.has(backendPath) === true;
    if (!matched && !devExtra && !byPath) return jsonError(403, "forbidden");
  } else {
    // 他 role は既存どおり method を見ない Set 完全一致 (ROLE_PATH_ALLOWLIST の
    // doc コメントが説明する意図を変えない)。
    const allowed = ROLE_PATH_ALLOWLIST[role];
    if (!allowed || !allowed.has(backendPath)) return jsonError(403, "forbidden");
  }
  // 不具合報告の宛先は端末の鍵 (運行管理者席を含む) から読ませない・書かせない (システム管理者の画面だけ)。
  if (isBugReportNoticeGroup(backendPath, url)) return jsonError(403, "forbidden");

  // ── ②' 認証ログ (Refs ippoan/alc-app-s3#352): KV の一覧に載ったテナントだけ。上の許可表を通った後でだけ来る。
  if (request.method === "GET" && backendPath === "/api/vein/auth-log/enabled") {
    return new Response(JSON.stringify({ enabled: await isVeinAuthLogTenant(env, tenantId) }), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }
  if (
    request.method === "POST" &&
    backendPath === "/api/vein/auth-shots" &&
    !(await isVeinAuthLogTenant(env, tenantId))
  ) {
    return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
  }

  // ── ②'' この端末のプリンター (Refs ippoan/alc-app#1191): 転送せず、鍵の記録から返す。上の許可表を通った後でだけ来る。
  if (request.method === "GET" && backendPath === DEVICE_PRINTER_PATH) {
    return jsonNoStore200(await readOwnDevicePrinter(env, payload.sub, tenantId));
  }

  // ── ③ forward 用ヘッダ (X-Tenant-ID は device record 由来、client からは詐称不能) ──
  const fwdHeaders: Record<string, string> = {
    "X-Tenant-ID": tenantId,
  };
  const contentType = request.headers.get("content-type");
  if (contentType) fwdHeaders["Content-Type"] = contentType;

  // 血圧計のボンド状態 (Refs #571)。**必ず検証済み JWT の claim から組み立てる** —
  // fwdHeaders はここまで request.headers を一切コピーしていない新規オブジェクトなので、
  // client (ブラウザ) が同名ヘッダを付けて送っても素通りしない (明示的な delete は不要、
  // そもそも入る経路が無い)。claim が無ければ「不明」としてヘッダ自体を付けない。
  const bpBonded = payload.bp_bonded;
  if (bpBonded === true) fwdHeaders["X-Device-Bp-Bonded"] = "1";
  else if (bpBonded === false) fwdHeaders["X-Device-Bp-Bonded"] = "0";

  // 開発用の鍵 (登録簿 `dev_device` → claim)。bp_bonded と同じ作法で claim からだけ組み立てる。
  // true 以外はヘッダ自体を付けない。X-Device-Role は検証済み token の role (常に付ける)。
  if (payload.dev_device === true) fwdHeaders["X-Device-Dev"] = "1";
  fwdHeaders["X-Device-Role"] = role;

  // 端末の識別 (どの端末で登録したか等の記録用)。検証済み token の sub だけから組み立てる。
  // fwdHeaders は新規オブジェクトなので client が送った X-Device-Id は入る経路が無い。
  // sub が文字列で空でないときだけ付ける。
  if (typeof payload.sub === "string" && payload.sub !== "") fwdHeaders["X-Device-Id"] = payload.sub;

  const method = request.method;
  const hasBody = method !== "GET" && method !== "HEAD";
  const body = hasBody ? await request.arrayBuffer() : undefined;

  // ── domain worker (Service Binding) への振り分け ─────────────────────────
  // role×path allowlist 通過後のみ。binding 未定義 / 表に無い path は 404
  // (W9 で Cloud Run fallback を撤去、Refs ippoan/rust-alc-api#680)。
  const binding = resolveAlcBinding(backendPath, env, "device", method);
  if (!binding) return jsonError(404, "not_found");
  if (isUnsafeBackendPath(backendPath)) return jsonError(403, "forbidden");
  return forwardViaAlcBinding(binding, backendPath, url.search, {
    method,
    headers: fwdHeaders,
    body,
  });
}

export { ROUTE_PREFIX as DEVICE_DATA_PROXY_PREFIX };
