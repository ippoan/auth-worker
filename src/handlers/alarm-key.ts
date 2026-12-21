/**
 * 警告デバイス (VoiceS3R, ippoan/alc-app-s3#205) の公開鍵登録・一覧・失効
 * (ippoan/auth-worker#521)。
 *
 * VoiceS3R は ed25519 の鍵対を機体内で作り、**公開鍵だけ**を USB 経由でここに
 * 登録する (秘密鍵は機体から一切出ない)。登録された公開鍵は「管理者が
 * VoiceS3R を USB で繋いでいる」ことを示す 2 要素目の認証に使う。
 *
 *   POST /device/setup/alarm-key         — {pubkey, label, usage} → 登録
 *                                          ({pubkey, replaces_pubkey} で作り直した鍵への差し替え。
 *                                          label / usage を添えればその値に替える。
 *                                          dev_device で開発用の鍵として登録 — 明示できるのは
 *                                          開発者の Google session だけ。Refs ippoan/alc-app#387)
 *   GET  /device/setup/alarm-keys        — operator の tenant の一覧
 *   POST /device/setup/alarm-key/revoke  — {fingerprint} → 失効 (削除しない)
 *   POST /device/setup/alarm-key/rename  — {fingerprint, label} → label だけを書き換える
 *                                          (Refs ippoan/alc-app-s3#352)
 *   POST /device/setup/alarm-keys/printer — {fingerprint, printer, sides?, fit?, auto?, protocol?} → その端末のプリンターの宛先
 *                                          (null で消す)・片面・両面・用紙に合わせて縮小を書き換える
 *                                          (Refs ippoan/alc-app#1191)
 *
 * 鍵は登録時に用途 (`usage`) を 1 つだけ持つ。`kiosk` は `/device/alarm-token`
 * (CoreS3 の運行者端末)、`tenko-manager` は同じく `/device/alarm-token`
 * (運行管理者席の VoiceS3R)、`bp-station` も同じく `/device/alarm-token`
 * (血圧測定台の VoiceS3R) でだけ受け付ける (照合は
 * `lib/alarm-nonce.ts::verifyAlarmSignature` の 1 か所)。管理者 session を出す
 * 旧用途 (ブラウザ経由の管理者ログイン口) は本番で未使用だったため畳んだ
 * (Refs ippoan/alc-app#353)。
 *
 * KV (AUTH_CONFIG):
 *   `alarmkey:<fingerprint>`   → AlarmKeyRecord
 *   `alarmkeys:<tenant_id>`    → fingerprint の配列 (JSON)。一覧を KV の
 *                                prefix 走査にしないためのテナント索引
 *
 * fingerprint = 公開鍵 (raw 32 B) の SHA-256 の先頭 16 hex (小文字)。
 *
 * **object 認可**: 4 本すべてで「record の tenant_id = session の tenant」を
 * 検査する (`deviceCommandRequest` の `managedDeviceKind` のような共通 3 段目
 * helper が無いため、ここでは handler 内に明示する)。
 */

import { listDeskSeats } from "../lib/desk-session";
import type { Env } from "../index";
import { normalizePrinterAddr } from "../lib/printer-addr";
import { adminRequest, explicitDevDevice, isReadOnlyToken, logDevDeviceSet } from "./device-setup";

function jsonNoStore(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

/**
 * 鍵の用途。すべて `/device/alarm-token` 向け (`kiosk` = 運行者端末、
 * `tenko-manager` = 運行管理者席、`bp-station` = 血圧測定台)。1 鍵 1 用途 —
 * 用途が違えば署名検証の時点で落ちるので、キオスクの鍵で運行管理者の JWT は
 * 出せない (Refs ippoan/alc-app#337)。**`AlarmNoncePurpose`
 * (`lib/alarm-nonce.ts`) と同じ語彙** (Refs ippoan/alc-app#353)。
 */
export type AlarmKeyUsage = "kiosk" | "tenko-manager" | "bp-station";

/** 受理する用途の正本 (一覧・表示順もここに揃える)。 */
export const ALARM_KEY_USAGES: ReadonlyArray<AlarmKeyUsage> = ["kiosk", "tenko-manager", "bp-station"];

function isAlarmKeyUsage(value: unknown): value is AlarmKeyUsage {
  return typeof value === "string" && (ALARM_KEY_USAGES as ReadonlyArray<string>).includes(value);
}

/** KV に保管する警告デバイス公開鍵レコード。 */
export interface AlarmKeyRecord {
  /** base64url エンコードした ed25519 公開鍵 (raw 32 B)。 */
  pubkey: string;
  tenant_id: string;
  label: string;
  usage: AlarmKeyUsage;
  created_at: number;
  /** 失効時刻 (unix 秒)。未設定 = 有効。 */
  revoked_at?: number;
  /** 開発用の鍵。この鍵で書いた記録は本番の記録簿に出ない。登録時に決まり、後から書き換える口は無い。 */
  dev_device?: boolean;
  /**
   * この端末から印刷するプリンターの宛先 (正規形 `a.b.c.d:631`。`lib/printer-addr.ts`)。未設定・null = 無し。
   * 端末は `GET /device-data-proxy/api/device/printer` で自分の値だけを読む (Refs ippoan/alc-app#1191)。
   */
  printer?: string | null;
  /** そのプリンターの片面・両面 (長辺とじ・短辺とじ)。管理画面で端末ごとに設定する。未設定 = `"one-sided"`。 */
  printer_sides?: PrinterSides;
  /** 用紙のサイズに合わせて縮小して印刷するか。管理画面で端末ごとに設定する。未設定 = `true`。 */
  printer_fit?: boolean;
  /** 自動印刷 (画面の更新で新しく出た運行だけを印刷する)。管理画面で端末ごとに ON/OFF する。未設定 = `false`。 */
  printer_auto?: boolean;
  /**
   * そのプリンターへの送り方。`"ipp"` = IPP (`:631`)、`"lpr"` = LPR (同じ IP の 515。片面両面・縮小は送れずプリンターの既定)。
   * Canon iR-ADV の PDF ダイレクトプリント向け。管理画面で端末ごとに設定する。未設定 = `"ipp"` (Refs ippoan/alc-app#1191)。
   */
  printer_protocol?: PrinterProtocol;
}

/** 印刷の片面・両面 (IPP の `sides` と同じ語彙。Refs ippoan/alc-app#1191)。 */
export type PrinterSides = "one-sided" | "two-sided-long-edge" | "two-sided-short-edge";

/** 受理する `sides` の正本。 */
export const PRINTER_SIDES: ReadonlyArray<PrinterSides> = ["one-sided", "two-sided-long-edge", "two-sided-short-edge"];

/** プリンターへの送り方 (Refs ippoan/alc-app#1191)。 */
export type PrinterProtocol = "ipp" | "lpr";

/** 受理する `protocol` の正本。 */
export const PRINTER_PROTOCOLS: ReadonlyArray<PrinterProtocol> = ["ipp", "lpr"];

export function isPrinterSides(value: unknown): value is PrinterSides {
  return typeof value === "string" && (PRINTER_SIDES as ReadonlyArray<string>).includes(value);
}

export function isPrinterProtocol(value: unknown): value is PrinterProtocol {
  return typeof value === "string" && (PRINTER_PROTOCOLS as ReadonlyArray<string>).includes(value);
}

const RECORD_PREFIX = "alarmkey:";
const TENANT_INDEX_PREFIX = "alarmkeys:";

function recordKey(fingerprint: string): string {
  return RECORD_PREFIX + fingerprint;
}

function tenantIndexKey(tenantId: string): string {
  return TENANT_INDEX_PREFIX + tenantId;
}

/**
 * base64url (パディング無し可) → raw bytes。不正な文字列は例外を投げる。
 *
 * #522 (device-login) も同じ decode (pubkey/sig の受け渡し形式が同じ base64url)
 * を要るため export する — fingerprint 計算ロジックの複製を避ける。
 */
export function decodeBase64Url(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64url.length / 4) * 4, "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * raw 公開鍵 (32 B) から fingerprint (SHA-256 先頭 16 hex) を計算する。
 * `alarmkey:<fp>` の key 部分と一致させる正本。#522 (device-login) と共有。
 */
export async function fingerprintFromRawPubkey(raw: Uint8Array): Promise<string> {
  const hex = await sha256HexBytes(raw);
  return hex.slice(0, 16);
}

/** 公開鍵の base64url 文字列を検証し、fingerprint (先頭 16 hex) を返す。不正なら null。 */
async function validatePubkeyAndFingerprint(pubkey: unknown): Promise<string | null> {
  if (typeof pubkey !== "string" || !pubkey) return null;
  let raw: Uint8Array;
  try {
    raw = decodeBase64Url(pubkey);
  } catch {
    return null;
  }
  if (raw.length !== 32) return null;
  return fingerprintFromRawPubkey(raw);
}

/** 鍵ラベルの規則 (登録・差し替え・改名で共通。1〜64 文字)。 */
export function isValidLabel(label: unknown): label is string {
  return typeof label === "string" && label.length >= 1 && label.length <= 64;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const v = await request.json();
    if (v && typeof v === "object") return v as Record<string, unknown>;
  } catch {
    // 空 body は各 handler の検証で弾く
  }
  return {};
}

/** `alarmkey:<fingerprint>` の record を読む。#522 (device-login) と共有する正本。 */
export async function getAlarmKeyRecord(env: Env, fingerprint: string): Promise<AlarmKeyRecord | null> {
  const raw = await env.AUTH_CONFIG.get(recordKey(fingerprint));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AlarmKeyRecord;
  } catch {
    return null;
  }
}

async function readTenantIndex(env: Env, tenantId: string): Promise<string[]> {
  const raw = await env.AUTH_CONFIG.get(tenantIndexKey(tenantId));
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as string[]) : [];
  } catch {
    return [];
  }
}

/**
 * POST /device/setup/alarm-key — {pubkey, label, usage} を検証し、operator の
 * session tenant で record を作って登録する。
 *
 * **差し替え (`replaces_pubkey`)**: 機体が鍵を作り直した (`AUTH KEYGEN FORCE`) ときに、
 * 作り直す前の公開鍵を添える。その record (同じ tenant・未失効) の `label` と `usage` を
 * 新しい record に写し、新しい record を保存した**後に**古い record を失効させる。body に
 * `label` / `usage` があればその値に替える (不正なら 400。書き直しで機種の用途を付け直すため —
 * Refs ippoan/alc-app#436)。古い record が見つからなければ 409 `replaced_key_not_found` で
 * 何も書かない。
 *
 * **`dev_device`** (Refs ippoan/alc-app#387): 規則は `explicitDevDevice` の 1 つ。明示が無ければ
 * 差し替えは古い record の値を引き継ぎ、新規は非 dev。
 */
export async function handleAlarmKeyRegister(request: Request, env: Env): Promise<Response> {
  const pre = await adminRequest(request, env);
  if (pre instanceof Response) return pre;
  // 鍵の新規登録 (= 登録系) なので dev/device-key token は弾く。
  if (isReadOnlyToken(pre.session)) return jsonNoStore({ error: "dev_token_write_forbidden" }, 403);

  const body = await readJsonBody(request);
  const devDevice = explicitDevDevice(body, pre.session);
  if (devDevice instanceof Response) return devDevice;
  const fingerprint = await validatePubkeyAndFingerprint(body.pubkey);
  if (!fingerprint) {
    return jsonNoStore({ error: "invalid pubkey (base64url of 32 raw bytes required)" }, 400);
  }

  // 差し替え元。形式不正・不在・他 tenant・失効済み・用途なしの旧 record は同じ応答にする
  // (record の有無や所有 tenant を漏らさない)。
  let replaced: { fingerprint: string; record: AlarmKeyRecord } | null = null;
  if (body.replaces_pubkey !== undefined) {
    const oldFingerprint = await validatePubkeyAndFingerprint(body.replaces_pubkey);
    const old = oldFingerprint ? await getAlarmKeyRecord(env, oldFingerprint) : null;
    if (
      !oldFingerprint ||
      !old ||
      old.tenant_id !== pre.session.tenantId ||
      old.revoked_at !== undefined ||
      !isAlarmKeyUsage(old.usage)
    ) {
      return jsonNoStore({ error: "replaced_key_not_found" }, 409);
    }
    replaced = { fingerprint: oldFingerprint, record: old };
  }

  // 差し替えで省いた label / usage は古い record から写す。新規はどちらも必須。
  const label = replaced && body.label === undefined ? replaced.record.label : body.label;
  if (!isValidLabel(label)) {
    return jsonNoStore({ error: "label は 1〜64 文字で必要です" }, 400);
  }
  const usage = replaced && body.usage === undefined ? replaced.record.usage : body.usage;
  if (!isAlarmKeyUsage(usage)) {
    return jsonNoStore({ error: `usage は ${ALARM_KEY_USAGES.join(" / ")} のどれかで必要です` }, 400);
  }

  const existing = await getAlarmKeyRecord(env, fingerprint);
  if (existing) {
    return jsonNoStore({ error: "already registered" }, 409);
  }

  const now = Math.floor(Date.now() / 1000);
  const record: AlarmKeyRecord = {
    pubkey: body.pubkey as string,
    tenant_id: pre.session.tenantId,
    label,
    usage,
    created_at: now,
    // 開発用の鍵は欄を立て、本番は欄ごと持たない (未設定 = 非 dev の表現を 1 つに保つ)。
    ...((devDevice ?? replaced?.record.dev_device === true) ? { dev_device: true } : {}),
  };
  await env.AUTH_CONFIG.put(recordKey(fingerprint), JSON.stringify(record));

  // read-modify-write (KV に原子性は無い)。同時登録が index への追記を
  // 取りこぼす可能性はあるが、record 自体は fingerprint key に確実に書けており、
  // 実害は「一覧に一瞬出遅れる」程度に留まるため許容する。
  const index = await readTenantIndex(env, pre.session.tenantId);
  if (!index.includes(fingerprint)) {
    index.push(fingerprint);
    await env.AUTH_CONFIG.put(tenantIndexKey(pre.session.tenantId), JSON.stringify(index));
  }

  // 新しい鍵が使える状態になってから古い鍵を落とす (途中で失敗しても鍵が 0 本にならない)。
  if (replaced) {
    replaced.record.revoked_at = now;
    await env.AUTH_CONFIG.put(recordKey(replaced.fingerprint), JSON.stringify(replaced.record));
  }
  if (devDevice !== undefined) logDevDeviceSet("alarm-key", devDevice);

  return jsonNoStore({ fingerprint });
}

/**
 * GET /device/setup/alarm-keys — operator の tenant に登録済みの警告デバイス鍵一覧。
 *
 * `sub` はこの鍵で `/device/alarm-token` が出す JWT の sub (`alarm:<fingerprint>`)。
 * 録画の設定でカメラを端末に紐づける ID (cam_camera_devices.device_id) にそのまま使う
 * (呼び手に形式を組み立てさせない)。
 */
export async function handleAlarmKeyList(request: Request, env: Env): Promise<Response> {
  const pre = await adminRequest(request, env);
  if (pre instanceof Response) return pre;

  const keys = (await listTenantAlarmKeys(env, pre.session.tenantId)).map(({ fingerprint, record }) => ({
    fingerprint,
    sub: `alarm:${fingerprint}`,
    label: record.label,
    usage: record.usage,
    created_at: record.created_at,
    ...(record.revoked_at !== undefined ? { revoked_at: record.revoked_at } : {}),
    dev_device: record.dev_device === true,
    printer: record.printer ?? null,
    printer_sides: record.printer_sides ?? "one-sided",
    printer_fit: record.printer_fit ?? true,
    printer_auto: record.printer_auto ?? false,
    printer_protocol: record.printer_protocol ?? "ipp",
  }));
  // desk_seats = ログインを保っている PC (鍵ではない。alc-app の「テスト着信」の宛先)
  return jsonNoStore({ keys, desk_seats: await listDeskSeats(env, pre.session.tenantId) });
}

/**
 * tenant に登録済みの警告デバイス鍵 (失効済みも含む) を索引の順で返す。
 * 他 tenant の鍵は索引が指していても混入させない (record の tenant_id との二重の tenant 検査)。
 * 呼び手: `handleAlarmKeyList` と `DeviceLabelsEntrypoint` (Refs ippoan/alc-vein-worker#53)。
 */
export async function listTenantAlarmKeys(
  env: Env,
  tenantId: string,
): Promise<Array<{ fingerprint: string; record: AlarmKeyRecord }>> {
  const keys: Array<{ fingerprint: string; record: AlarmKeyRecord }> = [];
  for (const fingerprint of await readTenantIndex(env, tenantId)) {
    const record = await getAlarmKeyRecord(env, fingerprint);
    if (!record || record.tenant_id !== tenantId) continue;
    keys.push({ fingerprint, record });
  }
  return keys;
}

/**
 * POST /device/setup/alarm-key/revoke — {fingerprint} を失効させる (削除しない)。
 * record が無い場合と他 tenant の record の場合は同じ応答 (存在を漏らさない)。
 */
export async function handleAlarmKeyRevoke(request: Request, env: Env): Promise<Response> {
  const pre = await adminRequest(request, env);
  if (pre instanceof Response) return pre;
  // 失効 (= 解除系) なので dev/device-key token は弾く。
  if (isReadOnlyToken(pre.session)) return jsonNoStore({ error: "dev_token_write_forbidden" }, 403);

  const body = await readJsonBody(request);
  const fingerprint = typeof body.fingerprint === "string" ? body.fingerprint : "";
  if (!fingerprint) return jsonNoStore({ error: "fingerprint が必要です" }, 400);

  const record = await getAlarmKeyRecord(env, fingerprint);
  // 存在しない場合と、存在するが他 tenant の場合を同じ応答文言・status にする
  // (record の有無や所有 tenant を漏らさないため)。
  if (!record || record.tenant_id !== pre.session.tenantId) {
    return jsonNoStore({ error: "not_found" }, 403);
  }

  if (record.revoked_at === undefined) {
    record.revoked_at = Math.floor(Date.now() / 1000);
    await env.AUTH_CONFIG.put(recordKey(fingerprint), JSON.stringify(record));
  }

  return jsonNoStore({ fingerprint, revoked_at: record.revoked_at });
}

/**
 * POST /device/setup/alarm-key/rename — {fingerprint, label} で鍵の label だけを書き換える
 * (Refs ippoan/alc-app-s3#352)。usage / dev_device / created_at などは触らない。
 *
 * - record が無い場合と他 tenant の record の場合は同じ 404 (存在を漏らさない)
 * - 失効済みの鍵は 409 `revoked`
 * - 同じ tenant の失効していない**別の**鍵が同じ label を持っていれば 409 `duplicate_label`
 *   (自分自身と同じ label への改名は 200 で何も変わらない)
 */
export async function handleAlarmKeyRename(request: Request, env: Env): Promise<Response> {
  const pre = await adminRequest(request, env);
  if (pre instanceof Response) return pre;
  // 書き換え系なので dev/device-key token は弾く。
  if (isReadOnlyToken(pre.session)) return jsonNoStore({ error: "dev_token_write_forbidden" }, 403);

  const body = await readJsonBody(request);
  const fingerprint = typeof body.fingerprint === "string" ? body.fingerprint : "";
  if (!fingerprint) return jsonNoStore({ error: "fingerprint が必要です" }, 400);
  const label = body.label;
  if (!isValidLabel(label)) return jsonNoStore({ error: "label は 1〜64 文字で必要です" }, 400);

  const result = await renameAlarmKeyLabel(env, pre.session.tenantId, fingerprint, label);
  if (!result.ok) return jsonNoStore({ error: result.reason }, result.reason === "not_found" ? 404 : 409);
  return jsonNoStore({ ok: true, fingerprint, label });
}

export type RenameAlarmKeyResult =
  | { ok: true }
  | { ok: false; reason: "not_found" | "revoked" | "duplicate_label" };

/**
 * 鍵 `fingerprint` の label を `label` に書き換える本体。cookie 版 (`handleAlarmKeyRename`) と
 * server-to-server 版 (`POST /internal/alarm-keys/rename`) が共用する。label の検査は呼び出し側。
 *
 * - record が無い / `tenantId` と違う → `not_found` (存在を漏らさない)
 * - 失効済み → `revoked`
 * - 同じ tenant の失効していない**別の**鍵が同じ label → `duplicate_label`
 * - 自分と同じ label なら何も書かずに ok
 */
export async function renameAlarmKeyLabel(
  env: Env,
  tenantId: string,
  fingerprint: string,
  label: string,
): Promise<RenameAlarmKeyResult> {
  const record = await getAlarmKeyRecord(env, fingerprint);
  if (!record || record.tenant_id !== tenantId) return { ok: false, reason: "not_found" };
  if (record.revoked_at !== undefined) return { ok: false, reason: "revoked" };

  for (const other of await readTenantIndex(env, tenantId)) {
    if (other === fingerprint) continue;
    const o = await getAlarmKeyRecord(env, other);
    if (o && o.tenant_id === tenantId && o.revoked_at === undefined && o.label === label) {
      return { ok: false, reason: "duplicate_label" };
    }
  }

  if (record.label !== label) {
    record.label = label;
    await env.AUTH_CONFIG.put(recordKey(fingerprint), JSON.stringify(record));
  }
  return { ok: true };
}

/**
 * POST /device/setup/alarm-keys/printer — {fingerprint, printer, sides?, fit?, auto?, protocol?} でその端末のプリンターの宛先を書き換える
 * (Refs ippoan/alc-app#1191)。`printer: null` で消す。`sides` (片面・両面の長辺とじ・短辺とじ) と `fit`
 * (用紙に合わせて縮小) は任意で、省略すると今の値を変えない。他の欄は触らない。認可は改名と同じ (運行管理者・管理者、
 * record の tenant = session の tenant)。
 *
 * - 宛先が規則 (`lib/printer-addr.ts`) に合わない → 400 `invalid_printer` (保存は正規形 `a.b.c.d:631`)
 * - `sides` が `PRINTER_SIDES` の 3 値でない (省略を除く) → 400 `invalid_sides`
 * - `fit` が boolean でない (省略を除く) → 400 `invalid_fit`
 * - `auto` (自動印刷) が boolean でない (省略を除く) → 400 `invalid_auto`。`auto` も省略すると今の値を変えない
 * - `protocol` (送り方) が `"ipp"` / `"lpr"` でない (省略を除く) → 400 `invalid_protocol`。省略すると今の値を変えない
 * - record が無い場合と他 tenant の record の場合は同じ 404 (存在を漏らさない)
 * - 失効済みの鍵は 409 `revoked`
 */
export async function handleAlarmKeyPrinter(request: Request, env: Env): Promise<Response> {
  const pre = await adminRequest(request, env);
  if (pre instanceof Response) return pre;
  // 書き換え系なので dev/device-key token は弾く。
  if (isReadOnlyToken(pre.session)) return jsonNoStore({ error: "dev_token_write_forbidden" }, 403);

  const body = await readJsonBody(request);
  const fingerprint = typeof body.fingerprint === "string" ? body.fingerprint : "";
  if (!fingerprint) return jsonNoStore({ error: "fingerprint が必要です" }, 400);
  return alarmKeyPrinterResponse(await setAlarmKeyPrinter(env, pre.session.tenantId, fingerprint, body.printer, body.sides, body.fit, body.auto, body.protocol));
}

export type SetAlarmKeyPrinterResult =
  | { ok: true; fingerprint: string; printer: string | null; sides: PrinterSides; fit: boolean; auto: boolean; protocol: PrinterProtocol }
  | { ok: false; reason: "invalid_printer" | "invalid_sides" | "invalid_fit" | "invalid_auto" | "invalid_protocol" | "not_found" | "revoked" };

/**
 * 鍵 `fingerprint` のプリンターの宛先・片面・両面・用紙に合わせて縮小を書き換える本体 (Refs ippoan/alc-app#1191)。cookie 版
 * (`handleAlarmKeyPrinter`) と server-to-server 版 (`POST /internal/alarm-keys/printer`) が共用する。
 * 入力 (`printer` / `sides` / `fit` / `auto` / `protocol`) は body の値をそのまま渡す。検査はここで行う。
 *
 * - `printer` が `null` → 消す。それ以外で規則に合わない → `invalid_printer` (保存は正規形 `a.b.c.d:631`)
 * - `sides` が 3 値でない (省略を除く) → `invalid_sides`。省略すると今の値を変えない
 * - `fit` が boolean でない (省略を除く) → `invalid_fit`。省略すると今の値を変えない (未設定は `true` 扱い)
 * - `auto` が boolean でない (省略を除く) → `invalid_auto`。省略すると今の値を変えない (未設定は `false` 扱い)
 * - `protocol` が `"ipp"` / `"lpr"` でない (省略を除く) → `invalid_protocol`。省略すると今の値を変えない (未設定は `"ipp"` 扱い)
 * - record が無い / `tenantId` と違う → `not_found` (存在を漏らさない)
 * - 失効済み → `revoked`
 */
export async function setAlarmKeyPrinter(
  env: Env,
  tenantId: string,
  fingerprint: string,
  rawPrinter: unknown,
  rawSides: unknown,
  rawFit: unknown,
  rawAuto: unknown,
  rawProtocol: unknown,
): Promise<SetAlarmKeyPrinterResult> {
  let printer: string | null = null;
  if (rawPrinter !== null) {
    printer = normalizePrinterAddr(rawPrinter);
    if (printer === null) return { ok: false, reason: "invalid_printer" };
  }
  if (rawSides !== undefined && !isPrinterSides(rawSides)) return { ok: false, reason: "invalid_sides" };
  if (rawFit !== undefined && typeof rawFit !== "boolean") return { ok: false, reason: "invalid_fit" };
  if (rawAuto !== undefined && typeof rawAuto !== "boolean") return { ok: false, reason: "invalid_auto" };
  if (rawProtocol !== undefined && !isPrinterProtocol(rawProtocol)) return { ok: false, reason: "invalid_protocol" };

  const record = await getAlarmKeyRecord(env, fingerprint);
  if (!record || record.tenant_id !== tenantId) return { ok: false, reason: "not_found" };
  if (record.revoked_at !== undefined) return { ok: false, reason: "revoked" };

  record.printer = printer;
  if (rawSides !== undefined) record.printer_sides = rawSides;
  if (rawFit !== undefined) record.printer_fit = rawFit;
  if (rawAuto !== undefined) record.printer_auto = rawAuto;
  if (rawProtocol !== undefined) record.printer_protocol = rawProtocol;
  await env.AUTH_CONFIG.put(recordKey(fingerprint), JSON.stringify(record));
  return { ok: true, fingerprint, printer, sides: record.printer_sides ?? "one-sided", fit: record.printer_fit ?? true,
    auto: record.printer_auto ?? false, protocol: record.printer_protocol ?? "ipp",
  };
}

const PRINTER_ERROR_STATUS = { invalid_printer: 400, invalid_sides: 400, invalid_fit: 400, invalid_auto: 400, invalid_protocol: 400, not_found: 404, revoked: 409 } as const;

/** `setAlarmKeyPrinter` の結果を両方の口に共通の応答にする。 */
export function alarmKeyPrinterResponse(result: SetAlarmKeyPrinterResult): Response {
  if (!result.ok) return jsonNoStore({ error: result.reason }, PRINTER_ERROR_STATUS[result.reason]);
  const { ok, fingerprint, printer, sides, fit, auto, protocol } = result;
  return jsonNoStore({ ok, fingerprint, printer, sides, fit, auto, protocol });
}
