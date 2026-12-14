/**
 * 警告デバイス (VoiceS3R) の nonce 発行・消費と署名検証。`/device/alarm-token`
 * (#551、短命の端末 JWT を出す) が使う。
 *
 * 契約 (変えるときは firmware / alc-app と合意する):
 *   - nonce = 小文字 hex 32 文字。署名対象は **その ASCII 32 バイト**
 *   - pubkey / sig は base64url の raw bytes (32 B / 64 B)。decode は `alarm-key.ts` の正本
 *
 * 血圧計のボンド状態込みの署名 (Refs #571、`ippoan/alc-app-s3#249` と合意済みの形。
 * 変える時は両側で揃えること):
 *   - `<nonce>|bp=1` ボンドされている / `<nonce>|bp=0` ボンドされていない /
 *     `<nonce>` だけ (古いファーム、ボンド状態は「不明」)。区切りは半角パイプ 1 文字、
 *     `bp=` の後は `1`/`0` のみ、空白なし。組み立ては `buildAlarmSignedMessage`。
 *
 * nonce の record は `purpose` を持つ。消費時は purpose の一致を要求し、purpose の
 * 無い record は拒否する (fail-closed)。ある用途向けに発行した nonce への署名を
 * 別の用途の JWT に使い回させないため。
 *
 * 鍵の record も用途 (`usage`) を持つ。署名検証時は呼び出し側 (口) が受け付ける用途に
 * 含まれることを要求し、usage の無い record は拒否する (nonce の purpose と同じ fail-closed)。
 */
import type { Env } from "../index";
import {
  decodeBase64Url,
  fingerprintFromRawPubkey,
  getAlarmKeyRecord,
  ALARM_KEY_USAGES,
  type AlarmKeyRecord,
  type AlarmKeyUsage,
} from "../handlers/alarm-key";
import { verifyEd25519 } from "./ed25519";
import type { AlarmNonceDO } from "../durable_objects/alarm-nonce-do";

/**
 * nonce を何に使うか (= `/device/alarm-token` が出す JWT の用途)。**`AlarmKeyUsage`
 * (`handlers/alarm-key.ts`) の語彙 + 鍵を持たない用途 `cam-host`** — 以前は usage と
 * purpose を別々に手書きしていて、削除済みの旧・管理者ログイン用途の 2 つの綴りが
 * 食い違っていた (Refs ippoan/alc-app#353)。用途ごとに purpose を分けるのは変わらず
 * (運行者端末の nonce への署名で運行管理者の JWT を取らせないため。Refs ippoan/alc-app#337)。
 *
 * `cam-host` (拠点 PC のカメラ配信の拡張に渡す鍵) は **専用の鍵を登録しない**。
 * 紐づけ ID (JWT の sub = `alarm:<fp>`) をその PC に挿さった機体の鍵と同じにするため、
 * 用途 `kiosk` (CoreS3 / Vein Station) か `bp-station` (血圧測定台の ATOM S3) の鍵の署名で
 * 出す (対応は `keyUsagesForPurpose`)。purpose は分けてあるので、kiosk / bp-station 向けに
 * 出した nonce への署名で cam-host の JWT は取れない (逆も同じ)。
 *
 * `hub-record` (CoreS3 が測定の記録を機体の鍵の ID で残すための証明) も専用の鍵を持たない。
 * CoreS3 が自分の鍵 (用途 kiosk) で署名して取り、cf-alc-recorder の WS 接続に hub の JWT と並べて
 * 添える。recorder は sub (`alarm:<fp>`) を記録の device_id に使うだけで、この role はどの許可表にも無い。
 */
export type AlarmNoncePurpose = AlarmKeyUsage | "cam-host" | "hub-record";

/** 受理する purpose の正本 (`AlarmKeyUsage` の配列 + `cam-host` + `hub-record`)。 */
export const ALARM_NONCE_PURPOSES: ReadonlyArray<AlarmNoncePurpose> = [
  ...ALARM_KEY_USAGES,
  "cam-host",
  "hub-record",
];

/**
 * cam-host の JWT の署名を受け付ける鍵の用途。拠点 PC に挿さる機体 = 運行者端末 (CoreS3 /
 * Vein Station、用途 kiosk) と血圧測定台 (ATOM S3、用途 bp-station)。運行管理者席
 * (tenko-manager) の鍵からは出さない。cam-host の role で通るのは `/cameras/mine` だけで、
 * 返るのも録画の設定でその鍵に紐づけたカメラだけ (`device-data-proxy.ts` の `CAM_HOST_ROUTES`)。
 */
export const CAM_HOST_SIGNER_USAGES: ReadonlyArray<AlarmKeyUsage> = ["kiosk", "bp-station"];

/**
 * hub-record の JWT の署名を受け付ける鍵の用途。WS で測定を送るのは CoreS3 (用途 kiosk) だけ
 * (Vein Station・測定台はネットワークを持たず PC 経由)。
 */
export const HUB_RECORD_SIGNER_USAGES: ReadonlyArray<AlarmKeyUsage> = ["kiosk"];

/**
 * purpose → 署名を受け付ける鍵の用途の集合。`cam-host` は {@link CAM_HOST_SIGNER_USAGES}、
 * `hub-record` は {@link HUB_RECORD_SIGNER_USAGES}、他は同じ値 1 つだけ
 * (キオスクの鍵から運行管理者・測定台の role は出ない)。
 */
export function keyUsagesForPurpose(purpose: AlarmNoncePurpose): ReadonlyArray<AlarmKeyUsage> {
  if (purpose === "cam-host") return CAM_HOST_SIGNER_USAGES;
  if (purpose === "hub-record") return HUB_RECORD_SIGNER_USAGES;
  return [purpose];
}

/** nonce の TTL (秒)。両エンドポイントの `expires_in` と一致させる。 */
export const ALARM_NONCE_TTL_SEC = 60;

const NONCE_KEY_PREFIX = "devnonce:";

/**
 * nonce と回数制限の置き場 (`durable_objects/alarm-nonce-do.ts`)。全体で 1 つを日本寄りに置く
 * (使うのは日本の拠点の端末だけ。KV は置き場所をアジアに指定できず、SIN に着いた要求で
 * 書き込みが 10 秒を超えていた)。location hint は最初の `get` でだけ効く。
 */
export function alarmNonceStore(env: Env): DurableObjectStub<AlarmNonceDO> {
  const ns = env.ALARM_NONCE_DO;
  // apac-ne (2026-06 追加) は手元の型定義にまだ無い
  return ns.get(ns.idFromName("global"), { locationHint: "apac-ne" as DurableObjectLocationHint });
}

/** `key` (IP・鍵など) の今の分の回数を 1 足す。上限に達していれば false。 */
export async function bumpAlarmRate(env: Env, key: string, limitPerMinute: number): Promise<boolean> {
  return alarmNonceStore(env).bumpRate(key, limitPerMinute, Date.now());
}

export interface AlarmNonceRecord {
  purpose: AlarmNoncePurpose;
  /** redirect_uri を伴う nonce だけが持つ (現状は未使用の口のみが渡していた。
   *  消費側で完全一致を見る仕組み自体は汎用なので残す)。 */
  redirect_uri?: string;
  /** 失効時刻 (unix 秒)。消費時に見る (置き場の alarm も、これを過ぎた record を消す)。 */
  exp: number;
}

/** 署名検証を通った鍵。 */
export interface VerifiedAlarmKey {
  fingerprint: string;
  record: AlarmKeyRecord;
}

/**
 * 署名対象の ASCII 文字列を組み立てる (Refs #571、`ippoan/alc-app-s3#249` と 1 文字も
 * 違わずに揃えた形):
 *   - `bpBonded` が `undefined` (古いファームは値を送らない) → `<nonce>` だけ
 *     (ボンド状態は「不明」として扱う。後方互換)
 *   - `true` → `<nonce>|bp=1` / `false` → `<nonce>|bp=0`
 */
export function buildAlarmSignedMessage(nonce: string, bpBonded?: boolean): string {
  if (bpBonded === undefined) return nonce;
  return `${nonce}|bp=${bpBonded ? "1" : "0"}`;
}

/** 小文字 hex 32 文字の nonce (16 random bytes)。 */
function generateNonceHex(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isPurpose(value: unknown): value is AlarmNoncePurpose {
  return (
    typeof value === "string" && (ALARM_NONCE_PURPOSES as ReadonlyArray<string>).includes(value)
  );
}

function parseAlarmNonceRecord(raw: string | null): AlarmNonceRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<AlarmNonceRecord>;
    if (!isPurpose(parsed.purpose) || typeof parsed.exp !== "number") return null;
    const record: AlarmNonceRecord = { purpose: parsed.purpose, exp: parsed.exp };
    if (typeof parsed.redirect_uri === "string") record.redirect_uri = parsed.redirect_uri;
    return record;
  } catch {
    return null;
  }
}

/** nonce を発行し、`devnonce:<nonce>` (期限 60s) に purpose と一緒に積む。 */
export async function issueAlarmNonce(
  env: Env,
  opts: { purpose: AlarmNoncePurpose; redirectUri?: string },
): Promise<string> {
  const { nonce, key, value } = newNonceRecord(opts);
  await alarmNonceStore(env).put(key, value, Date.now());
  return nonce;
}

/**
 * `rateKey` の今の分の回数を 1 足してから nonce を発行する ({@link bumpAlarmRate} +
 * {@link issueAlarmNonce} と同じ結果を、置き場への RPC 1 回で行う)。上限に達していれば
 * 発行せずに null。
 */
export async function issueAlarmNonceRateLimited(
  env: Env,
  rateKey: string,
  limitPerMinute: number,
  opts: { purpose: AlarmNoncePurpose },
): Promise<string | null> {
  const { nonce, key, value } = newNonceRecord(opts);
  const ok = await alarmNonceStore(env).bumpRateThenPut(rateKey, limitPerMinute, key, value, Date.now());
  return ok ? nonce : null;
}

function newNonceRecord(opts: { purpose: AlarmNoncePurpose; redirectUri?: string }): {
  nonce: string;
  key: string;
  value: string;
} {
  const nonce = generateNonceHex();
  const now = Math.floor(Date.now() / 1000);
  const record: AlarmNonceRecord = { purpose: opts.purpose, exp: now + ALARM_NONCE_TTL_SEC };
  if (opts.redirectUri !== undefined) record.redirect_uri = opts.redirectUri;
  return { nonce, key: NONCE_KEY_PREFIX + nonce, value: JSON.stringify(record) };
}

/**
 * nonce を消費する (single-use — 読んだ時点で置き場から消す)。record が無い・壊れている・
 * purpose が無い / 違う・期限切れのどれでも null。
 */
export async function consumeAlarmNonce(
  env: Env,
  nonce: string,
  purpose: AlarmNoncePurpose,
): Promise<AlarmNonceRecord | null> {
  return validNonceRecord(await alarmNonceStore(env).take(NONCE_KEY_PREFIX + nonce), purpose);
}

/**
 * `rateKey` の今の分の回数を 1 足してから nonce を消費する ({@link bumpAlarmRate} +
 * {@link consumeAlarmNonce} と同じ結果を、置き場への RPC 1 回で行う)。上限に達していれば
 * 消費せずに (nonce は置き場に残したまま) `rateOk: false`。
 */
export async function consumeAlarmNonceRateLimited(
  env: Env,
  rateKey: string,
  limitPerMinute: number,
  nonce: string,
  purpose: AlarmNoncePurpose,
): Promise<{ rateOk: boolean; record: AlarmNonceRecord | null }> {
  const res = await alarmNonceStore(env).bumpRateThenTake(
    rateKey,
    limitPerMinute,
    NONCE_KEY_PREFIX + nonce,
    Date.now(),
  );
  if (!res.rateOk) return { rateOk: false, record: null };
  return { rateOk: true, record: validNonceRecord(res.value, purpose) };
}

/** 取り出した record が壊れていない・purpose が一致する・期限内なら返す。 */
function validNonceRecord(raw: string | null, purpose: AlarmNoncePurpose): AlarmNonceRecord | null {
  const record = parseAlarmNonceRecord(raw);
  if (!record || record.purpose !== purpose) return null;
  if (record.exp <= Math.floor(Date.now() / 1000)) return null;
  return record;
}

/**
 * nonce への署名を、登録済みの公開鍵 (`alarmkey:<fp>`) で検証する。pubkey / sig の
 * decode 失敗・長さ違い・未登録・失効・用途違い (usage の無い record を含む)・
 * 保管済み公開鍵の破損・署名不一致のどれでも null (呼び出し側は理由を区別せず固定の
 * 401 を返す)。
 */
export async function verifyAlarmSignature(
  env: Env,
  input: {
    pubkeyB64: string;
    sigB64: string;
    nonce: string;
    usages: ReadonlyArray<AlarmKeyUsage>;
    bpBonded?: boolean;
  },
): Promise<VerifiedAlarmKey | null> {
  let pubkeyRaw: Uint8Array;
  let sig: Uint8Array;
  try {
    pubkeyRaw = decodeBase64Url(input.pubkeyB64);
    sig = decodeBase64Url(input.sigB64);
  } catch {
    return null;
  }
  if (pubkeyRaw.length !== 32 || sig.length !== 64) return null;

  const fingerprint = await fingerprintFromRawPubkey(pubkeyRaw);
  const record = await getAlarmKeyRecord(env, fingerprint);
  if (!record || record.revoked_at !== undefined) return null;
  // 口が受け付ける用途 (cam-host 以外は 1 つ) に鍵の用途が無ければ落ちる。usage の無い
  // record (undefined) もここで落ちる。
  if (!input.usages.includes(record.usage)) return null;

  // 入力の pubkey は fingerprint を引く鍵にだけ使い、署名検証は必ず record 側の
  // pubkey (登録時の正本) で行う。
  let recordPubkeyRaw: Uint8Array;
  try {
    recordPubkeyRaw = decodeBase64Url(record.pubkey);
  } catch {
    return null;
  }

  // 署名対象は nonce (+ ボンド状態) の ASCII バイト (hex→raw にデコードした 16 バイトでは
  // ない)。bpBonded が undefined なら nonce だけ (古いファーム、今までどおり素通し)。
  const message = new TextEncoder().encode(buildAlarmSignedMessage(input.nonce, input.bpBonded));
  const ok = await verifyEd25519(recordPubkeyRaw, sig, message);
  return ok ? { fingerprint, record } : null;
}
