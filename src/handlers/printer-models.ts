/**
 * プリンターの機種ごとの共有設定 (送り方・片面両面・用紙に合わせて縮小) の server-to-server 専用 API
 * (Refs ippoan/alc-app#1191)。
 *
 * 同じテナントの端末で同じ機種を使うとき、管理画面がプリンターの機種名から設定の初期値を引くために使う。
 * 端末ごとの設定 (`AlarmKeyRecord` の `printer_*`) は書き換えない — 管理画面が入力欄に入れるだけで、
 * 端末の設定はその端末の保存で変わる。共有設定はテスト印刷が通った後の「この機種の設定として保存」で書き換える。
 *
 * KV (AUTH_CONFIG):
 *   printermodel:<tenant_id>:<encodeURIComponent(正規化した機種名)> → PrinterModelRecord (JSON)
 *
 * 機種名の正規化は前後の空白を落とし、連続する空白を 1 つにする (大文字小文字は保つ)。
 * 正規化後 1〜128 文字。KV のキーの上限 (512 バイト) を超える機種名 (非 ASCII が多いもの) も 400。
 *
 * 認証は他の `/internal/*` と同じ shared secret。`tenant_id` は呼び手が introspect で確かめた値。
 */
import type { Env } from "../index";
import { isPrinterProtocol, isPrinterSides, type PrinterProtocol, type PrinterSides } from "./alarm-key";
import { jsonNoStore, rejectUnlessSharedSecret } from "./internal-hub-devices";

/** KV に保管する機種ごとの共有設定。 */
export interface PrinterModelRecord {
  /** 正規化した機種名。 */
  model: string;
  protocol: PrinterProtocol;
  sides: PrinterSides;
  fit: boolean;
  /** 最後に書き換えた時刻 (unix 秒)。 */
  updated_at: number;
}

const RECORD_PREFIX = "printermodel:";
const MODEL_MAX_LENGTH = 128;
/** Cloudflare KV のキーの上限 (バイト)。 */
const KV_KEY_MAX_BYTES = 512;

/** 機種名を正規化する。文字列でない・正規化後の長さが範囲外なら null。 */
export function normalizePrinterModel(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const model = value.trim().replace(/\s+/g, " ");
  if (model.length < 1 || model.length > MODEL_MAX_LENGTH) return null;
  return model;
}

/** 共有設定の KV のキー。KV の上限を超えるなら null。 */
function recordKey(tenantId: string, model: string): string | null {
  const key = `${RECORD_PREFIX}${tenantId}:${encodeURIComponent(model)}`;
  return new TextEncoder().encode(key).length > KV_KEY_MAX_BYTES ? null : key;
}

/** 入力の検査を通った tenant と機種名から KV のキーを組む。失敗なら 400 の応答を返す。 */
function resolveKey(tenantId: unknown, rawModel: unknown): { model: string; key: string } | Response {
  if (typeof tenantId !== "string" || !tenantId) return jsonNoStore({ error: "tenant_id_required" }, 400);
  const model = normalizePrinterModel(rawModel);
  const key = model === null ? null : recordKey(tenantId, model);
  if (model === null || key === null) return jsonNoStore({ error: "invalid_model" }, 400);
  return { model, key };
}

/**
 * `GET /internal/printer-models?tenant_id=<id>&model=<機種名>`
 *
 * 応答: 200 `{ model, setting: { protocol, sides, fit, updated_at } | null }` (`model` は正規化後。
 * 保存が無ければ `setting: null`) / 400 `tenant_id_required`・`invalid_model`。
 */
export async function handleInternalPrinterModelGet(request: Request, env: Env): Promise<Response> {
  const rejected = await rejectUnlessSharedSecret(request, env);
  if (rejected) return rejected;

  const params = new URL(request.url).searchParams;
  const resolved = resolveKey(params.get("tenant_id"), params.get("model"));
  if (resolved instanceof Response) return resolved;

  const raw = await env.AUTH_CONFIG.get(resolved.key);
  if (raw === null) return jsonNoStore({ model: resolved.model, setting: null });
  const record = JSON.parse(raw) as PrinterModelRecord;
  return jsonNoStore({
    model: resolved.model,
    setting: { protocol: record.protocol, sides: record.sides, fit: record.fit, updated_at: record.updated_at },
  });
}

/**
 * `POST /internal/printer-models` — body `{ tenant_id, model, protocol, sides, fit }`
 *
 * その機種の共有設定を丸ごと書き換える (欄の省略は不可)。
 * 応答: 200 `{ ok: true }` / 400 `tenant_id_required`・`invalid_model`・`invalid_protocol`・`invalid_sides`・`invalid_fit`。
 */
export async function handleInternalPrinterModelPost(request: Request, env: Env): Promise<Response> {
  const rejected = await rejectUnlessSharedSecret(request, env);
  if (rejected) return rejected;

  const parsed: unknown = await request.json().catch(() => null);
  const body = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
  const resolved = resolveKey(body.tenant_id, body.model);
  if (resolved instanceof Response) return resolved;
  if (!isPrinterProtocol(body.protocol)) return jsonNoStore({ error: "invalid_protocol" }, 400);
  if (!isPrinterSides(body.sides)) return jsonNoStore({ error: "invalid_sides" }, 400);
  if (typeof body.fit !== "boolean") return jsonNoStore({ error: "invalid_fit" }, 400);

  const record: PrinterModelRecord = {
    model: resolved.model,
    protocol: body.protocol,
    sides: body.sides,
    fit: body.fit,
    updated_at: Math.floor(Date.now() / 1000),
  };
  await env.AUTH_CONFIG.put(resolved.key, JSON.stringify(record));
  return jsonNoStore({ ok: true });
}
