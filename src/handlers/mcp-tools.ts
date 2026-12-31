/**
 * `POST /mcp/tools` (issue #145) — native MCP JSON-RPC endpoint.
 *
 * 既存の `mcp-relay-bridge.ts` (mcp.ippoan.org/mcp) は WS-attached binary
 * (`github-mcp-server-rs`) に JSON-RPC を転送する設計だが、issue #145 は
 * **auth-worker 自身が GitHub API proxy を tool として公開** することで
 * binary 不要・ローカル CLI 不要 の MCP server を実現する。
 *
 * Auth: `Authorization: Bearer <MCP_JWT>` (mode 1 introspect と同じ verify)。
 *   - `aud=github-mcp-server-rs` (device/pair flow JWT) も
 *   - `aud=<mcp relay origin>` (Authorization Code + Resource Indicator) も accept
 *
 * Supported JSON-RPC methods (subset of MCP spec 2025-06-18):
 *   - `initialize`     → server capabilities
 *   - `tools/list`     → list of supported GitHub proxy tools
 *   - `tools/call`     → execute tool (proxy to api.github.com)
 *   - `ping`           → no-op (keepalive)
 *
 * Errors follow JSON-RPC 2.0 §5.1:
 *   - parse error  → -32700
 *   - invalid req  → -32600
 *   - method NF    → -32601
 *   - invalid prm  → -32602
 *   - internal err → -32603
 *   - tool 固有: -32000..-32099 (server-defined)
 *
 * Scope minimisation (issue #145 task #9):
 *   - `mcp.read`  → `github_get_*`, `github_list_*` のみ
 *   - `mcp.write` → 加えて `github_create_*` も
 *   - `ota_device` (登録済みデバイスへ公式 firmware の OTA、issue #535) も `mcp.write`
 *   - `list_firmware_devices` (キオスクが報告した機体 = Vein Station / CoreS3 の版・更新の状態の一覧に
 *     登録簿のラベルを合わせる。alc-app の /api/firmware/devices と同じ項目) は `mcp.read` + dev-login allowlist
 *   - `vein_station_log` (キオスクが R2 に溜めた Vein Station のシリアルの行を、端末・時間・語で絞って読む。
 *     recorder の GET /tenants/:t/device-log) は `mcp.read` + dev-login allowlist
 *   - `env_sensor_history` (環境センサー端末の温度・湿度・気圧の履歴。env-sensor の RPC) は `mcp.read` + dev-login allowlist
 *   - `serial_ota_device` (Vein Station / CoreS3 の 1 台へシリアル OTA の合図。target は最後の報告の kind から
 *     引き、ota-status が取れなければ送らない。alc-app の /api/firmware/update と同じ) は `mcp.write` +
 *     dev-login allowlist
 *   - `lineworks_get` (LINE WORKS API への read-only GET、掲示板/ユーザー配下のみ。
 *     #540 の掲示板既読の調査用) も `mcp.write` + dev-login allowlist
 *   - `run_cam_clips_auto` (拠点カメラ 1 台の自動切り出しを今すぐ回す。dev token は画面用の proxy で
 *     書き込みを止められるので、試験記録の切り出しを確かめる口として MCP に置く) も `mcp.write` + dev-login allowlist
 *   - `vein_record_entries` (静脈の記録を本ごとに分け、本ごとの点数と ○/×/− を返す読み取り。転送先が管理者を要るので
 *     呼び手の role が admin のときだけ X-User-ID/Email/Role を付けて呼ぶ。Refs ippoan/alc-app#745) も `mcp.write` + dev-login allowlist + admin
 *   - `dtako_restore` (R2 に退避した車両の現在地のログの 1 日ぶんを DB に書き戻す。rust-alc-api の archive Job の
 *     `dtako-restore` を移した、W9 / Refs ippoan/rust-alc-api#680) も `mcp.write` + dev-login allowlist
 *   - `filing_archive_upload_url` (点呼の届出の申請済みの控えの zip を到達番号で保存する 1 回きりの PUT 先を発行。
 *     zip は 2 MB を超えるので引数に載せない。Refs ippoan/alc-app#676) も `mcp.write` + dev-login allowlist + admin
 */

import type { Env } from "../index";
import { buildVerifyRlsResult, fetchRlsCheck, fetchVeinDbRole } from "../lib/alc-internal";
import {
  checkDevLoginAllowlist,
  issueDevLoginCode,
  mintDevToken,
  resolveTenantId,
} from "../lib/dev-login";
import { worksApiGet } from "../lib/lineworks-bot-api";
import { getBotAccess, pickLineworksBotConfigId } from "../lib/lineworks-bot-creds";
import { LINEWORKS_GET_BODY_MAX, resolveLineworksGetTarget } from "../lib/lineworks-get-path";
import {
  getCommandResult,
  getOtaStatus,
  getVeinStationLog,
  managedDeviceKind,
  sendDeviceCommand,
  sendKioskCommand,
  sendSerialOta,
} from "./device-setup";
import {
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_PRINT,
  DEVICE_ROLE_TIMECARD,
} from "../lib/device";
import { forwardAlcTenantRequest } from "../lib/alc-tenant-forward";
import { listTenantDeviceLabels } from "../lib/device-labels";
import { decryptWithKey } from "../lib/mcp-crypto";
import { resolveMcpJwtSecret, verifyMcpJwt, type McpJwtPayload } from "../lib/mcp-jwt";
import {
  MCP_GOOGLE_SURFACE_PATH,
  mcpRelayOrigin,
  wwwAuthenticateValue,
} from "../lib/mcp-origins";
import { ARRIVE_ID_RE, FILING_UPLOAD_TTL_SEC, issueFilingUpload } from "../lib/filing-upload";
import { resolveSecret } from "../lib/secret";
import {
  isAllowedVerifyTarget,
  runVerifyEval,
  runVerifyShots,
  VERIFY_EVAL_EXPR_MAX,
  VERIFY_SHOT_MAX_URLS,
  VerifyShotError,
  type VerifyEngine,
} from "../lib/verify-shot";

const MCP_AUD_LEGACY = "github-mcp-server-rs";
const MCP_PROTOCOL_VERSION = "2025-06-18";
const MCP_SERVER_NAME = "auth-worker-github-bridge";
const GITHUB_API = "https://api.github.com";
const GITHUB_UA = "auth-worker-mcp-tools";

/** `get_device_log` — 端末が返せるログ本文の上限 (firmware 側 ippoan/alc-app-s3#195 に合わせる)。 */
const GET_LOG_MAX_BYTES_LIMIT = 3800;
/** `get_device_log` の `max_bytes` 省略時の値。 */
const GET_LOG_MAX_BYTES_DEFAULT = 3000;
/** `command_result` のポーリング間隔と全体の待ち時間 (端末は WS 越しに数百 ms で返す)。 */
const GET_LOG_POLL_INTERVAL_MS = 500;
/** kiosk_command: 返事を見に行く間隔と、待てる上限 (指を待つ照合が入るので長め) */
const KIOSK_CMD_POLL_INTERVAL_MS = 1000;
const KIOSK_CMD_WAIT_DEFAULT_MS = 60_000;
const KIOSK_CMD_WAIT_MAX_MS = 110_000;
/** kiosk_command で送れる op (キオスクの `utils/kiosk-remote.ts` の `runKioskCommand` と揃える) */
const KIOSK_CMD_OPS = [
  "hello",
  "vein_info",
  "vein_entries",
  "vein_clear",
  "vein_prepare",
  "vein_verify",
  "kiosk_flow",
  "serial",
  "lines",
  "firmware_update",
  "log_upload",
  "vein_add_finger",
  "vein_study_check",
  "vein_study_prune",
  "vein_relearn_reset",
  "page_update",
  "windows_log",
] as const;
/** kiosk_command windows_log: 1 回で頼める期間の上限 (画面の側の拡張と揃える) */
const WINDOWS_LOG_MAX_RANGE_MS = 48 * 60 * 60 * 1000;
const GET_LOG_TIMEOUT_MS = 8000;
/** `ota_device` の進捗ポーリング間隔と全体の待ち時間 (書き込みは数十秒かかる)。 */
const OTA_POLL_INTERVAL_MS = 2000;
const OTA_TIMEOUT_MS = 90_000;
/** `create_test_record` — 記録の行が backend に入るのを待つ間隔と全体の待ち時間 (機体は次の周回で送る)。 */
const TEST_RECORD_POLL_INTERVAL_MS = 1500;
const TEST_RECORD_TIMEOUT_MS = 15_000;
/** `run_cam_clips_auto` — カメラの ID (ingest の cameras.id) の形。 */
const CAMERA_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** 故障の種類 (正本は alc-tenko-worker `crates/tenko/src/failures.rs` の `FAILURE_TYPES`)。 */
const EQUIPMENT_FAILURE_TYPES = [
  "face_recognition_error",
  "measurement_recording_failed",
  "kiosk_offline",
  "database_sync_error",
  "webhook_delivery_failed",
  "session_state_error",
  "photo_storage_error",
  "printer_error",
  "manual_report",
] as const;
/** `dtako_restore` の日付 (`YYYY-MM-DD`。暦の検査は alc-dtako-worker が 400 で返す)。 */
const ARCHIVE_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
/** alc-dtako-worker の書き戻しの内部口。振り分けの表には載せない (画面・内部用の proxy からは届かない)。 */
const DTAKO_RESTORE_URL = "https://alc-dtako/internal/archive/restore";
/** `create_test_record` が読み返す件数 (試験記録だけの一覧の新しい順。command_id で 1 件を選ぶ)。 */
const TEST_RECORD_LIST_LIMIT = 20;

/** `ota_device` が焼ける機種の role。p4-gw (GitHub Releases 配布) は進捗 phase の形が
 *  未確認なので入れない — `managedDeviceKind` は p4-gw でも kind を返すため別に絞る。 */
const OTA_DEVICE_ROLES: ReadonlySet<string> = new Set([
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_PRINT,
  DEVICE_ROLE_TIMECARD,
]);

/**
 * キオスクが報告した機体の `kind` → シリアル OTA の合図の target (Refs ippoan/alc-app-s3#352)。
 * alc-app `web/server/utils/firmware-relay.ts` の `FIRMWARE_KIND_TARGETS` の写し。
 * target は呼び手から受け取らない (最後の報告の kind から引く)。
 */
const FIRMWARE_KIND_TARGETS: Readonly<Record<string, string>> = {
  cores3: "cores3",
  timecard: "timecard-station",
};

/** 機体の id の形 (recorder の検査と同じ: 英数字 `-` `_` の 1〜64 文字)。 */
const FIRMWARE_DEVICE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: unknown;
}

interface JsonRpcSuccess {
  jsonrpc: "2.0";
  id: string | number | null;
  result: unknown;
}

interface JsonRpcError {
  jsonrpc: "2.0";
  id: string | number | null;
  error: { code: number; message: string; data?: unknown };
}

type JsonRpcResponse = JsonRpcSuccess | JsonRpcError;

/** `env_sensor_history` が 1 回に返す 1 台あたりの行数の上限。 */
const ENV_HISTORY_MAX_ROWS = 1500;
/** epoch ms → JST の `YYYY-MM-DD HH:MM`。 */
const jstMinute = (ms: number): string => new Date(ms + 9 * 3600_000).toISOString().slice(0, 16).replace("T", " ");

/** `tool.call` に渡す実行 context。 */
interface ToolCallCtx {
  env: Env;
  payload: McpJwtPayload;
  /** `requiresGithubToken: true` のツールにのみ意味を持つ値 (解決済み)。
   *  `false` のツールでは空文字 (未使用)。 */
  ghToken: string;
}

interface ToolDef {
  name: string;
  description: string;
  /** JSON Schema for `inputSchema` (MCP spec §tools). */
  inputSchema: Record<string, unknown>;
  /** Minimum MCP scope required to call this tool. */
  requiredScope: "mcp.read" | "mcp.write";
  /** true なら呼び出し前に github_token (KV `github_token:<sub>`) の解決を必須にする
   *  (無ければ JSON-RPC error)。dev-login 系ツールは GitHub token を使わないので false。 */
  requiresGithubToken: boolean;
  /** Implementation. `args` is the validated `params.arguments` blob. */
  call: (args: Record<string, unknown>, ctx: ToolCallCtx) => Promise<unknown>;
}

/** dev-login tool (`issue_dev_token` / `issue_dev_login_url`) 用のエラー。
 *  GhError と同様、`dispatchToolsCall` の catch で `isError:true` content に変換する。 */
class DevLoginError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "DevLoginError";
  }
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcError {
  const err: JsonRpcError = {
    jsonrpc: "2.0",
    id,
    error: { code, message },
  };
  if (data !== undefined) err.error.data = data;
  return err;
}

function rpcOk(id: string | number | null, result: unknown): JsonRpcSuccess {
  return { jsonrpc: "2.0", id, result };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function unauthorized(
  env: Env,
  body: unknown,
  surface: "default" | "google" = "default",
): Response {
  return new Response(JSON.stringify(body), {
    status: 401,
    headers: {
      "Content-Type": "application/json",
      "WWW-Authenticate": wwwAuthenticateValue(env, surface),
      "Cache-Control": "no-store",
    },
  });
}

/** Strict typing for `tools/call.params`. */
interface ToolCallParams {
  name?: unknown;
  arguments?: unknown;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asString(v: unknown): string | null {
  return typeof v === "string" && v ? v : null;
}

/** `verify_eval` / `verify_screenshot` の `dev_axis` (開発の軸 = dev端末の行を見る。Refs ippoan/rust-alc-api#680) */
const DEV_AXIS_SCHEMA = {
  type: "boolean",
  description:
    "read the development axis (rows written by dev-marked devices, X-Device-Dev) instead of " +
    "production rows. Default false. Writes stay forbidden as for any dev session.",
} as const;

/**
 * `dev_axis` を読む (省略は false)。boolean のほか、文字列の `"true"` / `"false"` も受ける —
 * ツールの一覧を古いまま持つ MCP クライアントは、知らない引数を文字列で送るため。それ以外は 400
 */
function devAxisArg(args: Record<string, unknown>): boolean {
  const v = args["dev_axis"];
  if (v === undefined || v === false || v === "false") return false;
  if (v === true || v === "true") return true;
  throw new VerifyShotError(400, "dev_axis must be a boolean");
}

function scopeIncludes(scope: string, required: "mcp.read" | "mcp.write"): boolean {
  const tokens = scope.split(/\s+/).filter(Boolean);
  if (required === "mcp.read") return tokens.includes("mcp.read") || tokens.includes("mcp.write");
  return tokens.includes("mcp.write");
}

/**
 * Proxy a JSON-returning GET to api.github.com. The caller passes the
 * already-validated path (`/repos/<owner>/<repo>` etc.) and decrypted
 * `ghToken`. Returns the parsed JSON or throws an Error with a message
 * suitable for JSON-RPC `error.message`.
 */
async function ghGet(path: string, ghToken: string): Promise<unknown> {
  const resp = await fetch(`${GITHUB_API}${path}`, {
    headers: {
      Authorization: `Bearer ${ghToken}`,
      "User-Agent": GITHUB_UA,
      Accept: "application/vnd.github+json",
    },
  });
  return await readGhJson(resp);
}

async function ghPost(
  path: string,
  body: unknown,
  ghToken: string,
): Promise<unknown> {
  const resp = await fetch(`${GITHUB_API}${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${ghToken}`,
      "User-Agent": GITHUB_UA,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  return await readGhJson(resp);
}

async function readGhJson(resp: Response): Promise<unknown> {
  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try { parsed = JSON.parse(text); } catch { parsed = text; }
  }
  if (!resp.ok) {
    const msg = isObject(parsed) && typeof parsed["message"] === "string"
      ? parsed["message"]
      : `GitHub API ${resp.status}`;
    throw new GhError(resp.status, msg);
  }
  return parsed;
}

class GhError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "GhError";
  }
}

const TOOLS: ToolDef[] = [
  {
    name: "github_get_authenticated_user",
    description: "Get the GitHub profile of the authenticated user (login, name, email-if-public). Useful as a smoke test.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    requiredScope: "mcp.read",
    requiresGithubToken: true,
    call: async (_args, ctx) => ghGet("/user", ctx.ghToken),
  },
  {
    name: "github_get_repo",
    description: "Get metadata for a single repository.",
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string", description: "Repository owner (user or org)" },
        repo: { type: "string", description: "Repository name" },
      },
      required: ["owner", "repo"],
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: true,
    call: async (args, ctx) => {
      const owner = asString(args["owner"]);
      const repo = asString(args["repo"]);
      if (!owner || !repo) throw new GhError(400, "owner and repo are required");
      return ghGet(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, ctx.ghToken);
    },
  },
  {
    name: "github_list_issues",
    description: "List issues in a repository (open by default).",
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string" },
        repo: { type: "string" },
        state: { type: "string", enum: ["open", "closed", "all"], default: "open" },
        per_page: { type: "integer", minimum: 1, maximum: 100, default: 30 },
      },
      required: ["owner", "repo"],
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: true,
    call: async (args, ctx) => {
      const owner = asString(args["owner"]);
      const repo = asString(args["repo"]);
      if (!owner || !repo) throw new GhError(400, "owner and repo are required");
      const state = asString(args["state"]) ?? "open";
      const perPageRaw = args["per_page"];
      const perPage = typeof perPageRaw === "number" && Number.isInteger(perPageRaw)
        ? Math.min(100, Math.max(1, perPageRaw))
        : 30;
      const qs = `?state=${encodeURIComponent(state)}&per_page=${perPage}`;
      return ghGet(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues${qs}`, ctx.ghToken);
    },
  },
  {
    name: "github_list_pull_requests",
    description: "List pull requests in a repository.",
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string" },
        repo: { type: "string" },
        state: { type: "string", enum: ["open", "closed", "all"], default: "open" },
        per_page: { type: "integer", minimum: 1, maximum: 100, default: 30 },
      },
      required: ["owner", "repo"],
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: true,
    call: async (args, ctx) => {
      const owner = asString(args["owner"]);
      const repo = asString(args["repo"]);
      if (!owner || !repo) throw new GhError(400, "owner and repo are required");
      const state = asString(args["state"]) ?? "open";
      const perPageRaw = args["per_page"];
      const perPage = typeof perPageRaw === "number" && Number.isInteger(perPageRaw)
        ? Math.min(100, Math.max(1, perPageRaw))
        : 30;
      const qs = `?state=${encodeURIComponent(state)}&per_page=${perPage}`;
      return ghGet(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls${qs}`, ctx.ghToken);
    },
  },
  {
    name: "github_create_issue",
    description: "Create an issue in a repository. Requires mcp.write scope.",
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string" },
        repo: { type: "string" },
        title: { type: "string" },
        body: { type: "string" },
      },
      required: ["owner", "repo", "title"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: true,
    call: async (args, ctx) => {
      const owner = asString(args["owner"]);
      const repo = asString(args["repo"]);
      const title = asString(args["title"]);
      if (!owner || !repo || !title) {
        throw new GhError(400, "owner, repo, and title are required");
      }
      const body = typeof args["body"] === "string" ? args["body"] : undefined;
      return ghPost(
        `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues`,
        body !== undefined ? { title, body } : { title },
        ctx.ghToken,
      );
    },
  },
  {
    name: "issue_dev_token",
    description:
      "Issue a short-lived (30 min, no refresh) dev session JWT for localhost " +
      "browser/curl verification (issue #423/#424). Only works for pre-approved " +
      "subjects (DEV_LOGIN_ALLOWED_SUBJECTS).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (_args, ctx) => {
      const result = await mintDevToken(ctx.env, ctx.payload);
      if (result.kind === "error") throw new DevLoginError(result.status, result.error);
      return {
        access_token: result.token,
        token_type: "Bearer",
        expires_in: result.expires_in,
      };
    },
  },
  {
    name: "issue_dev_login_url",
    description:
      "Issue a one-time http://localhost:<port>/__dev/callback?code=... URL " +
      "(60s TTL, single use) for browser-based dev-login verification (issue #423/#424).",
    inputSchema: {
      type: "object",
      properties: {
        port: { type: "integer", minimum: 1024, maximum: 65535 },
      },
      required: ["port"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const portRaw = args["port"];
      if (
        typeof portRaw !== "number" ||
        !Number.isInteger(portRaw) ||
        portRaw < 1024 ||
        portRaw > 65535
      ) {
        throw new DevLoginError(400, "port must be an integer in [1024, 65535]");
      }
      const result = await mintDevToken(ctx.env, ctx.payload);
      if (result.kind === "error") throw new DevLoginError(result.status, result.error);
      const code = await issueDevLoginCode(ctx.env, result.token);
      return { url: `http://localhost:${portRaw}/__dev/callback?code=${code}` };
    },
  },
  {
    name: "verify_screenshot",
    description:
      "Screenshot up to 5 https://*.ippoan.org pages as a logged-in dev session " +
      "(mints a dev JWT internally and injects the logi_auth_token cookie; CF " +
      "Access passes silently via the auth-worker OIDC IdP). Returns short-lived " +
      "(5 min) PNG URLs — fetch with `curl -o shot.png <shot_url>`. Intended for " +
      "post-merge production verification. Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        urls: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          maxItems: VERIFY_SHOT_MAX_URLS,
          description: "https://*.ippoan.org page URLs to screenshot (in order)",
        },
        engine: {
          type: "string",
          enum: ["chromium", "kitesurf"],
          description:
            "Browser Run engine. Default chromium (full browser). kitesurf is " +
            "Cloudflare's lighter agent browser (beta).",
        },
        dev_axis: DEV_AXIS_SCHEMA,
      },
      required: ["urls"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const rawUrls = args["urls"];
      if (
        !Array.isArray(rawUrls) ||
        rawUrls.length === 0 ||
        rawUrls.length > VERIFY_SHOT_MAX_URLS ||
        !rawUrls.every((u): u is string => typeof u === "string")
      ) {
        throw new VerifyShotError(
          400,
          `urls must be a string array (1..${VERIFY_SHOT_MAX_URLS})`,
        );
      }
      const bad = rawUrls.find((u) => !isAllowedVerifyTarget(u));
      if (bad !== undefined) {
        throw new VerifyShotError(400, `url not allowed (https://*.ippoan.org only): ${bad}`);
      }
      const engineRaw = args["engine"];
      if (engineRaw !== undefined && engineRaw !== "chromium" && engineRaw !== "kitesurf") {
        throw new VerifyShotError(400, "engine must be 'chromium' or 'kitesurf'");
      }
      const engine: VerifyEngine = engineRaw === "kitesurf" ? "kitesurf" : "chromium";
      const devAxis = devAxisArg(args);
      // ブラウザ未 bind は dev JWT を mint する前に落とす (無駄な upsert を避ける)。
      if (!ctx.env.BROWSER) {
        throw new VerifyShotError(503, "browser_binding_not_configured");
      }
      const minted = await mintDevToken(ctx.env, ctx.payload, { devAxis });
      if (minted.kind === "error") throw new DevLoginError(minted.status, minted.error);
      return await runVerifyShots(ctx.env, {
        urls: rawUrls,
        engine,
        cookieValue: minted.token,
      });
    },
  },
  {
    name: "verify_eval",
    description:
      "Open one https://*.ippoan.org page as a logged-in dev session (same auth " +
      "path as verify_screenshot) and evaluate a JavaScript expression in the " +
      "page, returning its JSON-serialized value (e.g. document.body.innerText, " +
      "a querySelector probe, or an in-page fetch). Stateless: each call opens a " +
      "fresh browser — 'navigate' is the url argument. Set screenshot:true to " +
      "also get a short-lived PNG of the page AFTER evaluation (captures click " +
      "side-effects). Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "https://*.ippoan.org page URL to open" },
        expression: {
          type: "string",
          maxLength: VERIFY_EVAL_EXPR_MAX,
          description:
            "JavaScript expression evaluated in the page (async supported via " +
            "IIFE; the resolved value is returned)",
        },
        engine: { type: "string", enum: ["chromium", "kitesurf"] },
        dev_axis: DEV_AXIS_SCHEMA,
        screenshot: {
          type: "boolean",
          description: "also return shot_url of the post-evaluation viewport",
        },
      },
      required: ["url", "expression"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const url = asString(args["url"]);
      if (!url || !isAllowedVerifyTarget(url)) {
        throw new VerifyShotError(400, `url not allowed (https://*.ippoan.org only): ${url ?? ""}`);
      }
      const expression = asString(args["expression"]);
      if (!expression || expression.length > VERIFY_EVAL_EXPR_MAX) {
        throw new VerifyShotError(
          400,
          `expression must be a non-empty string (max ${VERIFY_EVAL_EXPR_MAX} chars)`,
        );
      }
      const engineRaw = args["engine"];
      if (engineRaw !== undefined && engineRaw !== "chromium" && engineRaw !== "kitesurf") {
        throw new VerifyShotError(400, "engine must be 'chromium' or 'kitesurf'");
      }
      const screenshotRaw = args["screenshot"];
      if (screenshotRaw !== undefined && typeof screenshotRaw !== "boolean") {
        throw new VerifyShotError(400, "screenshot must be a boolean");
      }
      const devAxis = devAxisArg(args);
      if (!ctx.env.BROWSER) {
        throw new VerifyShotError(503, "browser_binding_not_configured");
      }
      const minted = await mintDevToken(ctx.env, ctx.payload, { devAxis });
      if (minted.kind === "error") throw new DevLoginError(minted.status, minted.error);
      return await runVerifyEval(ctx.env, {
        url,
        expression,
        engine: engineRaw === "kitesurf" ? "kitesurf" : "chromium",
        cookieValue: minted.token,
        screenshot: screenshotRaw === true,
      });
    },
  },
  {
    name: "lineworks_get",
    description:
      "Read-only GET against the LINE WORKS API (https://www.worksapis.com) using the " +
      "caller tenant's LINE WORKS Bot service account — for debugging the LINE WORKS " +
      "integration (e.g. board read status). Only paths under /v1.0/boards (token scope " +
      "board.read) and /v1.0/users (scope directory.read) are allowed; pass query " +
      "parameters via `query` with string values (e.g. {\"count\":\"40\",\"cursor\":\"...\"}). " +
      "Returns the upstream HTTP status and body as the raw upstream text (not parsed, so " +
      "64-bit IDs such as boardId/postId stay exact; truncated to 64KB). Same allowlist " +
      "gate as issue_dev_token; the caller must be an admin " +
      "of their tenant.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description:
            "API path, e.g. /v1.0/boards or /v1.0/boards/{boardId}/posts/{postId}/readers",
        },
        query: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "query parameters (string values)",
        },
      },
      required: ["path"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const target = resolveLineworksGetTarget(args["path"], args["query"]);
      if (!target.ok) throw new Error(target.error);
      const minted = await mintDevToken(ctx.env, ctx.payload);
      if (minted.kind === "error") throw new DevLoginError(minted.status, minted.error);
      const botConfigId = await pickLineworksBotConfigId(ctx.env, minted.token);
      if (!botConfigId) throw new Error("no enabled LINE WORKS bot config for this tenant");
      // access token (alc-lineworks が出す) は worksApiGet に渡すだけ。応答にもログにも出さない。
      const bot = await getBotAccess(ctx.env, minted.token, botConfigId, { write: false, scope: target.scope });
      const res = await worksApiGet(bot.accessToken, target.url);
      const text = await res.text();
      if (text.length > LINEWORKS_GET_BODY_MAX) {
        return {
          status: res.status,
          scope: target.scope,
          body: text.slice(0, LINEWORKS_GET_BODY_MAX),
          body_truncated: true,
        };
      }
      // body は parse せず上流の生テキストのまま返す。デバッグ用の素通し口なので parse →
      // 再直列化の往復は要らず、往復すると 64bit の boardId/postId が float64 に丸まる
      // (2026-09-11 実測: 丸めた ID で /posts を叩くと 403)。
      return { status: res.status, scope: target.scope, body: text };
    },
  },
  {
    name: "get_device_log",
    description:
      "Fetch the recent serial log of one managed hub device (CoreS3 / VoiceS3R) " +
      "by sending it a `get_log` command over the recorder WebSocket and waiting " +
      "up to 8s for the device to answer. Returns `{text, bytes, total_bytes, " +
      "truncated, uptime_ms, device_id}` plus, from newer firmware, `offset` " +
      "(bytes skipped from the end of the ring — `text` is the window that ends " +
      "there, snapped to line boundaries; to read older lines call again with " +
      "`offset + bytes` while that is below `total_bytes`; firmware without it " +
      "ignores the `offset` argument and returns the tail), `boot_history` " +
      "(up to 8 `{reset_reason, reset_code}`, newest first — the first entry is the " +
      "current boot; absent on models without a history), `pwa_log` (diagnostic log " +
      "relayed from the kiosk PWA, or null) and `pwa_log_error` (why pwa_log is " +
      "null, e.g. `no_host`). Errors are returned as `{error}`: " +
      "`device_not_found` (not a device of your tenant, or revoked), " +
      "`device_not_connected` (device is offline), `timeout` (no answer in time), " +
      "`unsupported_firmware` (device firmware predates the get_log command). " +
      "Same allowlist gate as issue_dev_token; only devices of the caller's own " +
      "tenant are reachable.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          description: "Device ID as shown in the device management page",
        },
        max_bytes: {
          type: "integer",
          minimum: 1,
          maximum: GET_LOG_MAX_BYTES_LIMIT,
          default: GET_LOG_MAX_BYTES_DEFAULT,
          description:
            "Max bytes of log text to return (the window ending `offset` bytes before " +
            "the end of the ring buffer — the tail by default)",
        },
        offset: {
          type: "integer",
          minimum: 0,
          default: 0,
          description:
            "Bytes to skip from the end of the ring buffer before taking the window " +
            "(0 = newest). Use the previous answer's `offset + bytes` to page back",
        },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const deviceId = asString(args["device_id"]);
      if (!deviceId) throw new DevLoginError(400, "device_id is required");
      const maxBytesRaw = args["max_bytes"];
      if (
        maxBytesRaw !== undefined &&
        (typeof maxBytesRaw !== "number" ||
          !Number.isInteger(maxBytesRaw) ||
          maxBytesRaw < 1 ||
          maxBytesRaw > GET_LOG_MAX_BYTES_LIMIT)
      ) {
        throw new DevLoginError(
          400,
          `max_bytes must be an integer in [1, ${GET_LOG_MAX_BYTES_LIMIT}]`,
        );
      }
      const maxBytes = maxBytesRaw === undefined ? GET_LOG_MAX_BYTES_DEFAULT : maxBytesRaw;
      // 末尾から遡るバイト数 (ippoan/alc-app-s3#217)。省略時は command に載せない
      // (旧 firmware は未知のキーを無視して末尾を返す)。
      const offset = args["offset"];
      if (
        offset !== undefined &&
        (typeof offset !== "number" || !Number.isInteger(offset) || offset < 0)
      ) {
        throw new DevLoginError(400, "offset must be a non-negative integer");
      }

      // MCP JWT には tenant が無いので dev-login と同じ経路で解決する
      // (allowlist gate 込み — 拒否は issue_dev_token と同じエラー型)。
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      const sent = await sendDeviceCommand(ctx.env, tenantId, deviceId, {
        action: "get_log",
        max_bytes: maxBytes,
        ...(offset === undefined ? {} : { offset }),
      });
      if ("error" in sent) {
        return sent.error === "recorder_error"
          ? { device_id: deviceId, error: sent.error, status: sent.status }
          : { device_id: deviceId, error: sent.error };
      }

      const attempts = Math.floor(GET_LOG_TIMEOUT_MS / GET_LOG_POLL_INTERVAL_MS);
      for (let i = 0; i < attempts; i++) {
        await new Promise((resolve) => setTimeout(resolve, GET_LOG_POLL_INTERVAL_MS));
        const result = await getCommandResult(ctx.env, tenantId, sent.id);
        if (result.kind === "error") {
          return result.error === "recorder_error"
            ? { device_id: deviceId, error: result.error, status: result.status }
            : { device_id: deviceId, error: result.error };
        }
        if (result.kind === "pending") continue;
        const payload = result.payload;
        // 旧 firmware は未知の action を `{}` で ack するだけ (text が無い)。
        if (!isObject(payload) || typeof payload["text"] !== "string") {
          return { device_id: deviceId, error: "unsupported_firmware" };
        }
        // device_id は最後に置く (端末が返した値で上書きさせない)。
        return { ...payload, device_id: deviceId };
      }
      return { device_id: deviceId, error: "timeout" };
    },
  },
  {
    name: "kiosk_command",
    description:
      "Development remote control of a kiosk browser (alc-app) and the finger-vein device (Vein Station) it " +
      "holds over WebSerial (Refs ippoan/alc-app-s3#352). Only kiosks whose device settings turn on " +
      "「開発用の遠隔操作を受ける」 run commands. The command goes over the recorder WebSocket to the kiosk " +
      "subscriptions of your tenant; the addressed kiosk runs it with its own device key, module map and sync " +
      "(the same code as the real kiosk screen) and answers. Waits up to `wait_ms` for `{done:true}`; on " +
      "timeout returns the last progress (e.g. `{stage:'waiting_finger'}`) with `timed_out:true` and the `id` " +
      "to read later with kiosk_command_result. Ops (args): hello (use device_id '*' to list kiosks — answers " +
      "come back per device under `devices`), vein_info, vein_entries (module map: who is in which module id, no " +
      "records), vein_clear {id}, vein_prepare {employee_id} (fetch that person's record from the server and " +
      "write it to the module exactly like the kiosk), vein_verify {id?, wait_finger_ms?} (says 'place', waits for " +
      "the finger, 1:1 if id else 1:N; returns score/threshold), kiosk_flow {employee_id, wait_finger_ms?} " +
      "(prepare → finger → 1:1 → employee lookup, as after a license read), serial {line, prefix, timeout_ms?} " +
      "(one raw line, hex redacted), lines {n?} (recent redacted serial lines), firmware_update (flash the " +
      "latest official firmware to the connected finger-vein device over WebSerial, exactly like the screen's " +
      "update button; takes minutes, so it usually times out with `{stage:'updating'}` — read the final " +
      "`{outcome}` (updated / up_to_date / busy / skipped / unsupported / failed) with kiosk_command_result; " +
      "the page reloads after an update), vein_add_finger {employee_id} (re-enroll that person's finger on this kiosk exactly like the screen's 'add this device's finger' button: 6 captures, saved as this device's record and written to the module; progress `{stage:'place_again', n, total}`; returns `{added}`), vein_study_check {id} (id の枠の覚えを読み、各件が持ち主の指か・他の誰と合うかを返す。書き換えない), vein_study_prune {id} (WRITES: id の枠の覚えのうち持ち主の指でない件 (持ち主に合格しない・他の人とも合う) を消す。管理画面の「合わない覚えを消す」と同じ。全部の枠は vein_entries の id ごとに 1 回ずつ。`result: {id, employee_id, kind: clean|rewrote|skip|failed|other, bad?, kept?}`), vein_relearn_reset {id} (WRITES: id の枠を持ち主の記録で書き直し、覚えを 0 に戻す。管理画面の「覚えを消す」と同じ), log_upload (upload the kiosk's buffered Vein Station lines to the " +
      "R2 device-log now with reason `on_demand`, instead of waiting for the 10-minute or no-match upload; " +
      "returns `{uploaded}`), page_update (reload the kiosk page onto the newest deployed version, like the " +
      "admin's 「画面を更新」. Accepted by production kiosks too, but only when addressed to one device (not '*'): " +
      "list them first with hello '*'. Answers `{ok:true, result:{from_version}}` then reloads, or " +
      "`{ok:false, error: no_update | device_busy | wrong_screen}`), windows_log {from_ms, to_ms} (read that PC's Windows event " +
      "log for the period, UTC milliseconds (not seconds), at most 48 hours. Accepted by production devices too, " +
      "but only when addressed to one device (not '*'). The log itself is never in the answer: it is sent as the " +
      "bug-report mail and kept in R2; the answer is `{ok:true, result:{count, truncated}}` or `{ok:false, error}`. " +
      "On timeout do NOT send it again (a second mail would go out) — read it with kiosk_command_result. Needs " +
      "browser extension 0.5.33 or later on that PC; a PC whose device key is no longer valid is never reached). " +
      "Errors: `kiosk_not_connected` " +
      "(no kiosk subscription in your tenant). A kiosk that is off, not addressed or without Vein Station " +
      "simply never answers (timeout). Biometric hex is never returned. Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          description: "Kiosk device id shown in its device settings (e.g. alarm-0123456789abcdef), or '*' for all kiosks",
        },
        op: { type: "string", enum: [...KIOSK_CMD_OPS] },
        args: {
          type: "object",
          description:
            "Arguments of the op (see description). windows_log: {from_ms, to_ms} = UTC milliseconds, at most 48 hours apart",
        },
        wait_ms: {
          type: "integer",
          minimum: 0,
          maximum: KIOSK_CMD_WAIT_MAX_MS,
          default: KIOSK_CMD_WAIT_DEFAULT_MS,
          description: "How long to wait for the answer (0 = send only and return the id)",
        },
      },
      required: ["device_id", "op"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const deviceId = asString(args["device_id"]);
      if (!deviceId || deviceId.length > 128) throw new DevLoginError(400, "device_id is required");
      const op = asString(args["op"]);
      if (!op || !(KIOSK_CMD_OPS as readonly string[]).includes(op)) {
        throw new DevLoginError(400, `op must be one of ${KIOSK_CMD_OPS.join(", ")}`);
      }
      const opArgs = args["args"] === undefined ? {} : args["args"];
      if (!isObject(opArgs)) throw new DevLoginError(400, "args must be an object");
      if (op === "windows_log") {
        if (deviceId === "*") throw new DevLoginError(400, "windows_log must be addressed to one device (not '*')");
        const from = opArgs["from_ms"];
        const to = opArgs["to_ms"];
        if (
          typeof from !== "number" ||
          typeof to !== "number" ||
          !Number.isSafeInteger(from) ||
          !Number.isSafeInteger(to) ||
          from < 0 ||
          from >= to ||
          to - from > WINDOWS_LOG_MAX_RANGE_MS
        ) {
          throw new DevLoginError(
            400,
            "windows_log args must be {from_ms, to_ms}: UTC milliseconds (integers), 0 <= from_ms < to_ms, at most 48 hours apart",
          );
        }
      }
      const waitRaw = args["wait_ms"];
      if (
        waitRaw !== undefined &&
        (typeof waitRaw !== "number" || !Number.isInteger(waitRaw) || waitRaw < 0 || waitRaw > KIOSK_CMD_WAIT_MAX_MS)
      ) {
        throw new DevLoginError(400, `wait_ms must be an integer in [0, ${KIOSK_CMD_WAIT_MAX_MS}]`);
      }
      const waitMs = waitRaw === undefined ? KIOSK_CMD_WAIT_DEFAULT_MS : waitRaw;

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      const sent = await sendKioskCommand(ctx.env, tenantId, deviceId, op, opArgs);
      if ("error" in sent) return { device_id: deviceId, ...sent };

      // 全キオスク宛ては返事が何通来るか分からないので、待てるだけ待って集まった分を返す
      let last: unknown = null;
      for (let waited = 0; waited < waitMs; waited += KIOSK_CMD_POLL_INTERVAL_MS) {
        await new Promise((resolve) => setTimeout(resolve, KIOSK_CMD_POLL_INTERVAL_MS));
        const result = await getCommandResult(ctx.env, tenantId, sent.id);
        if (result.kind === "error") return { device_id: deviceId, id: sent.id, ...result, kind: undefined };
        if (result.kind === "pending") continue;
        last = result.payload;
        if (deviceId !== "*" && isObject(last) && last["done"] === true) {
          return { ...last, id: sent.id, device_id: deviceId };
        }
      }
      return deviceId === "*"
        ? { id: sent.id, device_id: deviceId, sent: sent.sent, answers: last }
        : { id: sent.id, device_id: deviceId, timed_out: true, last };
    },
  },
  {
    name: "kiosk_command_result",
    description:
      "Read the answer of an earlier kiosk_command by its `id` (answers are kept 10 minutes). " +
      "Returns `{pending:true}` while the kiosk has not answered yet.",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const id = asString(args["id"]);
      if (!id || id.length > 128) throw new DevLoginError(400, "id is required");
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const result = await getCommandResult(ctx.env, resolved.user.tenant_id, id);
      if (result.kind === "pending") return { id, pending: true };
      if (result.kind === "error") return { id, ...result, kind: undefined };
      return { id, payload: result.payload };
    },
  },
  {
    name: "ota_device",
    description:
      "Re-flash one managed device of your tenant with its official firmware over " +
      "the air (the same OTA as the update button of /device/setup) and wait up to " +
      "90s for the result. There is no URL input: the firmware URL is picked " +
      "server-side from the device's kind (the official distribution URL of hub / " +
      "print / timecard devices), so only official images can be flashed. " +
      "`channel`: `prod` (default, the release build) or `dev` (the dev build with " +
      "the memory HUD — only kinds that have one). The device reboots about 1.5s " +
      "after reporting `ok`. CAUTION: the firmware does NOT refuse a second OTA or " +
      "an OTA during an alcohol check — make sure the device is not in use before " +
      "calling. Returns `{device_id, command_id, channel, url, phase, last, " +
      "timed_out}`: `phase` is `ok` / `error` (or the last progress phase seen, " +
      "`pending` if none), `last` is the last progress payload the device sent. If " +
      "the OTA does not finish in 90s, `timed_out` is true and the device may still " +
      "be flashing — check with get_device_log: `boot_history[0].reset_reason` is " +
      "`sw` once the device rebooted into the new firmware. Errors are returned as " +
      "`{error}`: " +
      "`device_not_found` (not a device of your tenant, or revoked), " +
      "`unsupported_device_kind` (not a hub / print / timecard device), " +
      "`dev_build_not_available` (channel dev on a kind without a dev build), " +
      "`device_not_connected` (device is offline). Same allowlist gate as " +
      "issue_dev_token; only devices of the caller's own tenant are reachable.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          description: "Device ID as shown in the device management page",
        },
        channel: {
          type: "string",
          enum: ["prod", "dev"],
          default: "prod",
          description: "Which official build to flash",
        },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const deviceId = asString(args["device_id"]);
      if (!deviceId) throw new DevLoginError(400, "device_id is required");
      const channelRaw = args["channel"];
      if (channelRaw !== undefined && channelRaw !== "prod" && channelRaw !== "dev") {
        throw new DevLoginError(400, "channel must be 'prod' or 'dev'");
      }
      const channel = channelRaw === "dev" ? "dev" : "prod";

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      // 他テナント・revoked・未登録は null (fail-closed)。
      const kind = await managedDeviceKind(ctx.env, tenantId, deviceId);
      if (!kind) return { device_id: deviceId, error: "device_not_found" };
      // pairRole を持たない機種 (血圧測定台・警告デバイス等) は managedDeviceKind
      // (= kindNameForRole 経由) からは返らないはずだが、型上は string | undefined
      // なので fail-closed に倒す。
      if (!kind.pairRole || !OTA_DEVICE_ROLES.has(kind.pairRole)) {
        return { device_id: deviceId, error: "unsupported_device_kind" };
      }
      // URL は入力から受け取らず、機種の公式配信先 (DEVICE_KINDS の定数) に固定する。
      const url = channel === "dev" ? kind.devAppUrl : kind.appUrl;
      if (!url) return { device_id: deviceId, channel, error: "dev_build_not_available" };

      const sent = await sendDeviceCommand(ctx.env, tenantId, deviceId, { action: "ota", url });
      if ("error" in sent) {
        return sent.error === "recorder_error"
          ? { device_id: deviceId, error: sent.error, status: sent.status }
          : { device_id: deviceId, error: sent.error };
      }

      // 端末は進捗 (`{phase, received, total}`) を同じ command_result に上書きしていく。
      let last: unknown = null;
      let phase = "pending";
      const attempts = Math.floor(OTA_TIMEOUT_MS / OTA_POLL_INTERVAL_MS);
      for (let i = 0; i < attempts && phase !== "ok" && phase !== "error"; i++) {
        await new Promise((resolve) => setTimeout(resolve, OTA_POLL_INTERVAL_MS));
        const result = await getCommandResult(ctx.env, tenantId, sent.id);
        if (result.kind === "error") {
          // command_id を返し、途中で切れても get_device_log で追えるようにする。
          const base = { device_id: deviceId, command_id: sent.id, channel, url };
          return result.error === "recorder_error"
            ? { ...base, error: result.error, status: result.status }
            : { ...base, error: result.error };
        }
        if (result.kind === "pending") continue;
        last = result.payload;
        if (isObject(last) && typeof last["phase"] === "string") phase = last["phase"];
      }
      return {
        device_id: deviceId,
        command_id: sent.id,
        channel,
        url,
        phase,
        last,
        timed_out: phase !== "ok" && phase !== "error",
      };
    },
  },
  {
    name: "list_firmware_devices",
    description:
      "List the devices whose firmware the kiosks of your tenant reported (Vein Station = kind `timecard`, " +
      "CoreS3 = kind `cores3`, connected to a kiosk over USB): the same rows as the admin firmware page " +
      "(recorder ota-status) with `label` added: the device name shown in the admin device list and the finger-vein daily report (device registry and Vein Station keys; null when unknown). Use the " +
      "`device_id` with serial_ota_device. No biometric data or keys. Same allowlist gate as issue_dev_token.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    requiredScope: "mcp.read",
    requiresGithubToken: false,
    call: async (_args, ctx) => {
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      const status = await getOtaStatus(ctx.env, tenantId);
      if ("error" in status) return status;
      // ラベルは飾り: 登録簿が読めなくても一覧は出す (alc-app の loadDeviceLabels と同じ)。
      // 名前は日報と同じ読み方 (登録簿 + Vein Station の鍵)。ota-status の `alarm-<fp>` は
      // 鍵の ID `alarm:<fp>` と書き方だけ違うので、引くときだけ揃える (返す device_id はそのまま)。
      let labels: Map<string, string> | null = null;
      try {
        const rows = await listTenantDeviceLabels(ctx.env, tenantId);
        labels = new Map(rows.map((r) => [r.device_id, r.label]));
      } catch {
        labels = null;
      }
      const labelOf = (id: unknown): string | null => {
        if (typeof id !== "string" || !labels) return null;
        return labels.get(id) ?? labels.get(id.replace(/^alarm-/, "alarm:")) ?? null;
      };
      return {
        devices: status.devices.map((d) => ({ ...d, label: labelOf(d["device_id"]) })),
      };
    },
  },
  {
    name: "env_sensor_history",
    description:
      "Temperature, humidity and air pressure history of your tenant's environment sensors (calibrated values), " +
      "averaged per `step_minutes` (1 = every measurement, sent once a minute). Returns " +
      "`{columns, devices: [{id, name, rows}]}`; each row is [JST time `YYYY-MM-DD HH:MM`, ℃, %RH, hPa], oldest first; " +
      "minutes without measurements have no row. Without arguments: all sensors, last 24 hours, every 30 minutes. " +
      "Read-only. Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        device: { type: "string", description: "Sensor id or exact name; omit for all sensors" },
        hours: { type: "integer", minimum: 1, maximum: 744, description: "Length of the period (default 24)" },
        end: { type: "string", description: "End of the period, RFC 3339 with offset (default now)" },
        step_minutes: {
          type: "integer",
          minimum: 1,
          maximum: 1440,
          description: `Averaging interval (default 30). hours * 60 / step_minutes must be <= ${ENV_HISTORY_MAX_ROWS}`,
        },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const { device, hours = 24, end, step_minutes: step = 30 } = args;
      const inRange = (v: unknown, max: number): v is number => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= max;
      if (device !== undefined && typeof device !== "string") throw new DevLoginError(400, "device must be a string");
      if (!inRange(hours, 744)) throw new DevLoginError(400, "hours must be an integer 1..744");
      if (!inRange(step, 1440)) throw new DevLoginError(400, "step_minutes must be an integer 1..1440");
      if ((hours * 60) / step > ENV_HISTORY_MAX_ROWS) throw new DevLoginError(400, "too many rows: use a larger step_minutes");
      if (end !== undefined && !EQUIPMENT_FAILURE_CHECKS.time.ok(end)) {
        throw new DevLoginError(400, "end must be an RFC 3339 timestamp");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;
      const rpc = ctx.env.ENV_SENSOR;
      if (!rpc) return { error: "env_sensor_unavailable" };

      const to = end === undefined ? Date.now() : Date.parse(end as string);
      const all = await rpc.devices(tenantId);
      const wanted = all.filter((d) => device === undefined || d.id === device || d.name === device);
      if (device !== undefined && wanted.length === 0) {
        return { error: "device_not_found", devices: all.map(({ id, name }) => ({ id, name })) };
      }
      return {
        columns: ["time_jst", "temperature_c", "humidity_pct", "pressure_hpa"],
        devices: await Promise.all(
          wanted.map(async ({ id, name }) => {
            const rows = (await rpc.history(tenantId, id, to - hours * 3600_000, to, step * 60_000)) ?? [];
            return { id, name, rows: rows.map(([t, ...values]) => [jstMinute(t), ...values]) };
          }),
        ),
      };
    },
  },
  {
    name: "vein_station_log",
    description:
      "Read the serial log lines of one Vein Station (finger-vein device connected to a kiosk over USB) " +
      "that the kiosk uploaded for your tenant, filtered by time range and a substring. Lines are sorted " +
      "by time without duplicates, each prefixed with the JST date `MM/DD ` (then `HH:MM:SS.mmm`). " +
      "Returns `{device_id, objects, lines, truncated}`; `truncated` = more lines than `limit` or more " +
      "than 200 stored chunks in range (the newest are kept). Errors are returned as `{error, status?, body?}`: " +
      "`recorder_unavailable`, `recorder_error` (e.g. 400 invalid_device), `invalid_response`. " +
      "Read-only. Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          pattern: "^alarm[:-][0-9a-fA-F]{16}$",
          description: "Device id from list_firmware_devices (alarm:<16 hex> or alarm-<16 hex>)",
        },
        minutes: {
          type: "integer",
          minimum: 1,
          maximum: 1440,
          description: "How far back to read, in minutes (default 30, max 1440)",
        },
        grep: { type: "string", description: "Only lines containing this text (case-sensitive substring)" },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 5000,
          description: "Max lines to return, newest kept (default 2000, max 5000)",
        },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const rawId = asString(args["device_id"]);
      const idMatch = rawId?.match(/^alarm[:-]([0-9a-fA-F]{16})$/);
      if (!idMatch) throw new DevLoginError(400, "device_id must be alarm:<16 hex> or alarm-<16 hex>");
      const minutes = args["minutes"] ?? 30;
      if (typeof minutes !== "number" || !Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
        throw new DevLoginError(400, "minutes must be an integer 1..1440");
      }
      const limit = args["limit"];
      if (limit !== undefined && (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 5000)) {
        throw new DevLoginError(400, "limit must be an integer 1..5000");
      }
      const grep = args["grep"];
      if (grep !== undefined && typeof grep !== "string") throw new DevLoginError(400, "grep must be a string");

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      const query = new URLSearchParams({
        device: `alarm:${idMatch[1]!.toLowerCase()}`,
        since_ms: String(Date.now() - minutes * 60_000),
      });
      if (grep) query.set("grep", grep);
      if (limit !== undefined) query.set("limit", String(limit));
      return await getVeinStationLog(ctx.env, tenantId, query);
    },
  },
  {
    name: "serial_ota_device",
    description:
      "Update the firmware of one kiosk-attached device (Vein Station / CoreS3) of your tenant to the latest " +
      "official build, the same as the 「更新する」 button of the admin firmware page. The target is picked " +
      "server-side from the device's last report (`timecard` → `timecard-station`, `cores3` → `cores3`); no " +
      "URL or version input. Unlike kiosk_command firmware_update: 宛先は端末の id。開発用の遠隔操作のオン/オフに" +
      "依らず、その端末が繋がっているキオスクが空いたときに更新する. Does not wait (an update takes minutes): " +
      "returns `{device_id, target, sent, device}` (`sent` = kiosks that got the signal, `device` = its " +
      "ota-status row before the update) — check progress later with list_firmware_devices. Errors are " +
      "returned as `{error}`: `no_report` (no kiosk reported this device), `unknown_kind` (not an updatable " +
      "kind), `recorder_unavailable` / `recorder_error` / `invalid_response` (status could not be read, so " +
      "nothing was sent). Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          pattern: "^[A-Za-z0-9_-]{1,64}$",
          description: "Device id from list_firmware_devices (e.g. alarm-0123456789abcdef)",
        },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      // recorder は device_id 無しの合図を全キオスクへ出すので、形を確かめてから送る。
      const deviceId = asString(args["device_id"]);
      if (!deviceId || !FIRMWARE_DEVICE_ID_RE.test(deviceId)) {
        throw new DevLoginError(400, "device_id must match ^[A-Za-z0-9_-]{1,64}$");
      }

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      // fail-closed: 状態が読めなければ target を決められないので送らない。
      const status = await getOtaStatus(ctx.env, tenantId);
      if ("error" in status) return { device_id: deviceId, ...status };
      const row = status.devices.find((d) => d["device_id"] === deviceId);
      if (!row) return { device_id: deviceId, error: "no_report" };
      const kind = row["kind"];
      if (typeof kind !== "string" || !Object.hasOwn(FIRMWARE_KIND_TARGETS, kind)) {
        return { device_id: deviceId, error: "unknown_kind", device: row };
      }
      const target = FIRMWARE_KIND_TARGETS[kind]!;

      const sent = await sendSerialOta(ctx.env, tenantId, target, deviceId);
      if ("error" in sent) return { device_id: deviceId, target, ...sent };
      return { device_id: deviceId, target, sent: sent.sent, device: row };
    },
  },
  {
    name: "create_test_record",
    description:
      "Make one managed hub device (CoreS3) of your tenant create a development test record " +
      "(hub_measurements kind `test`) through its normal measurement queue and uplink, then read " +
      "the stored row back. Use after an OTA to check the record path without waiting for a real " +
      "measurement. The row ALWAYS goes to the development axis (is_dev = true) even on a " +
      "production device, so it never shows in the production record book, tenko, timecard or CSV. " +
      "Sends a `test_record` command over the recorder WebSocket, waits up to 8s for `{ok, seq}`, " +
      "then up to 15s for the row. Returns `{device_id, command_id, seq, record, pending}`: " +
      "`record` is `{id, device_id, via_device_id, machine_id, kind, seq, payload, recorded_at, " +
      "created_at, is_dev}` (`device_id` is the record ID — `alarm:<fp>` when the device proved its " +
      "machine key — and `via_device_id` the hub ID it connected with), or null with `pending: true` " +
      "if the row has not arrived yet — call again with the same `command_id` to only read it back " +
      "(no new record). Errors are returned as `{error}`: `device_not_found`, " +
      "`unsupported_device_kind` (not a hub device), `device_not_connected`, `busy` (OTA or tenko " +
      "in progress), `timeout`, `unsupported_firmware` (firmware predates `test_record`), " +
      "`backend_error`. Same allowlist gate as issue_dev_token; only devices of the caller's own " +
      "tenant are reachable.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: {
          type: "string",
          description: "Device ID as shown in the device management page (the hub ID)",
        },
        command_id: {
          type: "string",
          description:
            "command_id of a previous call: only read that record back, do not create a new one",
        },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const deviceId = asString(args["device_id"]);
      if (!deviceId) throw new DevLoginError(400, "device_id is required");
      const givenCommandId = args["command_id"];
      if (givenCommandId !== undefined && (typeof givenCommandId !== "string" || !givenCommandId)) {
        throw new DevLoginError(400, "command_id must be a non-empty string");
      }

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;

      // 他テナント・revoked・未登録は null (fail-closed)。試験記録は hub の測定の経路なので hub だけ
      const kind = await managedDeviceKind(ctx.env, tenantId, deviceId);
      if (!kind) return { device_id: deviceId, error: "device_not_found" };
      if (kind.pairRole !== DEVICE_ROLE_HUB) {
        return { device_id: deviceId, error: "unsupported_device_kind" };
      }

      let commandId: string;
      let seq: number | null = null;
      if (typeof givenCommandId === "string") {
        commandId = givenCommandId;
      } else {
        const sent = await sendDeviceCommand(ctx.env, tenantId, deviceId, { action: "test_record" });
        if ("error" in sent) {
          return sent.error === "recorder_error"
            ? { device_id: deviceId, error: sent.error, status: sent.status }
            : { device_id: deviceId, error: sent.error };
        }
        commandId = sent.id;
        const answer = await waitTestRecordAnswer(ctx.env, tenantId, commandId);
        if ("error" in answer) return { device_id: deviceId, command_id: commandId, ...answer };
        seq = answer.seq;
      }

      // 機体は積んだ記録を次の周回で送る。開発の軸の試験記録から command_id で 1 件を選ぶ
      const attempts = Math.floor(TEST_RECORD_TIMEOUT_MS / TEST_RECORD_POLL_INTERVAL_MS);
      for (let i = 0; i < attempts; i++) {
        const found = await findTestRecord(ctx.env, tenantId, commandId);
        if (found === "backend_error") {
          return { device_id: deviceId, command_id: commandId, seq, error: "backend_error" };
        }
        if (found) {
          return { device_id: deviceId, command_id: commandId, seq: found.seq, record: found, pending: false };
        }
        await new Promise((resolve) => setTimeout(resolve, TEST_RECORD_POLL_INTERVAL_MS));
      }
      return { device_id: deviceId, command_id: commandId, seq, record: null, pending: true };
    },
  },
  {
    name: "vein_auth_shots",
    description:
      "Read the finger-vein authentication log of your tenant (verification-only tenants listed in the " +
      "auth-log allowlist): the latest captures' state and each one's latest judgment, newest first. " +
      "Read-only. The capture itself (biometric data) is never returned. Optional `limit` (1-200, " +
      "default 20). Returns the vein worker's JSON as is; errors are returned as `{error, status, body}` " +
      "(`developer_only` is a 403 from the vein worker). Same allowlist gate as issue_dev_token; only " +
      "the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 200, description: "Rows to return (default 20)" },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const limit = args["limit"] === undefined ? 20 : args["limit"];
      if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 200) {
        throw new DevLoginError(400, "limit must be an integer between 1 and 200");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      return forwardVeinAuthLog(ctx.env, resolved.user.tenant_id, "GET", `?limit=${limit}`);
    },
  },
  {
    name: "vein_auth_rejudge",
    description:
      "Re-judge the stored finger-vein authentication captures of your tenant with the current " +
      "judgment logic (chara_verify) and add the new judgments. This WRITES: each call appends " +
      "judgment rows (captures themselves are not changed or returned). Optional `since` (ISO 8601) " +
      "limits it to captures taken at or after that time. Returns the vein worker's JSON as is: " +
      "`{judged, logic_version, more?, next_since?}` (when `more` is true call again with " +
      "`since = next_since`). Errors are returned as `{error, status, body}`. Same allowlist gate as " +
      "issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        since: { type: "string", description: "ISO 8601 timestamp; only captures at or after it" },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const since = args["since"];
      if (since !== undefined && (typeof since !== "string" || !since || Number.isNaN(Date.parse(since)))) {
        throw new DevLoginError(400, "since must be an ISO 8601 timestamp");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      return forwardVeinAuthLog(
        ctx.env,
        resolved.user.tenant_id,
        "POST",
        "",
        JSON.stringify(since === undefined ? {} : { since }),
      );
    },
  },
  {
    name: "vein_approval_check",
    description:
      "Re-check the per-device finger-vein records of your tenant that were AUTO-APPROVED, against the " +
      "current strict pass line. Read-only; nothing is written and no record (biometric data) is " +
      "returned, only counts, IDs and timestamps. Optional `since` (ISO 8601, default: the last 24 " +
      "hours) limits it to records auto-approved at or after that time. Returns the vein worker's JSON " +
      "as is: `{since, min_matches, logic_version, records: [{employee_id, device_id, approved_at, " +
      "compared, verified: {matched, entries}, passes: {matched, entries}, auto_approve_now, others: " +
      "[{employee_id, matched}], error?}], more?, next_since?}`. `verified` is the count by the line " +
      "auto-approval uses today, `passes` by the strict line, `auto_approve_now` whether the strict " +
      "count still reaches `min_matches`, `others` the other people whose approved records the same " +
      "record passes against. When `more` is true call again with `since = next_since`. Errors are " +
      "returned as `{error, status, body}`. Same allowlist gate as issue_dev_token; only the caller's " +
      "own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        since: {
          type: "string",
          description: "ISO 8601 timestamp; only records auto-approved at or after it (default: 24 hours ago)",
        },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const since = args["since"];
      if (since !== undefined && (typeof since !== "string" || !since || Number.isNaN(Date.parse(since)))) {
        throw new DevLoginError(400, "since must be an ISO 8601 timestamp");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      // vein は RFC 3339 だけを読むので、Date が読めた表記を揃えてから渡す
      const search = since === undefined ? "" : `?since=${encodeURIComponent(new Date(since).toISOString())}`;
      return forwardVeinAuthLog(ctx.env, resolved.user.tenant_id, "GET", search, undefined, VEIN_APPROVAL_CHECK_PATH);
    },
  },
  {
    name: "vein_daily_report",
    description:
      "Build the finger-vein daily report mail of your tenant (the one alc-vein-worker sends every " +
      "morning at 7:00) for the previous day (Japan time) or for `day` (YYYY-MM-DD, before today), " +
      "and return its subject and body. Read-only by default: nothing is sent. Only when `send` is " +
      "true it WRITES: it actually SENDS the mail, with \"[テスト] \" prefixed to the subject, to " +
      "every recipient of the daily report. Unlike vein_approval_check (counts and IDs only), the " +
      "body contains the names of the employees matched by verification. Returns the vein worker's " +
      "JSON as is: `{day, subject, body, recipients}` without `send`, `{day, sent, failed}` with " +
      "`send: true`. Errors are returned as `{error, status, body}` (`developer_only` 403, `bad_day` " +
      "400, `no_recipients` 409, `mail_unavailable` 503). Same allowlist gate as issue_dev_token; " +
      "only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        day: {
          type: "string",
          pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          description: "YYYY-MM-DD (before today); default: the previous day in Japan time",
        },
        send: {
          type: "boolean",
          description: "true actually sends the mail (subject prefixed with [テスト]) to all recipients (default false)",
        },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const day = args["day"];
      if (day !== undefined && (typeof day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(day))) {
        throw new DevLoginError(400, "day must be YYYY-MM-DD");
      }
      const send = args["send"] === undefined ? false : args["send"];
      if (typeof send !== "boolean") throw new DevLoginError(400, "send must be a boolean");
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const tenantId = resolved.user.tenant_id;
      if (send) {
        const body = JSON.stringify(day === undefined ? {} : { day });
        return forwardVeinAuthLog(ctx.env, tenantId, "POST", "", body, VEIN_DAILY_REPORT_SEND_PATH);
      }
      const search = day === undefined ? "" : `?day=${day}`;
      return forwardVeinAuthLog(ctx.env, tenantId, "GET", search, undefined, VEIN_DAILY_REPORT_PATH);
    },
  },
  {
    name: "tenko_seat_manager_changes",
    description:
      "Read-only. List the handovers of the operation manager (運行管理者) registered at the IT点呼 seats " +
      "of your tenant: when, at which seat (device) and offices, from whom to whom. Calls alc-tenko-worker " +
      "GET /api/tenko/seat-manager-changes as the caller (admin only) and returns its JSON as is: " +
      "`{changes: [{id, device_id, offices: [{id, name}], employee: {id, name, code}, previous_employee " +
      "(null on the first registration of a seat), method ('code' | 'card' | 'vein'), dev, created_at}]}`, " +
      "newest first. Optional filters: `office_id` (UUID; seats that belong to that office), `device_id`, " +
      "`from` / `to` (RFC 3339; from inclusive, to exclusive), `limit` (1-1000, default 200). Errors are " +
      "returned as `{error, status, body}`; a caller who is not a tenant admin gets `{error: 'forbidden'}`. " +
      "Nothing is written. Same allowlist gate as issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        office_id: { type: "string", description: "Office UUID (tenko_offices)" },
        device_id: { type: "string", description: "Seat device id (^[A-Za-z0-9:_-]{1,64}$)" },
        from: { type: "string", description: "RFC 3339 timestamp (inclusive)" },
        to: { type: "string", description: "RFC 3339 timestamp (exclusive)" },
        limit: { type: "integer", minimum: 1, maximum: 1000, description: "Max rows (default 200)" },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const q = new URLSearchParams();
      const officeId = args["office_id"];
      if (officeId !== undefined) {
        if (typeof officeId !== "string" || !CAMERA_ID_RE.test(officeId)) {
          throw new DevLoginError(400, "office_id must be a UUID");
        }
        q.set("office_id", officeId);
      }
      const deviceId = args["device_id"];
      if (deviceId !== undefined) {
        if (typeof deviceId !== "string" || !SEAT_DEVICE_ID_RE.test(deviceId)) {
          throw new DevLoginError(400, "device_id must match ^[A-Za-z0-9:_-]{1,64}$");
        }
        q.set("device_id", deviceId);
      }
      for (const name of ["from", "to"] as const) {
        const v = args[name];
        if (v === undefined) continue;
        if (typeof v !== "string" || !RFC3339_RE.test(v) || Number.isNaN(Date.parse(v))) {
          throw new DevLoginError(400, `${name} must be an RFC 3339 timestamp`);
        }
        q.set(name, v);
      }
      const limit = args["limit"];
      if (limit !== undefined) {
        if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 1000) {
          throw new DevLoginError(400, "limit must be an integer 1-1000");
        }
        q.set("limit", String(limit));
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      // 転送先 (alc-tenko-worker) は X-User-Role: admin だけに一覧を返す。本人が admin のときだけ名乗る
      if (resolved.user.role !== "admin") return { error: "forbidden" };
      const search = q.toString() === "" ? "" : `?${q.toString()}`;
      const r = await alcAdminRequest(ctx.env, resolved.user, TENKO_SEAT_MANAGER_CHANGES_PATH, search);
      return r.ok ? r.json : r.error;
    },
  },
  {
    name: "equipment_failures_list",
    description:
      "Read-only. List the equipment failure records (故障記録, the 故障記録 tab of the operation manager " +
      "screen) of your tenant, newest detection first. Calls alc-tenko-worker GET " +
      "/api/tenko/equipment-failures as the caller (admin only) and returns its JSON as is: " +
      "`{failures: [{id, failure_type, description, affected_device, detected_at, detected_by, resolved_at " +
      "(null while unresolved), resolution_notes, session_id, created_at, updated_at, ...}], total, page, " +
      "per_page}`. Optional filters: `failure_type`, `resolved`, `session_id`, `date_from` / `date_to` " +
      "(RFC 3339, on detected_at, both inclusive), `page` (default 1), `per_page` (1-100, default 50). " +
      "Errors are returned as `{error, status, body}`; a caller who is not a tenant admin gets " +
      "`{error: 'forbidden'}`. Same allowlist gate as issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        failure_type: { type: "string", enum: EQUIPMENT_FAILURE_TYPES },
        resolved: { type: "boolean", description: "true = resolved only, false = unresolved only" },
        session_id: { type: "string", description: "Tenko session UUID" },
        date_from: { type: "string", description: "RFC 3339 timestamp (inclusive)" },
        date_to: { type: "string", description: "RFC 3339 timestamp (inclusive)" },
        page: { type: "integer", minimum: 1 },
        per_page: { type: "integer", minimum: 1, maximum: 100 },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.read",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const filter = equipmentFailureArgs(args, {
        failure_type: "type",
        resolved: "bool",
        session_id: "uuid",
        date_from: "time",
        date_to: "time",
        page: "page",
        per_page: "perPage",
      });
      const q = new URLSearchParams(Object.entries(filter).map(([k, v]) => [k, String(v)])).toString();
      return callEquipmentFailures(ctx, EQUIPMENT_FAILURES_PATH, q === "" ? "" : `?${q}`);
    },
  },
  {
    name: "equipment_failure_create",
    description:
      "Record one equipment failure (故障記録) in your tenant. Calls alc-tenko-worker POST " +
      "/api/tenko/equipment-failures as the caller (admin only) and returns the created row as is (its `id` " +
      "is what equipment_failure_resolve takes). SIDE EFFECTS: every call really sends a notification to the " +
      "mail group 機器故障 and to the tenant's webhooks, and the record CANNOT be deleted — check " +
      "equipment_failures_list for a duplicate first, and do not retry blindly after an error. " +
      "`failure_type` and `description` are required; use `manual_report` when no other type fits. " +
      "`detected_at` is when the failure happened and may be in the past (default: now). The record starts " +
      "unresolved; add the resolution with equipment_failure_resolve, whose resolution time is the time of " +
      "that call and cannot be set (write the actual recovery time in the notes). Errors are returned as " +
      "`{error, status, body}`; a caller who is not a tenant admin gets `{error: 'forbidden'}`. Same " +
      "allowlist gate as issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        failure_type: { type: "string", enum: EQUIPMENT_FAILURE_TYPES },
        description: { type: "string", minLength: 1, description: "What happened, the impact and the cause if known" },
        affected_device: { type: "string", minLength: 1, description: "Device name, free text (e.g. 指静脈の機械 (Vein Station))" },
        detected_at: { type: "string", description: "RFC 3339 timestamp, may be in the past (default: now)" },
        detected_by: { type: "string", minLength: 1, description: "Who or what found it, free text" },
        session_id: { type: "string", description: "Tenko session UUID the failure belongs to, if any" },
      },
      required: ["failure_type", "description"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const json = equipmentFailureArgs(
        args,
        {
          failure_type: "type",
          description: "text",
          affected_device: "text",
          detected_at: "time",
          detected_by: "text",
          session_id: "uuid",
        },
        ["failure_type", "description"],
      );
      return callEquipmentFailures(ctx, EQUIPMENT_FAILURES_PATH, "", { method: "POST", json, okStatus: 201 });
    },
  },
  {
    name: "equipment_failure_resolve",
    description:
      "Mark one equipment failure record (故障記録) of your tenant as resolved. Calls alc-tenko-worker PUT " +
      "/api/tenko/equipment-failures/{id} as the caller (admin only) and returns the updated row as is. " +
      "The resolution time is always the time of this call; it cannot be set, so write the actual recovery " +
      "time in `resolution_notes`. Calling it again on a resolved record overwrites both the resolution time " +
      "and the notes (omitted notes become null; the previous row stays in the history), and a record cannot " +
      "be reopened. Errors are returned as `{error, status, body}` (404 when there is no such record); a " +
      "caller who is not a tenant admin gets `{error: 'forbidden'}`. Same allowlist gate as issue_dev_token; " +
      "only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Failure record UUID (from equipment_failures_list)" },
        resolution_notes: { type: "string", minLength: 1, description: "How it was resolved, and when it actually recovered" },
      },
      required: ["id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const { id, ...json } = equipmentFailureArgs(args, { id: "uuid", resolution_notes: "text" }, ["id"]);
      return callEquipmentFailures(ctx, `${EQUIPMENT_FAILURES_PATH}/${id}`, "", { method: "PUT", json, okStatus: 200 });
    },
  },
  {
    name: "vein_auth_log",
    description:
      "Read-only timecard of finger-vein authentications in your tenant: who authenticated, at what time, " +
      "on which device, for one day in Japan time (default: today; any day up to today), oldest first. " +
      "Optional `device_id` limits it to one device (`alarm:<16hex>`; `alarm-<hex>` is accepted). " +
      "Calls alc-vein-worker GET /vein/auth-log and returns its JSON as is: " +
      "`{day, device_id, entries: [{at, device_id, device_name, employee_id, employee_name, module_result}], more}` " +
      "(`at` is UTC; `employee_name` is null when the employee is no longer on the roster; `more: true` " +
      "when the day has more than 1000 entries). No biometric data and no judgment details are returned. " +
      "Errors are returned as `{error, status, body}` (`bad_day` / `bad_device_id` 400). Same allowlist " +
      "gate as issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        day: {
          type: "string",
          pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          description: "YYYY-MM-DD in Japan time, up to today; default: today",
        },
        device_id: { type: "string", description: "Device id to limit to; omit for every device" },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const day = args["day"];
      if (day !== undefined && (typeof day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(day))) {
        throw new DevLoginError(400, "day must be YYYY-MM-DD");
      }
      const deviceId = args["device_id"];
      if (deviceId !== undefined && (typeof deviceId !== "string" || !/^[A-Za-z0-9:_-]{1,64}$/.test(deviceId))) {
        throw new DevLoginError(400, "device_id must be 1-64 characters of [A-Za-z0-9:_-]");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const query = new URLSearchParams();
      if (day !== undefined) query.set("day", day);
      if (deviceId !== undefined) query.set("device_id", deviceId);
      const qs = query.toString();
      const search = qs === "" ? "" : `?${qs}`;
      return forwardVeinAuthLog(ctx.env, resolved.user.tenant_id, "GET", search, undefined, VEIN_AUTH_LOG_PATH);
    },
  },
  {
    name: "vein_diagnosis_reports",
    description:
      "Read-only. Finger-vein diagnosis results that a device sent with the diagnosis screen's 'send result' " +
      "button (last 24 hours, newest first): each attempt's score, the comparison against each entry of the " +
      "person's record, the top 10 candidates, and the raw CAPLOG / MATCHLOG lines. Use it to suggest whether " +
      "the finger is not inserted deep enough or is too thick and another finger should be enrolled. " +
      "Optional `employee_id` (UUID) limits it to one person; optional `limit` (1-50). Calls alc-vein-worker " +
      "GET /vein/diagnosis-reports and returns its JSON as is. The captures (biometric data) are never returned. " +
      "Errors are returned as `{error, status, body}`. Same allowlist gate as issue_dev_token; only the " +
      "caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        employee_id: { type: "string", description: "Employee UUID; omit for every person" },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Reports to return (vein worker's default when omitted)" },
      },
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const employeeId = args["employee_id"];
      if (employeeId !== undefined && (typeof employeeId !== "string" || !CAMERA_ID_RE.test(employeeId))) {
        throw new DevLoginError(400, "employee_id must be a UUID");
      }
      const limit = args["limit"];
      if (limit !== undefined && (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50)) {
        throw new DevLoginError(400, "limit must be an integer between 1 and 50");
      }
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      const query = new URLSearchParams();
      if (employeeId !== undefined) query.set("employee_id", employeeId);
      if (limit !== undefined) query.set("limit", String(limit));
      const qs = query.toString();
      const search = qs === "" ? "" : `?${qs}`;
      return forwardVeinAuthLog(ctx.env, resolved.user.tenant_id, "GET", search, undefined, VEIN_DIAGNOSIS_REPORTS_PATH);
    },
  },
  {
    name: "vein_record_entries",
    description:
      "Read-only. Split a person's finger-vein record on a device into its entries (up to 6 captures) " +
      "and show, per entry, the score against the other entries of the same record (`self`: scores[3] " +
      "and `pass`) and, when `partner_id` is given, against that person (`partner`, `suggested`). " +
      "Calls alc-vein-worker GET /vein/record-trims/candidates. Without `employee_id` it walks every " +
      "approved record of your tenant one person at a time and returns " +
      "`{device_id, people: [{employee_id, record_kind, active_trim, marks}]}` where `marks` has one " +
      "symbol per entry, the same as the admin record check screen: ○ = self matches the other entries by " +
      "the device's own rule (`self.verified`; `self.pass` only when an older vein worker omits `verified`), " +
      "× = it does not but has scores, − = self scores are all 0 or self is null. The strict line " +
      "(`self.pass`, the daily report's line) is not used for these marks only; it is still returned as is " +
      "(`self.pass`, `partner`, `suggested`). A person whose lookup failed comes back as `{employee_id, error, status?, body?}`. " +
      "With `employee_id` it returns the vein worker's JSON as is. `device_id` is required " +
      "(`alarm:<16hex>`; `alarm-<hex>` as used by kiosk_command is accepted). Optional `partner_id` " +
      "(older vein workers answer 400 when it is missing: that error is returned as is) and `pick` " +
      "('own' only). Errors are returned as `{error, status, body}`; a caller who is not a tenant " +
      "admin gets `{error: 'forbidden'}`. Nothing is written and no biometric data is returned. " +
      "Same allowlist gate as issue_dev_token; only the caller's own tenant is reachable.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", description: "Device id, `alarm:<16hex>` (`alarm-<16hex>` is accepted)" },
        employee_id: { type: "string", description: "Employee UUID; omit to list every approved record" },
        partner_id: { type: "string", description: "Employee UUID to compare each entry against" },
        pick: { type: "string", enum: ["own"], description: "Only 'own' (the device's own-pick record)" },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const rawDevice = asString(args["device_id"]);
      const deviceId = rawDevice === null ? null : rawDevice.replace(/^alarm-/, "alarm:");
      if (!deviceId || !VEIN_DEVICE_ID_RE.test(deviceId)) {
        throw new DevLoginError(400, "device_id must be alarm:<16 hex>");
      }
      const employeeId = args["employee_id"];
      const partnerId = args["partner_id"];
      for (const [name, v] of [["employee_id", employeeId], ["partner_id", partnerId]] as const) {
        if (v !== undefined && (typeof v !== "string" || !CAMERA_ID_RE.test(v))) {
          throw new DevLoginError(400, `${name} must be a UUID`);
        }
      }
      const pick = args["pick"];
      if (pick !== undefined && pick !== "own") throw new DevLoginError(400, "pick must be 'own'");

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      // 転送先 (alc-vein-worker) は X-User-Role: admin だけを管理者として受ける。本人が admin のときだけ名乗る
      if (resolved.user.role !== "admin") return { error: "forbidden" };
      const user = resolved.user;

      const candidates = (employee: string): Promise<AlcAdminResult> => {
        const q = new URLSearchParams({ employee_id: employee, device_id: deviceId });
        if (typeof partnerId === "string") q.set("partner_id", partnerId);
        if (pick === "own") q.set("pick", "own");
        return alcAdminRequest(ctx.env, user, VEIN_RECORD_TRIM_CANDIDATES_PATH, `?${q.toString()}`);
      };

      if (typeof employeeId === "string") {
        const r = await candidates(employeeId);
        return r.ok ? r.json : r.error;
      }
      const approved = await alcAdminRequest(ctx.env, user, VEIN_TEMPLATES_APPROVED_PATH, "");
      if (!approved.ok) return approved.error;
      const ids = (Array.isArray(approved.json) ? approved.json : [])
        .map((x) => (isObject(x) ? x["employee_id"] : undefined))
        .filter((x): x is string => typeof x === "string");
      const people: unknown[] = [];
      // 人数分の呼び出しになるので逐次 (vein の照合は重い)。失敗した人は理由を載せて続ける
      for (const id of ids) {
        const r = await candidates(id);
        if (!r.ok) {
          people.push({ employee_id: id, ...r.error });
          continue;
        }
        const j = isObject(r.json) ? r.json : {};
        const entries = Array.isArray(j["templates"]) ? j["templates"] : [];
        people.push({
          employee_id: id,
          record_kind: j["record_kind"] ?? null,
          active_trim: j["active_trim"] ?? null,
          marks: entries.map(entryMark).join(""),
        });
      }
      return { device_id: deviceId, people };
    },
  },
  {
    name: "run_cam_clips_auto",
    description:
      "Run the automatic clipping of one site camera of your tenant now (the same job as the hourly " +
      "cron of alc-cam-sd-ingest and the 今すぐ切り出す button of the recording tab): every event of " +
      "the devices tied to the camera that has no clip yet gets its ±10s clip cut from the camera's " +
      "SD recording. Use after create_test_record to check the clip path without waiting for the " +
      "next cron. Waits for the ingest answer (it pulls from the SD, so it can take up to ~2 minutes). " +
      "Returns `{camera_id, status, result}`: `result` is the ingest answer as is (`cameras[0]` " +
      "carries the counts). Errors are returned as `{camera_id, error}`: `not_configured` (no " +
      "ALC_CAM_CLIPS binding — staging), `forbidden` (your user is not a tenant admin), " +
      "`backend_error` (with `status` and `body`). Same allowlist gate as issue_dev_token; only " +
      "cameras of the caller's own tenant are reachable (ingest scopes by X-Tenant-ID).",
    inputSchema: {
      type: "object",
      properties: {
        camera_id: {
          type: "string",
          description: "Camera ID (UUID) as shown in the recording tab (/api/cam-clips/cameras)",
        },
      },
      required: ["camera_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const cameraId = asString(args["camera_id"]);
      if (!cameraId || !CAMERA_ID_RE.test(cameraId)) {
        throw new DevLoginError(400, "camera_id must be a UUID");
      }
      const fetcher = ctx.env.ALC_CAM_CLIPS;
      if (!fetcher) return { camera_id: cameraId, error: "not_configured" };

      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      // ingest は X-User-Role: admin だけを管理者として受ける。画面用の proxy と同じく、本人が admin のときだけ名乗る
      if (resolved.user.role !== "admin") return { camera_id: cameraId, error: "forbidden" };

      const res = await fetcher.fetch("https://alc-cam-sd-ingest/api/cam-clips/auto-run", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Tenant-ID": resolved.user.tenant_id,
          "X-User-Role": "admin",
        },
        body: JSON.stringify({ camera_id: cameraId }),
      });
      const text = await res.text();
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
      if (!res.ok || body === null) {
        return { camera_id: cameraId, error: "backend_error", status: res.status, body: text.slice(0, 500) };
      }
      return { camera_id: cameraId, status: res.status, result: body };
    },
  },
  {
    name: "filing_archive_upload_url",
    description:
      "Issue a one-time upload URL to save a submitted e-Gov tenko filing copy (the zip e-Gov names " +
      "`{arrive_id}.zip`) for your tenant, keyed by its arrive number (the same as the 控えとして保存 " +
      "button of the 点呼の届出 tab; the same arrive number is overwritten). The zip is too large for a " +
      "tool argument, so send it with `curl -T <zip> <upload_url>` (PUT) within 10 minutes; the URL works " +
      "once and returns the backend answer `{id, name, size, saved_at, saved_by, meta}`. Errors are " +
      "returned as `{arrive_id, error: \"forbidden\"}` when your user is not a tenant admin. " +
      "Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        arrive_id: { type: "string", description: "e-Gov arrive number (16-18 chars, e.g. 20261112132630208e)" },
        name: { type: "string", description: "File name to keep (default `{arrive_id}.zip`)" },
      },
      required: ["arrive_id"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const arriveId = asString(args["arrive_id"]);
      if (!arriveId || !ARRIVE_ID_RE.test(arriveId)) {
        throw new DevLoginError(400, "arrive_id must be an e-Gov arrive number");
      }
      const name = asString(args["name"]) ?? `${arriveId}.zip`;
      if (!name.trim() || name.length > 200) throw new DevLoginError(400, "name must be 1-200 characters");
      // 許可リストの判定が MCP_OAUTH_KV を読むので、ここを通れば KV は在る
      const resolved = await resolveTenantId(ctx.env, ctx.payload);
      if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
      // 控えの口は admin だけ。画面用の proxy と同じく、本人が admin のときだけ名乗る
      if (resolved.user.role !== "admin") return { arrive_id: arriveId, error: "forbidden" };
      const uploadUrl = await issueFilingUpload(ctx.env, {
        tenant_id: resolved.user.tenant_id,
        user_id: resolved.user.id,
        email: resolved.user.email,
        arrive_id: arriveId,
        name,
      });
      return { arrive_id: arriveId, upload_url: uploadUrl, method: "PUT", expires_in: FILING_UPLOAD_TTL_SEC };
    },
  },
  {
    name: "dtako_restore",
    description:
      "Restore one day of archived vehicle location logs (dtakologs) of a tenant from R2 back into the DB " +
      "(the `dtako-restore` of the old rust-alc-api archive Job; the daily cron of alc-dtako-worker moves " +
      "rows older than 7 days to R2 and deletes them). Rows are upserted, so running it twice is harmless. " +
      "Only rows whose tenant_id is the given tenant are written (the whole day is refused otherwise). " +
      "Returns `{tenant_id, date, restored}` (the number of rows). Errors are returned as " +
      "`{tenant_id, date, error}`: `not_configured` (no ALC_DTAKO binding), `backend_error` (with `status` " +
      "and `body`; 404 = no archive for that day, 422 = the archive is unreadable or holds another tenant's rows). " +
      "Same allowlist gate as issue_dev_token.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string", description: "Tenant ID (UUID) whose archive to restore" },
        date: { type: "string", description: "Day to restore (YYYY-MM-DD, UTC date of data_date_time)" },
      },
      required: ["tenant_id", "date"],
      additionalProperties: false,
    },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (args, ctx) => {
      const tenantId = asString(args["tenant_id"]);
      if (!tenantId || !CAMERA_ID_RE.test(tenantId)) {
        throw new DevLoginError(400, "tenant_id must be a UUID");
      }
      const date = asString(args["date"]);
      if (!date || !ARCHIVE_DATE_RE.test(date)) throw new DevLoginError(400, "date must be YYYY-MM-DD");
      // 会社をまたぐ書き戻し (rust の CLI と同じく、会社は引数)。許可リストの判定だけを通す
      const allowed = await checkDevLoginAllowlist(ctx.env, ctx.payload);
      if (allowed.kind === "error") throw new DevLoginError(allowed.status, allowed.error);
      const fetcher = ctx.env.ALC_DTAKO;
      if (!fetcher) return { tenant_id: tenantId, date, error: "not_configured" };

      const res = await fetcher.fetch(DTAKO_RESTORE_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tenant-ID": tenantId },
        body: JSON.stringify({ date }),
      });
      const text = await res.text();
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
      const restored = (body as { restored?: unknown } | null)?.restored;
      if (!res.ok || typeof restored !== "number") {
        return { tenant_id: tenantId, date, error: "backend_error", status: res.status, body: text.slice(0, 500) };
      }
      return { tenant_id: tenantId, date, restored };
    },
  },
  {
    name: "verify_rls",
    description:
      "本番 DB で、テナントごとの行の出し分け (RLS) の不変条件・backend の実行用ロールの属性・" +
      "いま繋いでいるロール・migration の適用履歴・履歴との食い違いを、backend に固定された検査で" +
      "確かめ、分割 worker (vein) の DB 接続のロールと合わせて返す。" +
      "読み取りだけ・引数なし (SQL も表名も受け取らない)。行のデータは返さない。" +
      "返す値: `{ok, verdicts: {invariants, runtime_role, migrations, drift, vein}, drift, " +
      "workers: {vein: {bound, current_user, is_runtime_role}}, migrations: {applied, max_version, " +
      "binary_count, binary_max_version, matches_binary}, runtime_role: {current_user, " +
      "is_runtime_role, rolsuper, rolbypassrls, rolinherit, member_of_table_owner}, " +
      "connections: [{usename, count}], owner_role_connected, invariants: {violation_count, " +
      "checks: [{check_no, title, violations}], violations: [{check_no, object, detail}]}, state}`。" +
      "`ok` は `verdicts` の全部が合格のときだけ true。" +
      "`ok` が false のときは `verdicts` でどれが原因かを読む: " +
      "`invariants` = 不変条件の違反が 0 件、`runtime_role` = backend が実行用ロールで繋いでいる、" +
      "`migrations` = 適用履歴が backend の想定と一致 (`matches_binary`)、" +
      "`drift` = 本番の実物が migration の履歴どおり、`vein` = vein が実行用ロールで繋いでいる。" +
      "`verdicts` の値が null の項目は、その backend・その環境では判定していない " +
      "(内訳を返さない古い backend・vein が bind されていない環境) — null は `ok` を false にしない " +
      "(古い backend では backend 自身の合否を使う)。" +
      "`drift` は食い違った表・関数・view を期待 (履歴を 0 から当てた状態) と実物で並べたもの。" +
      "null なら比べられなかった (古い backend、または状態を取れなかった)。" +
      "`workers.vein` は vein の DB 接続: `bound` は vein がこの環境に bind されているか、" +
      "`current_user` は繋いでいるロール名、`is_runtime_role` は実行用ロールか。" +
      "`bound: true` なのに 2 つが null なら vein に聞けなかった (`verdicts.vein` は false)。" +
      "vein は backend と別の接続を持ち、所有者ロールで繋いでいると RLS が掛からない。" +
      "`invariants.checks` は検査ごとの題と違反の件数で、違反が無くても毎回返る (何を確かめたかの一覧)。" +
      "`state` は観測したカタログの値 (表の組・policy の式・view・SECURITY DEFINER の関数・sequence)。" +
      "表は状態が同じものを組にまとめてあり、式が違う表・FORCE だけ違う表は別の組に出る。" +
      "`state` が null なら状態を取れなかった。" +
      "`owner_role_connected` は注意の表示で `ok` には入らない (migration の job の実行中は " +
      "true になりうる)。migration の直後は、新しい backend への切り替えが終わるまで " +
      "`matches_binary: false` (= `ok: false`) になる — `binary_max_version` が古ければ切り替え前。" +
      "staging の backend は実行用ロールで繋いでいないので、staging では `ok: false` が正しい結果。" +
      "backend から結果を取れないときは `rls_check_unavailable` (vein に聞けないだけなら結果は返る)。" +
      "issue_dev_token と同じ許可リストで絞る。",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    requiredScope: "mcp.write",
    requiresGithubToken: false,
    call: async (_args, ctx) => {
      // テナントをまたぐ値を返すので、許可リストの判定だけを通す。
      // resolveTenantId (利用者登録の POST を伴う) は通さない。
      const allowed = await checkDevLoginAllowlist(ctx.env, ctx.payload);
      if (allowed.kind === "error") throw new DevLoginError(allowed.status, allowed.error);
      const result = await fetchRlsCheck(ctx.env);
      if (!result) throw new DevLoginError(502, "rls_check_unavailable");
      // backend の結果が無ければ返すものが無いので、vein は backend の後にだけ聞く。
      // vein に聞けなくても backend の結果は返す (verdicts.vein が false になるだけ)。
      return buildVerifyRlsResult(result, await fetchVeinDbRole(ctx.env));
    },
  },
];

/**
 * `create_test_record` — 機体の `command_result` を待つ。`{ok:true, seq}` なら seq、
 * `{ok:false, error}` は機体の断り (`busy` 等)、`ok` の無い応答は旧ファーム (未知の action を `{}` で ack する)。
 */
async function waitTestRecordAnswer(
  env: Env,
  tenantId: string,
  commandId: string,
): Promise<{ seq: number } | { error: string; status?: number }> {
  const attempts = Math.floor(GET_LOG_TIMEOUT_MS / GET_LOG_POLL_INTERVAL_MS);
  for (let i = 0; i < attempts; i++) {
    await new Promise((resolve) => setTimeout(resolve, GET_LOG_POLL_INTERVAL_MS));
    const result = await getCommandResult(env, tenantId, commandId);
    if (result.kind === "error") {
      return result.error === "recorder_error"
        ? { error: result.error, status: result.status }
        : { error: result.error };
    }
    if (result.kind === "pending") continue;
    const payload = result.payload;
    if (!isObject(payload) || typeof payload["ok"] !== "boolean") {
      return { error: "unsupported_firmware" };
    }
    if (payload["ok"] !== true) {
      return { error: asString(payload["error"]) ?? "device_error" };
    }
    if (typeof payload["seq"] !== "number") return { error: "unsupported_firmware" };
    return { seq: payload["seq"] };
  }
  return { error: "timeout" };
}

/**
 * `create_test_record` — 開発の軸 (`X-Device-Dev: 1`) の試験記録 (kind `test`) から、payload の
 * `command_id` が一致する行を探す。本番の軸は読まない。無ければ null、backend が答えなければ `backend_error`。
 */
async function findTestRecord(
  env: Env,
  tenantId: string,
  commandId: string,
): Promise<Record<string, unknown> | null | "backend_error"> {
  const res = await forwardAlcTenantRequest(env, {
    tenantId,
    path: "/api/hub/measurements",
    method: "GET",
    search: `?kind=test&limit=${TEST_RECORD_LIST_LIMIT}`,
    deviceDev: true,
  });
  if (res.status !== 200) return "backend_error";
  let body: unknown;
  try {
    body = JSON.parse(res.body);
  } catch {
    return "backend_error";
  }
  const items = isObject(body) && Array.isArray(body["items"]) ? body["items"] : [];
  const row = items.find(
    (r): r is Record<string, unknown> =>
      isObject(r) && isObject(r["payload"]) && r["payload"]["command_id"] === commandId,
  );
  // この口が読むのは開発の軸だけ (is_dev は backend の応答に無いので、読み方から付ける)
  return row ? { ...row, is_dev: true } : null;
}

/** `vein_approval_check` が呼ぶ alc-vein-worker の口 (`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const VEIN_APPROVAL_CHECK_PATH = "/api/vein/devices/approval-check";
/** `vein_daily_report` が呼ぶ alc-vein-worker の口 (見る = GET、テストで送る = POST。Refs ippoan/alc-vein-worker#51)。 */
const VEIN_DAILY_REPORT_PATH = "/api/vein/daily-report";
const VEIN_DAILY_REPORT_SEND_PATH = "/api/vein/daily-report/send";
/** `vein_auth_log` が呼ぶ alc-vein-worker の口 (端末ごとの認証の一覧。`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const VEIN_AUTH_LOG_PATH = "/api/vein/auth-log";
/** `vein_diagnosis_reports` が呼ぶ alc-vein-worker の口 (診断の「結果を送信」の結果。`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const VEIN_DIAGNOSIS_REPORTS_PATH = "/api/vein/diagnosis-reports";

/**
 * `vein_auth_shots` / `vein_auth_rejudge` / `vein_approval_check` / `vein_daily_report` / `vein_auth_log` / `vein_diagnosis_reports` —alc-vein-worker の開発者だけの口 (`X-User-Developer: 1`)。
 * `path` を省くと認証ログの口 (GET = 一覧、POST = 判定し直し)。
 * 呼び手 (tool) が許可リストを通したテナントで転送し、vein の JSON をそのまま返す。
 */
async function forwardVeinAuthLog(
  env: Env,
  tenantId: string,
  method: "GET" | "POST",
  search: string,
  body?: string,
  path: string = method === "GET" ? "/api/vein/auth-shots" : "/api/vein/auth-shots/rejudge",
): Promise<unknown> {
  const res = await forwardAlcTenantRequest(env, {
    tenantId,
    path,
    method,
    search,
    body,
    contentType: body === undefined ? undefined : "application/json",
    userDeveloper: true,
  });
  let json: unknown;
  try {
    json = JSON.parse(res.body);
  } catch {
    json = undefined;
  }
  if (res.status !== 200 || json === undefined) {
    return { error: "backend_error", status: res.status, body: res.body.slice(0, 500) };
  }
  return json;
}

/** `vein_record_entries` が呼ぶ alc-vein-worker の口 (管理者の読み取り。`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const VEIN_RECORD_TRIM_CANDIDATES_PATH = "/api/vein/record-trims/candidates";
const VEIN_TEMPLATES_APPROVED_PATH = "/api/vein/templates/approved";
const VEIN_DEVICE_ID_RE = /^alarm:[0-9a-f]{16}$/;
/** `tenko_seat_manager_changes` が呼ぶ alc-tenko-worker の口 (`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const TENKO_SEAT_MANAGER_CHANGES_PATH = "/api/tenko/seat-manager-changes";
/** `equipment_failure*` が呼ぶ alc-tenko-worker の口 (`ALC_BINDING_ROUTES` の rpc の行と揃える)。 */
const EQUIPMENT_FAILURES_PATH = "/api/tenko/equipment-failures";
/** 席の端末 id (alc-migrations 207・247 の CHECK と同じ形) */
const SEAT_DEVICE_ID_RE = /^[A-Za-z0-9:_-]{1,64}$/;
/** RFC 3339 の日時 (秒の小数・Z か ±hh:mm) */
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** `equipment_failure*` の引数の検査。合わなければ 400 で投げる。 */
const EQUIPMENT_FAILURE_CHECKS = {
  type: {
    ok: (v) => (EQUIPMENT_FAILURE_TYPES as ReadonlyArray<unknown>).includes(v),
    message: `must be one of ${EQUIPMENT_FAILURE_TYPES.join(", ")}`,
  },
  uuid: { ok: (v) => typeof v === "string" && CAMERA_ID_RE.test(v), message: "must be a UUID" },
  time: {
    ok: (v) => typeof v === "string" && RFC3339_RE.test(v) && !Number.isNaN(Date.parse(v)),
    message: "must be an RFC 3339 timestamp",
  },
  text: { ok: (v) => typeof v === "string" && v.trim() !== "", message: "must be a non-empty string" },
  bool: { ok: (v) => typeof v === "boolean", message: "must be a boolean" },
  page: { ok: (v) => Number.isInteger(v) && (v as number) >= 1, message: "must be an integer >= 1" },
  perPage: {
    ok: (v) => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 100,
    message: "must be an integer 1-100",
  },
} satisfies Record<string, { ok: (v: unknown) => boolean; message: string }>;

/**
 * `spec` (引数名 → 検査) の引数を検査して取り出す。`required` 以外は省ける。
 * 知らない引数は拒否する (記録は消せないので、名前の打ち間違いを黙って捨てない)。
 */
function equipmentFailureArgs(
  args: Record<string, unknown>,
  spec: Record<string, keyof typeof EQUIPMENT_FAILURE_CHECKS>,
  required: ReadonlyArray<string> = [],
): Record<string, unknown> {
  const unknown = Object.keys(args).find((name) => !Object.hasOwn(spec, name));
  if (unknown !== undefined) throw new DevLoginError(400, `unknown argument: ${unknown}`);
  const out: Record<string, unknown> = {};
  for (const [name, kind] of Object.entries(spec)) {
    const v = args[name];
    if (v === undefined && !required.includes(name)) continue;
    const check = EQUIPMENT_FAILURE_CHECKS[kind];
    if (!check.ok(v)) throw new DevLoginError(400, `${name} ${check.message}`);
    out[name] = v;
  }
  return out;
}

/** 本人が許可リストに在り admin のときだけ、alc-tenko-worker の故障記録の口を呼ぶ。 */
async function callEquipmentFailures(
  ctx: ToolCallCtx,
  path: string,
  search: string,
  write?: Parameters<typeof alcAdminRequest>[4],
): Promise<unknown> {
  const resolved = await resolveTenantId(ctx.env, ctx.payload);
  if (resolved.kind === "error") throw new DevLoginError(resolved.status, resolved.error);
  if (resolved.user.role !== "admin") return { error: "forbidden" };
  const r = await alcAdminRequest(ctx.env, resolved.user, path, search, write);
  return r.ok ? r.json : r.error;
}

type AlcAdminResult =
  | { ok: true; json: unknown }
  | { ok: false; error: { error: string; status?: number; body?: string } };

/**
 * 管理者 (`X-User-Role: admin`) の口を呼ぶ (既定は GET で、成功は 200 だけ)。
 * 呼び手が許可リストと role を確かめてあること。書き込みは `write` に method・本文・成功の status を渡す。
 */
async function alcAdminRequest(
  env: Env,
  user: { id: string; tenant_id: string; email: string; role: string },
  path: string,
  search: string,
  write?: { method: "POST" | "PUT"; json: Record<string, unknown>; okStatus: number },
): Promise<AlcAdminResult> {
  const res = await forwardAlcTenantRequest(env, {
    tenantId: user.tenant_id,
    path,
    method: write?.method ?? "GET",
    search,
    body: write && JSON.stringify(write.json),
    contentType: write && "application/json",
    user: { id: user.id, email: user.email, role: user.role },
  });
  let json: unknown;
  try {
    json = JSON.parse(res.body);
  } catch {
    json = undefined;
  }
  if (res.status !== (write?.okStatus ?? 200) || json === undefined) {
    return { ok: false, error: { error: "backend_error", status: res.status, body: res.body.slice(0, 500) } };
  }
  return { ok: true, json };
}

/**
 * 本 1 つの記号 (管理画面の「記録の本の確認」= alc-app `vein-trim-view.ts` の selfMark と同じ):
 * ○ = 端末の照合と同じ規則 (`verified`) で同じ記録の他の本と合う / × = 合わないが点数あり /
 * − = 点数が全部 0 か self が null。`verified` が無い古い応答だけ `pass` を見る。
 * 厳しい線 (`pass` = 日報の線) は、この記号 (登録の本どうしの○×) にだけ使わない — 1 枚と 1 枚の比較では
 * 本人の正しい本も粗い比較で落ちるため。厳しい線の他の使いどころ (vein worker の応答の `pass` / `partner` /
 * `suggested`、認証ログの判定し直し・1:1 の救済・日報の見比べ・育てるときの本人との照合) は変えない。
 */
function entryMark(entry: unknown): string {
  const self = isObject(entry) ? entry["self"] : null;
  if (!isObject(self)) return "−";
  const scores = Array.isArray(self["scores"]) ? self["scores"] : [];
  if (!scores.some((x) => typeof x === "number" && x > 0)) return "−";
  const matched = typeof self["verified"] === "boolean" ? self["verified"] : self["pass"] === true;
  return matched ? "○" : "×";
}

const TOOL_BY_NAME: Record<string, ToolDef> = Object.fromEntries(
  TOOLS.map((t) => [t.name, t]),
);

/**
 * Authenticate the request: verify Bearer JWT only.
 * Returns `{kind:"ok"}` with the payload, or `{kind:"error"}` carrying an
 * HTTP `Response` to return immediately.
 *
 * github_token 解決 (dev-login 系ツールには不要) は `resolveGithubToken` に
 * 分離し、`dispatchToolsCall` が `tool.requiresGithubToken` の時だけ呼ぶ。
 */
type AuthGate =
  | { kind: "ok"; payload: McpJwtPayload }
  | { kind: "error"; response: Response };

async function authenticate(request: Request, env: Env): Promise<AuthGate> {
  // issue #438: Google IdP surface (`POST /mcp/google`) 経由の 401 は surface 専用
  // PRM に誘導する (discovery chain が Google 既定の authorize に繋がる)。
  const surface: "default" | "google" =
    new URL(request.url).pathname === MCP_GOOGLE_SURFACE_PATH ? "google" : "default";
  const jwtSecret = await resolveMcpJwtSecret(env.MCP_JWT_SECRET);
  if (!env.MCP_OAUTH_KV || !jwtSecret) {
    return {
      kind: "error",
      response: jsonResponse(
        { error: "server_error", error_description: "MCP OAuth Provider not configured" },
        503,
      ),
    };
  }
  const authz = request.headers.get("Authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(authz);
  if (!m || !m[1]) {
    return {
      kind: "error",
      response: unauthorized(env, { error: "unauthorized", error_description: "Bearer token required" }, surface),
    };
  }
  const relayOrigin = mcpRelayOrigin(env);
  // issue #438: Google IdP surface の PRM は resource `<auth origin>/mcp/google` を
  // advertise するため、client がそれを RFC 8707 で echo すると aud は auth origin
  // 配下の URL で焼かれる。relay origin と並んで auth origin も受理する
  // (native tools は auth-worker 自身 = 同一 RS なので audience 逸脱ではない)。
  const authOrigin = env.AUTH_WORKER_ORIGIN || "https://auth.ippoan.org";
  const payload = await verifyMcpJwt(m[1], jwtSecret, (aud) => {
    if (aud === MCP_AUD_LEGACY) return true;
    try {
      const origin = new URL(aud).origin;
      return origin === relayOrigin || origin === authOrigin;
    } catch { return false; }
  });
  if (!payload) {
    return {
      kind: "error",
      response: unauthorized(env, { error: "invalid_token", error_description: "JWT verification failed" }, surface),
    };
  }
  return { kind: "ok", payload };
}

type GithubTokenResolution =
  | { kind: "ok"; token: string }
  | { kind: "error"; code: number; message: string };

/**
 * `requiresGithubToken: true` なツール呼び出し専用の github_token 解決。
 * 旧 `authenticate()` が全メソッドに強制していたものを tool-call 単位に局所化
 * したもの (dev-login 系ツールは github_token を持たない Google IdP セッション
 * からも呼べる必要があるため)。
 */
async function resolveGithubToken(env: Env, sub: string): Promise<GithubTokenResolution> {
  const ssoKey = await resolveSecret(env.SSO_ENCRYPTION_KEY);
  if (!ssoKey) {
    return { kind: "error", code: -32603, message: "SSO_ENCRYPTION_KEY not configured" };
  }
  const encrypted = await env.MCP_OAUTH_KV!.get(`github_token:${sub}`);
  if (!encrypted) {
    return {
      kind: "error",
      code: -32001,
      message: "no_github_token: re-authorize via the MCP OAuth flow to refresh the GitHub token",
    };
  }
  try {
    const token = await decryptWithKey(encrypted, ssoKey);
    return { kind: "ok", token };
  } catch {
    return { kind: "error", code: -32603, message: "failed to decrypt stored GitHub token" };
  }
}

function dispatchInitialize(id: string | number | null): JsonRpcResponse {
  return rpcOk(id, {
    protocolVersion: MCP_PROTOCOL_VERSION,
    serverInfo: { name: MCP_SERVER_NAME, version: "1.0.0" },
    capabilities: {
      // issue #155: advertise tools/list_changed support so clients re-fetch
      // tools/list when the DO broadcasts notifications/tools/list_changed
      // (binary attach/detach, elevate completion, pair-claim 等)。
      tools: { listChanged: true },
    },
  });
}

function dispatchToolsList(id: string | number | null, payload: McpJwtPayload): JsonRpcResponse {
  // `requiresGithubToken` なツールは github_token (KV `github_token:<sub>`、
  // GitHub flow の callback でのみ保存される) が無いと呼んでも
  // `no_github_token` で必ず失敗する。Google flow セッション (`github_login` 無し
  // — 不変条件は McpJwtPayload 参照) には最初から出さない (Refs #438、Google IdP
  // surface `/mcp/google` 接続時に「一覧にあるのに呼べない」体験を防ぐ)。
  const hasGithubIdentity = typeof payload.github_login === "string";
  const visible = TOOLS.filter(
    (t) => scopeIncludes(payload.scope, t.requiredScope) && (hasGithubIdentity || !t.requiresGithubToken),
  );
  return rpcOk(id, {
    tools: visible.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
    })),
  });
}

async function dispatchToolsCall(
  id: string | number | null,
  params: unknown,
  env: Env,
  payload: McpJwtPayload,
): Promise<JsonRpcResponse> {
  if (!isObject(params)) {
    return rpcError(id, -32602, "params must be an object with `name` and `arguments`");
  }
  const tp = params as ToolCallParams;
  const name = asString(tp.name);
  if (!name) return rpcError(id, -32602, "tool name is required");
  const tool = TOOL_BY_NAME[name];
  if (!tool) return rpcError(id, -32601, `unknown tool: ${name}`);
  if (!scopeIncludes(payload.scope, tool.requiredScope)) {
    return rpcError(id, -32000, `insufficient scope: ${tool.requiredScope} required`);
  }
  let ghToken = "";
  if (tool.requiresGithubToken) {
    const resolved = await resolveGithubToken(env, payload.sub);
    if (resolved.kind === "error") return rpcError(id, resolved.code, resolved.message);
    ghToken = resolved.token;
  }
  const args = isObject(tp.arguments) ? tp.arguments : {};
  try {
    const result = await tool.call(args, { env, payload, ghToken });
    // MCP spec: `tools/call.result.content` is an array of content items.
    // For structured data we wrap as a single `text` content with stringified JSON.
    return rpcOk(id, {
      content: [
        { type: "text", text: JSON.stringify(result, null, 2) },
      ],
      isError: false,
    });
  } catch (e) {
    if (e instanceof GhError) {
      return rpcOk(id, {
        content: [{ type: "text", text: `GitHub error ${e.status}: ${e.message}` }],
        isError: true,
      });
    }
    if (e instanceof DevLoginError) {
      return rpcOk(id, {
        content: [{ type: "text", text: `dev-login error ${e.status}: ${e.message}` }],
        isError: true,
      });
    }
    if (e instanceof VerifyShotError) {
      return rpcOk(id, {
        content: [{ type: "text", text: `verify-shot error ${e.status}: ${e.message}` }],
        isError: true,
      });
    }
    return rpcError(id, -32603, e instanceof Error ? e.message : "internal error");
  }
}

async function dispatch(
  req: JsonRpcRequest,
  env: Env,
  payload: McpJwtPayload,
): Promise<JsonRpcResponse> {
  const id = req.id ?? null;
  switch (req.method) {
    case "initialize":
      return dispatchInitialize(id);
    case "ping":
      return rpcOk(id, {});
    case "tools/list":
      return dispatchToolsList(id, payload);
    case "tools/call":
      return await dispatchToolsCall(id, req.params, env, payload);
    default:
      return rpcError(id, -32601, `method not found: ${req.method}`);
  }
}

export async function handleMcpTools(request: Request, env: Env): Promise<Response> {
  const gate = await authenticate(request, env);
  if (gate.kind === "error") return gate.response;

  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return jsonResponse(rpcError(null, -32700, "parse error"));
  }
  // MCP spec allows JSON-RPC batches (array). Handle both.
  if (Array.isArray(raw)) {
    const responses: JsonRpcResponse[] = [];
    for (const item of raw) {
      const r = validateRpc(item);
      if (r.kind === "error") {
        responses.push(rpcError(null, -32600, r.message));
      } else {
        responses.push(await dispatch(r.request, env, gate.payload));
      }
    }
    return jsonResponse(responses);
  }
  const v = validateRpc(raw);
  if (v.kind === "error") {
    return jsonResponse(rpcError(null, -32600, v.message));
  }
  const resp = await dispatch(v.request, env, gate.payload);
  return jsonResponse(resp);
}

function validateRpc(
  v: unknown,
): { kind: "ok"; request: JsonRpcRequest } | { kind: "error"; message: string } {
  if (!isObject(v)) return { kind: "error", message: "request must be an object" };
  if (v["jsonrpc"] !== "2.0") return { kind: "error", message: 'jsonrpc must be "2.0"' };
  const method = asString(v["method"]);
  if (!method) return { kind: "error", message: "method is required" };
  const idRaw = v["id"];
  const id = typeof idRaw === "string" || typeof idRaw === "number" || idRaw === null
    ? idRaw
    : undefined;
  const req: JsonRpcRequest = { jsonrpc: "2.0", method };
  if (id !== undefined) req.id = id;
  if (v["params"] !== undefined) req.params = v["params"];
  return { kind: "ok", request: req };
}

/** Test-only export: surface the tool list for snapshot tests. */
export const __TEST__ = { TOOLS };
