/**
 * ci-dashboard から届く 2 種類の出来事 (MCP events の event type):
 *
 * - `github.workflow_run`: GitHub Actions の run が完了した (ci-dashboard の CIDashboardHub が
 *   webhook と取り直しで状態を持ち、完了に変わった瞬間に RPC `notifyWorkflowRun` で知らせる)
 * - `release.pending_flip`: Release Wave の切り替え待ちが増えた / 消えた (ci-dashboard の
 *   ReleaseWaveHub が一覧の差分を取り、RPC `notifyReleasePending` で知らせる)
 *
 * 記録に入れるのは識別子と状態だけ。commit メッセージや PR のタイトルのような
 * 外の人が書いた文は受け取らない (通知・記録・本文のどれにも入れない)。
 */
import type { LogRecord } from "./mcp-events";

export const WORKFLOW_RUN_EVENT = "github.workflow_run";
export const RELEASE_PENDING_EVENT = "release.pending_flip";

export const WORKFLOW_RUN_SOURCE = "github_actions";
export const RELEASE_PENDING_SOURCE = "release_wave";

/** `conclusion: "failed"` で通す conclusion。 */
const FAILED_CONCLUSIONS = new Set(["failure", "timed_out", "startup_failure"]);

const REPO_PATTERN = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
/** branch / workflow / tag / worker 名などの短い識別子。制御文字は入れない。 */
const SHORT_TEXT = /^[^\u0000-\u001f\u007f]{1,200}$/;
const CONCLUSION_PATTERN = /^[a-z_]{1,40}$/;

type Rec = Omit<LogRecord, "seq" | "has_body">;

function str(v: unknown, re: RegExp): string | null {
  return typeof v === "string" && re.test(v) ? v : null;
}

function httpsUrl(v: unknown): string | null {
  if (typeof v !== "string" || v.length > 500) return null;
  try {
    return new URL(v).protocol === "https:" ? v : null;
  } catch {
    return null;
  }
}

function posInt(v: unknown): number | null {
  return typeof v === "number" && Number.isInteger(v) && v > 0 ? v : null;
}

function isoTime(v: unknown, now: number): string {
  return typeof v === "string" && !Number.isNaN(Date.parse(v)) && v.length <= 40
    ? v
    : new Date(now).toISOString();
}

/** 記録の owner (KV `gh_org:<owner>` で宛先を引く)。 */
export function ownerOf(rec: Rec): string {
  return rec.scope.split("/")[0] as string;
}

// ────────────────────────────────────────────────────────────────────────────
// github.workflow_run
// ────────────────────────────────────────────────────────────────────────────

/**
 * ci-dashboard の RPC で届く run の知らせ。動き出したとき (`status: "in_progress"`、conclusion なし) と
 * 完了したとき (`status: "completed"` + conclusion) の 2 回。type は `workflow_run.in_progress` か
 * `workflow_run.<conclusion>`。
 */
export function recordFromWorkflowRun(n: unknown, now: number = Date.now()): Rec | null {
  if (typeof n !== "object" || n === null) return null;
  const v = n as Record<string, unknown>;
  const repo = str(v.repo, REPO_PATTERN);
  const runId = posInt(v.run_id);
  if (!repo || runId === null) return null;
  let phase: string | null = null;
  if (v.status === "in_progress") phase = "in_progress";
  else if (v.status === "completed") phase = str(v.conclusion, CONCLUSION_PATTERN);
  if (!phase) return null;
  const ref: Record<string, string | number> = { run_id: runId };
  const attempt = posInt(v.run_attempt);
  if (attempt !== null) ref.run_attempt = attempt;
  const url = httpsUrl(v.url);
  if (url) ref.url = url;
  for (const k of ["workflow", "branch", "event", "actor"] as const) {
    const s = str(v[k], SHORT_TEXT);
    if (s) ref[k] = s;
  }
  const sha = str(v.head_sha, /^[0-9a-f]{7,40}$/);
  if (sha) ref.head_sha = sha;
  const pr = posInt(v.pr);
  if (pr !== null) ref.pr = pr;
  return {
    ts: isoTime(v.at, now),
    source: WORKFLOW_RUN_SOURCE,
    type: `workflow_run.${phase}`,
    scope: repo,
    ref,
  };
}

export interface WorkflowRunFilter {
  event: typeof WORKFLOW_RUN_EVENT;
  repo?: string;
  branch?: string;
  workflow?: string;
  /** "any" (既定: 動き出しも完了も全部) / "completed" (完了だけ) / "failed" (失敗だけ)。 */
  conclusion: "any" | "completed" | "failed";
}

export function parseWorkflowRunFilter(a: Record<string, unknown>): WorkflowRunFilter | string {
  for (const k of Object.keys(a)) {
    if (!["repo", "branch", "workflow", "conclusion"].includes(k)) return `unknown argument: ${k}`;
  }
  const out: WorkflowRunFilter = { event: WORKFLOW_RUN_EVENT, conclusion: "any" };
  if (a.repo !== undefined) {
    const r = str(a.repo, REPO_PATTERN);
    if (!r) return "repo must be owner/repo";
    out.repo = r;
  }
  for (const k of ["branch", "workflow"] as const) {
    if (a[k] !== undefined) {
      const s = str(a[k], SHORT_TEXT);
      if (!s) return `invalid ${k}`;
      out[k] = s;
    }
  }
  if (a.conclusion !== undefined) {
    if (a.conclusion !== "any" && a.conclusion !== "completed" && a.conclusion !== "failed") {
      return "conclusion must be any, completed or failed";
    }
    out.conclusion = a.conclusion;
  }
  return out;
}

export function matchesWorkflowRun(r: LogRecord, f: WorkflowRunFilter): boolean {
  if (r.source !== WORKFLOW_RUN_SOURCE) return false;
  const phase = r.type.slice("workflow_run.".length);
  if (f.conclusion === "completed" && phase === "in_progress") return false;
  if (f.conclusion === "failed" && !FAILED_CONCLUSIONS.has(phase)) return false;
  if (f.repo !== undefined && r.scope !== f.repo) return false;
  if (f.branch !== undefined && r.ref.branch !== f.branch) return false;
  return f.workflow === undefined || r.ref.workflow === f.workflow;
}

// ────────────────────────────────────────────────────────────────────────────
// release.pending_flip
// ────────────────────────────────────────────────────────────────────────────

/** ci-dashboard の RPC で届く「切り替え待ちが増えた / 消えた」知らせ。 */
export function recordFromReleasePending(n: unknown, now: number = Date.now()): Rec | null {
  if (typeof n !== "object" || n === null) return null;
  const v = n as Record<string, unknown>;
  const repo = str(v.repo, REPO_PATTERN);
  if (!repo || (v.change !== "added" && v.change !== "cleared")) return null;
  const ref: Record<string, string | number> = {};
  for (const k of ["tag", "version_id", "worker_name", "pending_source", "reason", "uploaded_at"] as const) {
    const s = str(v[k], SHORT_TEXT);
    if (s) ref[k] = s;
  }
  const preview = httpsUrl(v.preview_url);
  if (preview) ref.preview_url = preview;
  return {
    ts: new Date(now).toISOString(),
    source: RELEASE_PENDING_SOURCE,
    type: `pending.${v.change}`,
    scope: repo,
    ref,
  };
}

export interface ReleasePendingFilter {
  event: typeof RELEASE_PENDING_EVENT;
  repo?: string;
  change?: "added" | "cleared";
}

export function parseReleasePendingFilter(a: Record<string, unknown>): ReleasePendingFilter | string {
  for (const k of Object.keys(a)) {
    if (!["repo", "change"].includes(k)) return `unknown argument: ${k}`;
  }
  const out: ReleasePendingFilter = { event: RELEASE_PENDING_EVENT };
  if (a.repo !== undefined) {
    const r = str(a.repo, REPO_PATTERN);
    if (!r) return "repo must be owner/repo";
    out.repo = r;
  }
  if (a.change !== undefined) {
    if (a.change !== "added" && a.change !== "cleared") return "change must be added or cleared";
    out.change = a.change;
  }
  return out;
}

export function matchesReleasePending(r: LogRecord, f: ReleasePendingFilter): boolean {
  if (r.source !== RELEASE_PENDING_SOURCE) return false;
  if (f.repo !== undefined && r.scope !== f.repo) return false;
  return f.change === undefined || r.type === `pending.${f.change}`;
}

// ────────────────────────────────────────────────────────────────────────────
// events/list に載せる定義
// ────────────────────────────────────────────────────────────────────────────

const DIGEST_SCHEMA = {
  type: "object",
  properties: {
    total: { type: "integer", description: "まとめた件数" },
    by_type: { type: "object", additionalProperties: { type: "integer" }, description: "種類ごとの件数" },
    by_scope: { type: "object", additionalProperties: { type: "integer" }, description: "repo ごとの件数 (多い順 20 個まで)" },
    other_scopes: { type: "integer" },
    with_body: { type: "integer" },
    after_cursor: { type: "string", description: "read_events の after に渡す値" },
    until_cursor: { type: "string", description: "read_events の until に渡す値" },
  },
  required: ["total", "by_type", "after_cursor", "until_cursor"],
} as const;

export const CI_EVENT_TYPES = [
  {
    name: WORKFLOW_RUN_EVENT,
    title: "GitHub Actions の run の動き",
    description:
      "GitHub Actions の run が動き出した (workflow_run.in_progress)・完了した (workflow_run.<conclusion>) ことを、" +
      "まとめて 1 件の通知で知らせる (ci-dashboard が webhook と取り直しで拾う)。既定は全部。" +
      "conclusion: completed で完了だけ、failed で失敗 (failure / timed_out / startup_failure) だけ。" +
      "通知は件数と種類と repo ごとの件数だけ。run の URL・branch・workflow・PR 番号は " +
      "read_events で読む。commit メッセージや PR タイトルは扱わない。",
    delivery: ["push", "poll"],
    inputSchema: {
      type: "object",
      properties: {
        repo: { type: "string", description: "owner/repo。省略で全部。" },
        branch: { type: "string", description: "branch 名で絞る。" },
        workflow: { type: "string", description: "workflow 名で絞る。" },
        conclusion: { type: "string", enum: ["any", "completed", "failed"], description: "既定 any。" },
      },
      additionalProperties: false,
    },
    payloadSchema: DIGEST_SCHEMA,
  },
  {
    name: RELEASE_PENDING_EVENT,
    title: "Release Wave の切り替え待ち",
    description:
      "Release Wave の切り替え待ち (no-traffic で上がり flip できる版) が増えた (pending.added) / 消えた " +
      "(pending.cleared、flip されたなど) ことを、まとめて 1 件の通知で知らせる。tag・version_id・worker 名は " +
      "read_events で読み、flip は ci-dashboard の release_wave_pending_flip で行う。",
    delivery: ["push", "poll"],
    inputSchema: {
      type: "object",
      properties: {
        repo: { type: "string", description: "owner/repo。省略で全部。" },
        change: { type: "string", enum: ["added", "cleared"], description: "省略で両方。" },
      },
      additionalProperties: false,
    },
    payloadSchema: DIGEST_SCHEMA,
  },
] as const;
