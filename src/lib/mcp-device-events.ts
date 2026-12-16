/**
 * 端末の画面下の「ログ送信」「画面送信」を、MCP events の購読者の DO へ渡す。
 * 呼び手は cf-alc-recorder (RPC `InternalEntrypoint.notifyDeviceUpload`)。
 *
 * 宛先の DO (McpSession、key = github_login) は `AUTH_CONFIG` KV の
 * `mcp_tenant:<tenant_id>` → login で引く (GitHub の `gh_org:<owner>` と同じ形)。
 * 対応が無いテナントの分は誰にも届けずに捨てる。設定例:
 *   wrangler kv key put --remote --binding=AUTH_CONFIG mcp_tenant:<tenant_id> <github_login>
 *
 * 中身 (ログ本文・画像) は渡さない。R2 の key だけを記録に残し、中身は既存の
 * 読み出し口で取りに行く。
 */
import type { Env } from "../index";
import { recordFromDeviceUpload } from "./mcp-events";

export type DeviceUploadDelivery =
  | { delivered: true; seq: number | null }
  | { delivered: false; reason: "invalid_notice" | "not_configured" | "no_subscriber" | "do_failed" };

const LOGIN_PATTERN = /^[A-Za-z0-9-]{1,39}$/;

export async function deliverDeviceUpload(env: Env, notice: unknown): Promise<DeviceUploadDelivery> {
  const parsed = recordFromDeviceUpload(notice);
  if (!parsed) return { delivered: false, reason: "invalid_notice" };
  if (!env.AUTH_CONFIG || !env.MCP_SESSION_DO) return { delivered: false, reason: "not_configured" };
  let login: string | null;
  try {
    login = await env.AUTH_CONFIG.get(`mcp_tenant:${parsed.tenantId}`);
  } catch {
    login = null;
  }
  if (!login || !LOGIN_PATTERN.test(login)) return { delivered: false, reason: "no_subscriber" };
  try {
    const stub = env.MCP_SESSION_DO.get(env.MCP_SESSION_DO.idFromName(login));
    const res = await stub.fetch(
      new Request("https://do.invalid/__log_event", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed.rec),
      }),
    );
    if (!res.ok) return { delivered: false, reason: "do_failed" };
    const body = (await res.json()) as { seq?: unknown };
    return { delivered: true, seq: typeof body.seq === "number" ? body.seq : null };
  } catch {
    return { delivered: false, reason: "do_failed" };
  }
}
