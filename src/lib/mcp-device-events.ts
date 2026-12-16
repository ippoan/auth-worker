/**
 * 端末の画面下の「ログ送信」「画面送信」を、MCP events の購読者の DO へ渡す。
 * 呼び手は cf-alc-recorder (RPC `InternalEntrypoint.notifyDeviceUpload`)。
 *
 * 宛先の DO (McpSession、key = github_login) は、GitHub webhook と同じ
 * `AUTH_CONFIG` KV の `gh_org:<org>` で引く (alc のシステムは org `ippoan` のもの
 * なので `gh_org:ippoan`)。新しい対応表は作らない。対応が無ければ捨てる。
 * テナントと端末は記録の scope (`<tenant_id>/<device_id>`) に残るので、受け取った側で絞れる。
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

/** alc のシステムを持つ GitHub の org。宛先は `gh_org:<この org>` の login。 */
export const ALC_EVENTS_ORG = "ippoan";

export async function deliverDeviceUpload(env: Env, notice: unknown): Promise<DeviceUploadDelivery> {
  const parsed = recordFromDeviceUpload(notice);
  if (!parsed) return { delivered: false, reason: "invalid_notice" };
  if (!env.AUTH_CONFIG || !env.MCP_SESSION_DO) return { delivered: false, reason: "not_configured" };
  let login: string | null;
  try {
    login = await env.AUTH_CONFIG.get(`gh_org:${ALC_EVENTS_ORG}`);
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
