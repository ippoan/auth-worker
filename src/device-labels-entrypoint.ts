/**
 * Workers RPC entrypoint — tenant の端末の名前 (label) の一覧 (Refs ippoan/alc-vein-worker#53)。
 * **service binding 越しにだけ**呼ばれる (`[[services]] entrypoint = "DeviceLabelsEntrypoint"`)。
 *
 * 呼び手: ippoan/alc-vein-worker の指静脈の日報 (Service Binding `AUTH_DEVICE_LABELS`、**本番だけ**)。
 * 見比べの行に、記録を撮った端末の名前 (管理画面の端末一覧と同じ label) を出すため。
 * binding で呼ぶので**共有の秘密を持たせない**。
 *
 * tenant は呼び手 (binding を持つ worker) が渡す値で決まる。範囲は既存の shared secret 版
 * (`/internal/device-labels`) と同じ (呼び手を信頼する server-to-server の口)。
 *
 * 返すのは `device_id` と `label` だけ (secret_hash・kind・role・site_id・dev_device・時刻は返さない)。
 * - 端末の登録簿 (token の sub が device_id): 失効済みも含む。label のあるものだけ
 * - Vein Station の鍵 (token の sub が `alarm:<fingerprint>`): `device_id: "alarm:" + fingerprint`。失効済みも含む
 * 古い記録を撮った端末も名前で読めるよう失効済みも出し、「(失効)」は付けない。
 *
 * ★ **他の entrypoint とは別 class** — 呼べるメソッドは binding の `entrypoint` ごとに決まる。
 *
 * 戻り値は serializable な素の配列か null。**throw しない**。失敗の理由は返さず、ログに固定の語で出す。
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./index";
import { listDeviceRecordsByTenant } from "./lib/device";
import { listTenantAlarmKeys } from "./handlers/alarm-key";

export class DeviceLabelsEntrypoint extends WorkerEntrypoint<Env> {
  /** tenant の端末と Vein Station の鍵の `{ device_id, label }`。引数が不正・失敗なら null。 */
  async labelsInternal(tenantId: string): Promise<Array<{ device_id: string; label: string }> | null> {
    if (typeof tenantId !== "string" || !tenantId) return null;
    try {
      const devices = (await listDeviceRecordsByTenant(this.env, tenantId, { includeRevoked: true }))
        .filter((r) => !!r.label)
        .map((r) => ({ device_id: r.device_id, label: r.label }));
      const keys = (await listTenantAlarmKeys(this.env, tenantId)).map(({ fingerprint, record }) => ({
        device_id: `alarm:${fingerprint}`,
        label: record.label,
      }));
      return [...devices, ...keys];
    } catch (err) {
      console.error(
        JSON.stringify({ event: "device_labels_rpc_failed", error: err instanceof Error ? err.name : "unknown" }),
      );
      return null;
    }
  }
}
