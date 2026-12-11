/**
 * tenant の端末の名前 (label) の一覧 — 管理画面の端末一覧・指静脈の日報と同じ名前。
 *
 * - 端末の登録簿 (token の sub が device_id): 失効済みも含む。label のあるものだけ
 * - Vein Station の鍵 (token の sub が `alarm:<fingerprint>`): `device_id: "alarm:" + fingerprint`。失効済みも含む
 *
 * 呼び手: `DeviceLabelsEntrypoint` (日報、service binding) と MCP の list_firmware_devices。
 * 返すのは `device_id` と `label` だけ。KV の失敗はそのまま throw する (握り方は呼び手が決める)。
 */
import type { Env } from "../index";
import { listDeviceRecordsByTenant } from "./device";
import { listTenantAlarmKeys } from "../handlers/alarm-key";

export async function listTenantDeviceLabels(
  env: Env,
  tenantId: string,
): Promise<Array<{ device_id: string; label: string }>> {
  const devices = (await listDeviceRecordsByTenant(env, tenantId, { includeRevoked: true }))
    .filter((r) => !!r.label)
    .map((r) => ({ device_id: r.device_id, label: r.label }));
  const keys = (await listTenantAlarmKeys(env, tenantId)).map(({ fingerprint, record }) => ({
    device_id: `alarm:${fingerprint}`,
    label: record.label,
  }));
  return [...devices, ...keys];
}
