import { describe, it, expect, vi, afterEach } from "vitest";
import { DeviceLabelsEntrypoint } from "../src/device-labels-entrypoint";
import { createDeviceCredential, revokeDeviceCredential, DEVICE_ROLE_KIOSK } from "../src/lib/device";
import type { AlarmKeyRecord } from "../src/handlers/alarm-key";
import { createMockKV } from "./helpers/mock-env";
import type { Env } from "../src/index";

/** テスト固有のダミーの値 (本番の値ではない)。 */
const TENANT = "88888888-8888-8888-8888-888888888888";
const OTHER = "99999999-9999-9999-9999-999999999999";
const NOW = 1_700_000_000;

function makeEnv(kv: KVNamespace = createMockKV()): Env {
  return { AUTH_CONFIG: kv, JWT_SECRET: "device-test-secret", WORKER_ENV: "staging" } as unknown as Env;
}

/** `[[services]] entrypoint = "DeviceLabelsEntrypoint"` 越しの呼び出しを再現する。 */
function rpc(e: Env): DeviceLabelsEntrypoint {
  return new DeviceLabelsEntrypoint({} as unknown as ExecutionContext, e);
}

function alarmRecord(tenantId: string, label: string, extra: Partial<AlarmKeyRecord> = {}): string {
  const r: AlarmKeyRecord = {
    pubkey: "pk",
    tenant_id: tenantId,
    label,
    usage: "kiosk",
    created_at: NOW,
    dev_device: true,
    ...extra,
  };
  return JSON.stringify(r);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("DeviceLabelsEntrypoint (Refs ippoan/alc-vein-worker#53)", () => {
  it("RPC で呼べるメソッドは labelsInternal だけ", () => {
    const own = Object.getOwnPropertyNames(DeviceLabelsEntrypoint.prototype).filter((n) => n !== "constructor");
    expect(own).toEqual(["labelsInternal"]);
  });

  it("登録簿: label のある行だけ・失効済みも出る・他テナントは出ない。key は device_id と label だけ", async () => {
    const e = makeEnv();
    const a = await createDeviceCredential(e, TENANT, "受付の端末", NOW, DEVICE_ROLE_KIOSK, undefined, true);
    const revoked = await createDeviceCredential(e, TENANT, "古い端末", NOW - 10);
    await revokeDeviceCredential(e, revoked.device_id);
    await createDeviceCredential(e, TENANT, "", NOW);
    await createDeviceCredential(e, OTHER, "他社の端末", NOW);

    const got = await rpc(e).labelsInternal(TENANT);
    expect(got).toEqual(
      expect.arrayContaining([
        { device_id: a.device_id, label: "受付の端末" },
        { device_id: revoked.device_id, label: "古い端末" },
      ]),
    );
    expect(got).toHaveLength(2);
    for (const row of got!) expect(Object.keys(row).sort()).toEqual(["device_id", "label"]);
  });

  it("Vein Station の鍵: alarm:<fingerprint>・失効済みも出る・索引が指していても他テナントの record は出ない", async () => {
    const kv = createMockKV({
      [`alarmkeys:${TENANT}`]: JSON.stringify(["fp-a", "fp-revoked", "fp-other", "fp-missing"]),
      "alarmkey:fp-a": alarmRecord(TENANT, "Vein Station 1"),
      "alarmkey:fp-revoked": alarmRecord(TENANT, "Vein Station 旧", { revoked_at: NOW }),
      "alarmkey:fp-other": alarmRecord(OTHER, "他社の鍵"),
    });
    const got = await rpc(makeEnv(kv)).labelsInternal(TENANT);
    expect(got).toEqual([
      { device_id: "alarm:fp-a", label: "Vein Station 1" },
      { device_id: "alarm:fp-revoked", label: "Vein Station 旧" },
    ]);
  });

  it("何も無い tenant は空配列", async () => {
    expect(await rpc(makeEnv()).labelsInternal(TENANT)).toEqual([]);
  });

  it("tenantId が空・文字列でなければ KV を読まずに null", async () => {
    const kv = createMockKV();
    const list = vi.spyOn(kv, "list");
    const get = vi.spyOn(kv, "get");
    for (const t of ["", 1, null, undefined, {}]) {
      expect(await rpc(makeEnv(kv)).labelsInternal(t as unknown as string)).toBeNull();
    }
    expect(list).not.toHaveBeenCalled();
    expect(get).not.toHaveBeenCalled();
  });

  it("KV が throw したら throw せず null (例外の種類だけをログに出す)", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const kv = createMockKV();
    vi.spyOn(kv, "list").mockRejectedValueOnce(new TypeError("boom"));
    expect(await rpc(makeEnv(kv)).labelsInternal(TENANT)).toBeNull();
    expect(JSON.parse(String(log.mock.calls[0]![0]))).toEqual({ event: "device_labels_rpc_failed", error: "TypeError" });
    expect(String(log.mock.calls[0]![0])).not.toContain(TENANT);
  });

  it("Error 以外が throw されたら error は unknown", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const kv = createMockKV();
    vi.spyOn(kv, "get").mockRejectedValueOnce("boom");
    expect(await rpc(makeEnv(kv)).labelsInternal(TENANT)).toBeNull();
    expect(JSON.parse(String(log.mock.calls[0]![0]))).toEqual({ event: "device_labels_rpc_failed", error: "unknown" });
  });
});
