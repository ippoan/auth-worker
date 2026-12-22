/**
 * Workers RPC entrypoint — timecard-pdf-watch Worker (ohishi-exp/smb-watch の `workers/timecard-pdf-watch`。
 * 社内の timecard-pdf の版を Workers VPC 越しに見て、更新・停止・復旧を知らせる cron) が
 * **service binding 越しにだけ**呼ぶ口。
 *
 * ★ できるのは決まった相手への通知だけ。`SmbIngestEntrypoint` に相乗りすると `ingestFile`
 * (車検証の登録) まで呼べてしまうので、別 class にしている (blast radius を binding 単位に閉じる)。
 *
 * ★ 宛先は呼び手に選ばせない — AUTH_CONFIG KV の `device-notify-targets` の `timecard-pdf-watch` で固定
 * (未登録なら 503)。
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./index";
import type { AlcRpcResult } from "./lib/alc-tenant-forward";
import { notifyTargetRpc } from "./lib/device-notify-send";

/** `device-notify-targets` map の中で宛先を引く key。 */
const NOTIFY_KEY = "timecard-pdf-watch";

export class TimecardPdfWatchEntrypoint extends WorkerEntrypoint<Env> {
  /** 見張りの結果を LINE WORKS へ流す (宛先は KV 固定)。 */
  async notify(text: string): Promise<AlcRpcResult> {
    return notifyTargetRpc(this.env, NOTIFY_KEY, text, "timecard_pdf_watch_notify_upstream_failed");
  }
}
