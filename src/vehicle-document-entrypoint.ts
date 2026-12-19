/**
 * Workers RPC entrypoint — 複合機の `etc-scan` の宛先に届いた PDF のうち、ETC の明細書でないもの (車両の手続きの書類) を、
 * 車両整備 (alc-carins) の書類として取り込む口 (ippoan/nuxt-vehicle-maintenance#16)。
 * 呼び手 = nuxt-dtako-admin の `/dav/**` の受け口 (service binding 越しにだけ)。
 *
 * ★ **呼び手に tenant を選ばせない** — tenant は `MachineCredentialEntrypoint.issueTicket` が出したチケットからだけ決め、
 *   チケットの sha256 が渡された PDF と一致するときだけ通す (別の PDF への使い回しを止める)。
 *   path と method も固定。`MachineCredentialEntrypoint` と別 class にして、呼べる binding を分ける。
 *
 * 失敗は throw せず `{status, body, contentType}` で返す (他の entrypoint と同じ流儀)。ログは出さない。
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./index";
import { forwardViaAlcBinding, resolveAlcBinding } from "./lib/alc-backend-route";
import { alcRpcError, type AlcRpcResult } from "./lib/alc-tenant-forward";
import { sha256Hex } from "./lib/device";
import { verifyAppTicket } from "./machine-credential-entrypoint";

/** チケットの用途。複合機の宛先は ETC の明細書と共用する。 */
const PURPOSE = "etc-scan";
const IMPORT_PATH = "/api/maintenance/new-vehicle-documents";

export class VehicleDocumentEntrypoint extends WorkerEntrypoint<Env> {
  /** PDF を取り込む。201 = 取り込んだ / 409 = 同じ PDF が取り込み済み (どちらも alc-carins の応答のまま)。 */
  async importVehicleDocument(ticket: string, filename: string, pdf: ArrayBuffer): Promise<AlcRpcResult> {
    if (typeof ticket !== "string" || typeof filename !== "string" || !(pdf instanceof ArrayBuffer)) {
      return alcRpcError(400, "bad_request");
    }
    try {
      const verified = await verifyAppTicket(this.env, ticket, PURPOSE);
      if (verified && "error" in verified) return alcRpcError(503, "ticket_unavailable");
      if (!verified || verified.sha256 !== (await sha256Hex(pdf))) return alcRpcError(401, "ticket_rejected");

      const target = resolveAlcBinding(IMPORT_PATH, this.env, "rpc", "POST");
      if (!target) return alcRpcError(503, "import_unconfigured");
      const body = new FormData();
      body.append("file", new File([pdf], filename, { type: "application/pdf" }));
      const res = await forwardViaAlcBinding(target, IMPORT_PATH, "", {
        method: "POST",
        headers: { "X-Tenant-ID": verified.tenantId },
        body,
      });
      return { status: res.status, body: await res.text(), contentType: res.headers.get("content-type") };
    } catch {
      return alcRpcError(502, "upstream_unreachable");
    }
  }
}
