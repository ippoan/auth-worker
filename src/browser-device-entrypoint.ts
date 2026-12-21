/**
 * Workers RPC entrypoint — PWA の Worker (ohishi-exp/ohishi-pwa) が、Chrome 拡張の付けてきた
 * device JWT (role `device-browser`) を確かめる。**service binding 越しにだけ**呼ばれる
 * (`[[services]] entrypoint = "BrowserDeviceEntrypoint"`)。
 *
 * PWA の Worker に JWT_SECRET を持たせないための口。失効も毎回 KV で見る (`lib/browser-device.ts`)。
 * ★ 他の entrypoint とは別 class — この binding の呼び手は verify しか呼べない。
 * 戻り値は素のオブジェクトか null。throw しない。
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./index";
import { verifyBrowserDeviceToken, type VerifiedBrowserDevice } from "./lib/browser-device";

export class BrowserDeviceEntrypoint extends WorkerEntrypoint<Env> {
  async verify(token: string): Promise<VerifiedBrowserDevice | null> {
    if (typeof token !== "string") return null;
    try {
      return await verifyBrowserDeviceToken(this.env, token);
    } catch (err) {
      console.error(
        JSON.stringify({ event: "browser_device_verify_failed", error: err instanceof Error ? err.name : "unknown" }),
      );
      return null;
    }
  }
}
