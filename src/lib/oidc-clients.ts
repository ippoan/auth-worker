/**
 * Cloudflare Access 向け OIDC surface (`/oidc/*`) の client レジストリ。
 *
 * ## なぜ DCR ではなく静的設定なのか
 *
 * 既存の MCP surface は DCR (RFC 7591) + public client (`token_endpoint_auth_methods_
 * supported: ["none"]`) で、client_secret を持たない前提で組んである。一方 Access は
 * **client_secret を持つ confidential client** として登録され、しかも「管理画面で 1 回
 * 設定して数年動かす」種類の client なので、動的登録の利点が無い。DCR で発行した
 * public client を Access に流用すると secret 無しで token endpoint を叩ける client が
 * 公開されることになり、逆に危ない。よってこの surface は静的レジストリにする。
 *
 * ## 形式
 *
 * Secrets Store の 1 entry に client の JSON 配列を入れる:
 *
 *   [ { "client_id": "cf-access",
 *       "client_secret": "…",
 *       "redirect_uris": ["https://<team>.cloudflareaccess.com/cdn-cgi/access/callback"],
 *       "name": "cloudflare-access" } ]
 *
 * 複数 client を並べられるので、Access のチーム追加や別サービス (Access 以外の
 * confidential client) もここに足すだけで済む。
 */
import { resolveSecret, type SecretBinding } from "./secret";

export interface OidcClient {
  client_id: string;
  client_secret: string;
  /** 完全一致で照合する。前方一致にすると別 path へ code を渡せてしまうため。 */
  redirect_uris: string[];
  /** 運用上の識別名 (ログ・監査用)。認証には使わない。 */
  name?: string;
  /**
   * true のとき、`/oidc/authorize` は Chrome 拡張の端末トークン (`X-Ohishi-Device`、role
   * `device-browser`) でも identity を出す (ohishi-exp/ohishi-pwa)。**この client を使う Access の
   * ログイン方法は PWA の Access app だけに付ける** — 既存の client で端末トークンを受けると、
   * 同じ IdP を使う他の Access app (dtako-logs 等) にも拡張だけの端末が入れてしまうため、
   * client を分けてここで閉じる。既定 (省略) は false。
   */
  device_browser?: boolean;
}

function isOidcClient(value: unknown): value is OidcClient {
  if (typeof value !== "object" || value === null) return false;
  const c = value as Record<string, unknown>;
  if (typeof c.client_id !== "string" || c.client_id === "") return false;
  if (typeof c.client_secret !== "string" || c.client_secret === "") return false;
  if (!Array.isArray(c.redirect_uris) || c.redirect_uris.length === 0) return false;
  if (c.device_browser !== undefined && typeof c.device_browser !== "boolean") return false;
  return c.redirect_uris.every((u) => typeof u === "string" && u !== "");
}

/**
 * 生文字列 → client 配列。**1 つでも不正なら全体を `null`** (fail-closed)。
 * 壊れた entry を読み飛ばすと「登録したはずの client だけ無言で 401」という
 * 追いにくい形になるため、設定ミスは surface ごと 503 にして気付かせる。
 */
export function parseOidcClients(raw: string): OidcClient[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  const list = Array.isArray(parsed) ? parsed : [parsed];
  if (list.length === 0) return null;
  const clients: OidcClient[] = [];
  for (const item of list) {
    if (!isOidcClient(item)) return null;
    clients.push(item);
  }
  return clients;
}

/** binding (Secrets Store / plain string) → client 配列。未設定・壊れは `null`。 */
export async function resolveOidcClients(
  binding: SecretBinding,
): Promise<OidcClient[] | null> {
  const raw = await resolveSecret(binding);
  if (!raw) return null;
  return parseOidcClients(raw);
}

/**
 * 既存の `ACCESS_OIDC_CLIENTS` に、PWA 用 (`ACCESS_OIDC_CLIENTS_PWA`、ohishi-exp/ohishi-pwa) を足した一覧。
 *
 * PWA 用を別 secret にしたのは、既存 secret の値を読み書きせずに client を 1 件足すため。
 * - 既存が読めない / 壊れている → `null` (今までどおり surface ごと 503)
 * - PWA 用の binding が無い → 既存だけ (PWA 用が未作成でも既存 client は影響を受けない)
 * - PWA 用が壊れている → 既存だけ + ログ (PWA 用の設定ミスで既存の Access app を止めない)
 * - client_id が重なったら既存を優先 (PWA 用で既存 client を上書きできない)
 */
export async function resolveAllOidcClients(env: {
  ACCESS_OIDC_CLIENTS?: SecretBinding;
  ACCESS_OIDC_CLIENTS_PWA?: SecretBinding;
}): Promise<OidcClient[] | null> {
  const base = await resolveOidcClients(env.ACCESS_OIDC_CLIENTS);
  if (!base) return null;
  if (!env.ACCESS_OIDC_CLIENTS_PWA) return base;
  const extra = await resolveOidcClients(env.ACCESS_OIDC_CLIENTS_PWA);
  if (!extra) {
    console.error(JSON.stringify({ event: "oidc_clients_pwa_unusable" }));
    return base;
  }
  const ids = new Set(base.map((c) => c.client_id));
  return [...base, ...extra.filter((c) => !ids.has(c.client_id))];
}

/** client_id で引く。未登録は `null`。 */
export function findOidcClient(
  clients: OidcClient[],
  clientId: string,
): OidcClient | null {
  return clients.find((c) => c.client_id === clientId) ?? null;
}

/**
 * redirect_uri が登録済みか (**完全一致**、RFC 6749 §3.1.2.3)。
 * query や fragment を足した変種を許すと、code を意図しない先へ渡せる。
 */
export function isRegisteredRedirectUri(client: OidcClient, redirectUri: string): boolean {
  return client.redirect_uris.includes(redirectUri);
}

/**
 * client_secret の照合。長さで早期 return せず、**常に全長を走査**してから
 * 結果を返す (先に長さで分岐すると、その分岐自体が長さの oracle になる)。
 */
export function verifyClientSecret(client: OidcClient, presented: string): boolean {
  const expected = client.client_secret;
  let diff = expected.length ^ presented.length;
  const len = Math.max(expected.length, presented.length);
  for (let i = 0; i < len; i++) {
    diff |= (expected.charCodeAt(i) || 0) ^ (presented.charCodeAt(i) || 0);
  }
  return diff === 0;
}
