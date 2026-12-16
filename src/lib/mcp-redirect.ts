/**
 * MCP OAuth の authorize で、要求された redirect_uri が client の登録に合うかを決める。
 *
 * 基本は完全一致。ただし loopback (http の localhost / 127.0.0.1 / [::1]) だけは
 * ポート番号を問わない (RFC 8252 §7.3: native app は起動のたびに空きポートで
 * 待ち受けるので、AS は loopback の redirect_uri のポートを許さなければならない)。
 * Claude Code の CLI は `http://localhost/callback` を登録し、
 * `http://localhost:<空きポート>/callback` で来る。
 *
 * ホスト名・path・query は登録と同じでなければならない (localhost と 127.0.0.1 は別物)。
 */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function parse(u: string): URL | null {
  try {
    return new URL(u);
  } catch {
    return null;
  }
}

function isPlainLoopback(u: URL): boolean {
  return (
    u.protocol === "http:" &&
    LOOPBACK_HOSTS.has(u.hostname) &&
    u.username === "" &&
    u.password === "" &&
    u.hash === ""
  );
}

export function isRegisteredRedirectUri(registered: readonly string[], requested: string): boolean {
  if (!requested) return false;
  if (registered.includes(requested)) return true;
  const req = parse(requested);
  if (!req || !isPlainLoopback(req)) return false;
  return registered.some((r) => {
    const reg = parse(r);
    return (
      reg !== null &&
      isPlainLoopback(reg) &&
      reg.hostname === req.hostname &&
      reg.pathname === req.pathname &&
      reg.search === req.search
    );
  });
}
