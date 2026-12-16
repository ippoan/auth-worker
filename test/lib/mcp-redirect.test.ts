import { describe, it, expect } from "vitest";
import { isRegisteredRedirectUri } from "../../src/lib/mcp-redirect";

const CLAUDE_CODE = ["http://localhost/callback", "http://127.0.0.1/callback"];

describe("isRegisteredRedirectUri", () => {
  it("完全一致は常に通す", () => {
    expect(isRegisteredRedirectUri(["https://claude.ai/api/mcp/auth_callback"], "https://claude.ai/api/mcp/auth_callback")).toBe(true);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://localhost/callback")).toBe(true);
  });

  it("★ loopback はポートを問わない (RFC 8252 §7.3。Claude Code CLI は空きポートで来る)", () => {
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://localhost:55148/callback")).toBe(true);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://127.0.0.1:3000/callback")).toBe(true);
    expect(isRegisteredRedirectUri(["http://[::1]/cb"], "http://[::1]:8080/cb")).toBe(true);
    expect(isRegisteredRedirectUri(["http://localhost:1/cb?x=1"], "http://localhost:2/cb?x=1")).toBe(true);
  });

  it("ホスト・path・query・scheme が違えば通さない", () => {
    expect(isRegisteredRedirectUri(["http://localhost/callback"], "http://127.0.0.1:1/callback")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://localhost:1/other")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://localhost:1/callback?x=1")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "https://localhost:1/callback")).toBe(false);
    expect(isRegisteredRedirectUri(["https://localhost/callback"], "https://localhost:1/callback")).toBe(false);
  });

  it("loopback 以外はポートを含め完全一致だけ", () => {
    expect(isRegisteredRedirectUri(["https://example.com/cb"], "https://example.com:8443/cb")).toBe(false);
    expect(isRegisteredRedirectUri(["http://example.com/cb"], "http://example.com:81/cb")).toBe(false);
  });

  it("userinfo・fragment 付き、壊れた URL、空は通さない", () => {
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://evil@localhost:1/callback")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://u:p@localhost:1/callback")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "http://localhost:1/callback#x")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "not a url")).toBe(false);
    expect(isRegisteredRedirectUri(CLAUDE_CODE, "")).toBe(false);
    expect(isRegisteredRedirectUri(["not a url", "http://evil.example/callback"], "http://localhost:1/callback")).toBe(false);
  });
});
