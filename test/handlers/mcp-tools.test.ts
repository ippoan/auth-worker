import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { handleMcpTools } from "../../src/handlers/mcp-tools";
import {
  createMockEnv,
  createMockKV,
  type MockKV,
} from "../helpers/mock-env";
import type { Env } from "../../src/index";
import { signMcpJwt } from "../../src/lib/mcp-jwt";
import { encryptWithKey } from "../../src/lib/mcp-crypto";
import { DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY } from "../../src/lib/dev-login";
import {
  DEVICE_ROLE_GATEWAY,
  DEVICE_ROLE_HUB,
  DEVICE_ROLE_PRINT,
  DEVICE_ROLE_TIMECARD,
} from "../../src/lib/device";
import { DEVICE_KINDS } from "../../src/handlers/device-setup";

const ISSUER = "https://auth.test.example";
const TEST_MCP_JWT_SECRET = "test-mcp-jwt-secret-32chars!";
const TEST_SSO_KEY = "test-sso-encryption-key-material!";
const TEST_INTERNAL_SECRET = "test-internal-shared-secret-32chr";
const AUD = "github-mcp-server-rs";

function envWithKv(overrides: Partial<Env> = {}): { env: Env; kv: MockKV } {
  const kv = createMockKV() as MockKV;
  const env = createMockEnv({
    MCP_OAUTH_KV: kv,
    AUTH_WORKER_ORIGIN: ISSUER,
    MCP_JWT_SECRET: TEST_MCP_JWT_SECRET,
    SSO_ENCRYPTION_KEY: TEST_SSO_KEY,
    INTERNAL_SHARED_SECRET: TEST_INTERNAL_SECRET,
    // ログインの内部口 (upsert-google 等) は alc-auth-worker (ALC_AUTH) へ行く (W9、Cloud Run 退避は撤去)。
    // 各テストは従来どおり globalThis.fetch を差し替えるので、ALC_AUTH はそれへ素通しする。
    ALC_AUTH_LOGIN: "1",
    ALC_AUTH: {
      fetch: (req: Request) => globalThis.fetch(req),
    } as unknown as Fetcher,
    ...overrides,
  });
  return { env, kv };
}

async function userJwt(opts: {
  login?: string;
  scope?: string;
  aud?: string;
  ttl?: number;
} = {}): Promise<string> {
  const login = opts.login ?? "alice";
  return signMcpJwt(
    {
      sub: `github:${login}`,
      github_login: login,
      scope: opts.scope ?? "mcp.read mcp.write",
      aud: opts.aud ?? AUD,
    },
    TEST_MCP_JWT_SECRET,
    opts.ttl ?? 3600,
  );
}

/** Google IdP MCP session (issue #414) — dev-login tools 用 (no github_login). */
async function googleUserJwt(opts: {
  email?: string;
  scope?: string;
} = {}): Promise<string> {
  const email = opts.email ?? "dev@example.com";
  return signMcpJwt(
    {
      sub: `google:${email}`,
      email,
      scope: opts.scope ?? "mcp.read mcp.write",
      aud: AUD,
    },
    TEST_MCP_JWT_SECRET,
    3600,
  );
}

async function authedReq(jwt: string, body: unknown): Promise<Request> {
  return new Request(`${ISSUER}/mcp/tools`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${jwt}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
}

async function seedUserToken(kv: MockKV, login: string, ghToken: string): Promise<void> {
  const enc = await encryptWithKey(ghToken, TEST_SSO_KEY);
  kv._data[`github_token:github:${login}`] = enc;
}

// ────────────────────────────────────────────────────────────────────────
// fetch mocking — we replace globalThis.fetch per-test to return controlled
// responses from api.github.com without hitting the real internet.
// ────────────────────────────────────────────────────────────────────────
const realFetch = globalThis.fetch;
let lastFetchInput: { url: string; init?: RequestInit } | null = null;

function mockGhFetch(
  routes: Record<string, { status: number; body: unknown }>,
): void {
  lastFetchInput = null;
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    lastFetchInput = { url, init };
    for (const [pattern, resp] of Object.entries(routes)) {
      if (url.startsWith(pattern)) {
        return new Response(JSON.stringify(resp.body), {
          status: resp.status,
          headers: { "Content-Type": "application/json" },
        });
      }
    }
    throw new Error(`unmocked fetch: ${url}`);
  }) as typeof fetch;
}

beforeEach(() => {
  lastFetchInput = null;
});

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("POST /mcp/tools — env guards", () => {
  it("returns 503 when MCP_OAUTH_KV missing", async () => {
    const env = createMockEnv({
      MCP_OAUTH_KV: undefined,
      MCP_JWT_SECRET: TEST_MCP_JWT_SECRET,
      SSO_ENCRYPTION_KEY: TEST_SSO_KEY,
    });
    const res = await handleMcpTools(
      await authedReq("x", { jsonrpc: "2.0", method: "ping" }),
      env,
    );
    expect(res.status).toBe(503);
  });

  it("returns 503 when MCP_JWT_SECRET missing", async () => {
    const { env } = envWithKv({ MCP_JWT_SECRET: undefined });
    const res = await handleMcpTools(
      await authedReq("x", { jsonrpc: "2.0", method: "ping" }),
      env,
    );
    expect(res.status).toBe(503);
  });
});

describe("POST /mcp/tools — auth", () => {
  it("returns 401 without Bearer header", async () => {
    const { env } = envWithKv();
    const req = new Request(`${ISSUER}/mcp/tools`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
    });
    const res = await handleMcpTools(req, env);
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain("Bearer realm=");
  });

  it("returns 401 for malformed JWT", async () => {
    const { env } = envWithKv();
    const res = await handleMcpTools(await authedReq("not.a.jwt", { jsonrpc: "2.0", method: "ping" }), env);
    expect(res.status).toBe(401);
  });

  it("returns 401 for expired JWT", async () => {
    const { env } = envWithKv();
    const expired = await userJwt({ ttl: -10 });
    const res = await handleMcpTools(await authedReq(expired, { jsonrpc: "2.0", method: "ping" }), env);
    expect(res.status).toBe(401);
  });

  it("ping does not require a stored github_token (JWT-only auth gate)", async () => {
    // JWT 検証は authenticate() で全メソッド共通だが、github_token 解決は
    // requiresGithubToken: true なツール呼び出し時にのみ行う (dev-login 系
    // ツールは github_token を持たない Google IdP セッションからも呼べる必要
    // があるため)。ping はどちらの github_token にも依存しない。
    const { env } = envWithKv();
    const jwt = await userJwt({ login: "noone" });
    const res = await handleMcpTools(await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "ping" }), env);
    expect(res.status).toBe(200);
    const body = await res.json() as { result: unknown };
    expect(body.result).toEqual({});
  });

  it("tools/call on a github_* tool returns JSON-RPC error when github_token KV missing", async () => {
    const { env } = envWithKv();
    const jwt = await userJwt({ login: "noone" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_get_authenticated_user", arguments: {} },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { error: { code: number; message: string } };
    expect(body.error.code).toBe(-32001);
    expect(body.error.message).toContain("no_github_token");
  });

  it("tools/call on a github_* tool returns JSON-RPC error when SSO_ENCRYPTION_KEY is unset", async () => {
    const { env, kv } = envWithKv({ SSO_ENCRYPTION_KEY: undefined });
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_get_authenticated_user", arguments: {} },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { error: { code: number; message: string } };
    expect(body.error.code).toBe(-32603);
    expect(body.error.message).toContain("SSO_ENCRYPTION_KEY not configured");
  });

  it("tools/call on a github_* tool returns JSON-RPC error when github_token decryption fails", async () => {
    const { env, kv } = envWithKv();
    kv._data["github_token:github:alice"] = "not-valid-base64-encrypted-payload";
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_get_authenticated_user", arguments: {} },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { error: { code: number; message: string } };
    expect(body.error.code).toBe(-32603);
    expect(body.error.message).toContain("decrypt");
  });
});

describe("POST /mcp/tools — JSON-RPC framing", () => {
  it("returns parse error on invalid JSON body", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const req = new Request(`${ISSUER}/mcp/tools`, {
      method: "POST",
      headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
      body: "not-json{",
    });
    const res = await handleMcpTools(req, env);
    expect(res.status).toBe(200);
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32700);
  });

  it("returns invalid-request error when jsonrpc is missing", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(await authedReq(jwt, { method: "ping" }), env);
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32600);
  });

  it("returns invalid-request error when method is missing", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(await authedReq(jwt, { jsonrpc: "2.0" }), env);
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32600);
  });

  it("returns method-not-found error for unknown method", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "unknown" }),
      env,
    );
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32601);
  });

  it("handles batched requests", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, [
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { jsonrpc: "2.0", id: 2, method: "initialize" },
      ]),
      env,
    );
    const body = await res.json() as Array<{ id: number; result: unknown }>;
    expect(Array.isArray(body)).toBe(true);
    expect(body).toHaveLength(2);
    expect(body[0]!.id).toBe(1);
    expect(body[1]!.id).toBe(2);
  });

  it("invalid batch entries produce per-item errors", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, [
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { jsonrpc: "1.0", id: 2, method: "ping" },
      ]),
      env,
    );
    const body = await res.json() as Array<{ id: number | null; result?: unknown; error?: { code: number } }>;
    expect(body[0]!.result).toBeDefined();
    expect(body[1]!.error?.code).toBe(-32600);
  });
});

describe("POST /mcp/tools — built-in methods", () => {
  it("initialize returns protocol version + capabilities", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: "init-1", method: "initialize" }),
      env,
    );
    const body = await res.json() as {
      id: string;
      result: {
        protocolVersion: string;
        serverInfo: { name: string; version: string };
        capabilities: { tools: unknown };
      };
    };
    expect(body.id).toBe("init-1");
    expect(body.result.protocolVersion).toBe("2025-06-18");
    expect(body.result.serverInfo.name).toBe("auth-worker-github-bridge");
    expect(body.result.capabilities.tools).toBeDefined();
  });

  it("ping returns empty result", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "ping" }),
      env,
    );
    const body = await res.json() as { result: unknown };
    expect(body.result).toEqual({});
  });

  it("tools/list filters by scope (mcp.read alone hides create tools)", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ scope: "mcp.read" });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    const names = body.result.tools.map((t) => t.name);
    expect(names).toContain("github_get_repo");
    expect(names).toContain("github_list_issues");
    expect(names).not.toContain("github_create_issue");
  });

  it("tools/list includes write tools when scope=mcp.write", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ scope: "mcp.write" });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).toContain("github_create_issue");
  });
});

describe("POST /mcp/tools — tools/call (mocked GitHub)", () => {
  it("github_get_authenticated_user proxies /user with bearer github_token", async () => {
    mockGhFetch({
      "https://api.github.com/user": { status: 200, body: { login: "alice", id: 42 } },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_secret");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_get_authenticated_user", arguments: {} },
      }),
      env,
    );
    const body = await res.json() as {
      result: { content: Array<{ type: string; text: string }>; isError: boolean };
    };
    expect(body.result.isError).toBe(false);
    expect(body.result.content[0]!.text).toContain('"login"');
    expect(body.result.content[0]!.text).toContain("alice");
    // Verify the call carried the user's GitHub token (not the MCP JWT).
    const auth = (lastFetchInput?.init?.headers as Record<string, string>)?.["Authorization"];
    expect(auth).toBe("Bearer gho_secret");
  });

  it("github_get_repo encodes path parts and proxies", async () => {
    mockGhFetch({
      "https://api.github.com/repos/ippoan/auth-worker": {
        status: 200,
        body: { name: "auth-worker", private: false },
      },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_get_repo",
          arguments: { owner: "ippoan", repo: "auth-worker" },
        },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(false);
    expect(body.result.content[0]!.text).toContain("auth-worker");
  });

  it("github_list_issues clamps per_page", async () => {
    mockGhFetch({
      "https://api.github.com/repos/o/r/issues": {
        status: 200,
        body: [{ number: 1, title: "x" }],
      },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_list_issues",
          arguments: { owner: "o", repo: "r", per_page: 9999, state: "all" },
        },
      }),
      env,
    );
    expect(lastFetchInput?.url).toContain("per_page=100");
    expect(lastFetchInput?.url).toContain("state=all");
  });

  it("github_list_pull_requests proxies with default state=open", async () => {
    mockGhFetch({
      "https://api.github.com/repos/o/r/pulls": { status: 200, body: [] },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_list_pull_requests",
          arguments: { owner: "o", repo: "r" },
        },
      }),
      env,
    );
    expect(lastFetchInput?.url).toContain("state=open");
  });

  it("github_create_issue POSTs JSON body and requires mcp.write", async () => {
    mockGhFetch({
      "https://api.github.com/repos/o/r/issues": {
        status: 201,
        body: { number: 42, html_url: "https://github.com/o/r/issues/42" },
      },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ scope: "mcp.write" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_create_issue",
          arguments: { owner: "o", repo: "r", title: "hello", body: "world" },
        },
      }),
      env,
    );
    expect(lastFetchInput?.init?.method).toBe("POST");
    const bodyStr = (lastFetchInput?.init?.body) as string;
    expect(JSON.parse(bodyStr)).toEqual({ title: "hello", body: "world" });
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(false);
    expect(body.result.content[0]!.text).toContain("42");
  });

  it("github_create_issue without `body` arg omits body field", async () => {
    mockGhFetch({
      "https://api.github.com/repos/o/r/issues": { status: 201, body: { number: 1 } },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ scope: "mcp.write" });
    await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_create_issue",
          arguments: { owner: "o", repo: "r", title: "t" },
        },
      }),
      env,
    );
    const sent = JSON.parse((lastFetchInput?.init?.body) as string) as Record<string, unknown>;
    expect(sent).toEqual({ title: "t" });
  });

  it("create_issue rejected when scope=mcp.read", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ scope: "mcp.read" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_create_issue",
          arguments: { owner: "o", repo: "r", title: "t" },
        },
      }),
      env,
    );
    const body = await res.json() as { error: { code: number; message: string } };
    expect(body.error.code).toBe(-32000);
    expect(body.error.message).toContain("scope");
  });

  it("tools/call with missing required arg returns isError", async () => {
    mockGhFetch({}); // unused
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_get_repo", arguments: { owner: "o" } },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("required");
  });

  it("tools/call returns isError with GitHub message on non-2xx", async () => {
    mockGhFetch({
      "https://api.github.com/repos/x/y": {
        status: 404,
        body: { message: "Not Found" },
      },
    });
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_get_repo",
          arguments: { owner: "x", repo: "y" },
        },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("404");
    expect(body.result.content[0]!.text).toContain("Not Found");
  });

  it("tools/call returns method-not-found for unknown tool name", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "does_not_exist", arguments: {} },
      }),
      env,
    );
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32601);
  });

  it("tools/call rejects non-object params", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: "wrong",
      }),
      env,
    );
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32602);
  });

  it("tools/call rejects missing name", async () => {
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {},
      }),
      env,
    );
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32602);
  });
});

describe("POST /mcp/tools — dev-login tools (issue #423/#424)", () => {
  const ALLOWLIST = JSON.stringify(["google:dev@example.com"]);

  function internalUserResponse(overrides: Record<string, unknown> = {}): Response {
    return new Response(
      JSON.stringify({
        id: "user-uuid-1",
        tenant_id: "tenant-uuid-1",
        email: "dev@example.com",
        name: "Dev User",
        role: "admin",
        google_sub: "google-sub-xyz",
        lineworks_id: null,
        line_user_id: null,
        slug: "acme",
        ...overrides,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }

  it("tools/list includes dev-login tools and does not require a github_token", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    const names = body.result.tools.map((t) => t.name);
    expect(names).toContain("issue_dev_token");
    expect(names).toContain("issue_dev_login_url");
    // Refs #438: github_login が無いGoogle IdP セッションでは、呼んでも必ず
    // no_github_token で失敗するrequiresGithubToken系ツールを一覧に出さない
    // ("一覧にあるのに呼べない" 体験の防止)。
    expect(names).not.toContain("github_get_authenticated_user");
    expect(names).not.toContain("github_create_issue");
  });

  it("tools/list includes github tools for a GitHub-IdP session (unchanged)", async () => {
    const { env } = envWithKv();
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    const names = body.result.tools.map((t) => t.name);
    expect(names).toContain("github_get_authenticated_user");
    expect(names).toContain("github_create_issue");
  });

  it("issue_dev_token mints a dev JWT for an allowed Google-IdP subject", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    kv._data["google_sub:dev@example.com"] = "google-sub-xyz";
    globalThis.fetch = vi.fn().mockResolvedValue(internalUserResponse());
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "issue_dev_token", arguments: {} },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(false);
    const parsed = JSON.parse(body.result.content[0]!.text) as { access_token: string; expires_in: number };
    expect(typeof parsed.access_token).toBe("string");
    expect(parsed.expires_in).toBe(1800);
  });

  it("issue_dev_login_url returns a localhost callback URL with a one-time code", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    kv._data["google_sub:dev@example.com"] = "google-sub-xyz";
    globalThis.fetch = vi.fn().mockResolvedValue(internalUserResponse());
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "issue_dev_login_url", arguments: { port: 8787 } },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(false);
    const parsed = JSON.parse(body.result.content[0]!.text) as { url: string };
    expect(parsed.url).toMatch(/^http:\/\/localhost:8787\/__dev\/callback\?code=[0-9a-f]{64}$/);
  });

  it("issue_dev_login_url rejects an out-of-range port", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "issue_dev_login_url", arguments: { port: 80 } },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("port must be");
  });

  it("issue_dev_token rejects a subject not in the allowlist", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    const jwt = await googleUserJwt({ email: "someone-else@example.com" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "issue_dev_token", arguments: {} },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("not_in_allowlist");
  });

  it("issue_dev_token rejects a GitHub-IdP session (no email)", async () => {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = JSON.stringify(["github:alice"]);
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "issue_dev_token", arguments: {} },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("google_login_required");
  });
});

describe("POST /mcp/tools — verify_screenshot", () => {
  async function callVerify(env: Env, args: unknown): Promise<{
    isError: boolean;
    content: Array<{ text: string }>;
  }> {
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "verify_screenshot", arguments: args },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    return body.result;
  }

  it("tools/list includes verify_screenshot for a Google-IdP session", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).toContain("verify_screenshot");
  });

  it("requires mcp.write scope", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt({ scope: "mcp.read" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "verify_screenshot", arguments: { urls: ["https://dtako.ippoan.org/"] } },
      }),
      env,
    );
    const body = await res.json() as { error: { code: number } };
    expect(body.error.code).toBe(-32000);
  });

  it("rejects a missing / non-array urls argument", async () => {
    const { env } = envWithKv();
    const result = await callVerify(env, {});
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("urls must be");
  });

  it("rejects more than 5 urls", async () => {
    const { env } = envWithKv();
    const urls = Array.from({ length: 6 }, (_, i) => `https://dtako.ippoan.org/${i}`);
    const result = await callVerify(env, { urls });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("urls must be");
  });

  it("rejects a URL outside *.ippoan.org (fail-closed SSRF boundary)", async () => {
    const { env } = envWithKv();
    for (const bad of [
      "https://evil.example.com/",
      "https://evil-ippoan.org/",
      "http://dtako.ippoan.org/",
    ]) {
      const result = await callVerify(env, { urls: [bad] });
      expect(result.isError).toBe(true);
      expect(result.content[0]!.text).toContain("url not allowed");
    }
  });

  it("rejects an unknown engine value", async () => {
    const { env } = envWithKv();
    const result = await callVerify(env, {
      urls: ["https://dtako.ippoan.org/"],
      engine: "firefox",
    });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("engine must be");
  });

  it("503s when the browser binding is not configured (before minting a dev JWT)", async () => {
    const { env } = envWithKv(); // BROWSER 未設定 (mock env に無い)
    const result = await callVerify(env, { urls: ["https://dtako.ippoan.org/"] });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("browser_binding_not_configured");
  });
});

describe("POST /mcp/tools — verify_eval", () => {
  async function callEval(env: Env, args: unknown): Promise<{
    isError: boolean;
    content: Array<{ text: string }>;
  }> {
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "verify_eval", arguments: args },
      }),
      env,
    );
    const body = await res.json() as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    return body.result;
  }

  it("tools/list includes verify_eval for a Google-IdP session", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).toContain("verify_eval");
  });

  it("rejects a URL outside *.ippoan.org", async () => {
    const { env } = envWithKv();
    const result = await callEval(env, {
      url: "https://evil.example.com/",
      expression: "1 + 1",
    });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("url not allowed");
  });

  it("rejects a missing or oversized expression", async () => {
    const { env } = envWithKv();
    const missing = await callEval(env, { url: "https://dtako.ippoan.org/" });
    expect(missing.isError).toBe(true);
    expect(missing.content[0]!.text).toContain("expression must be");
    const oversized = await callEval(env, {
      url: "https://dtako.ippoan.org/",
      expression: "a".repeat(8193),
    });
    expect(oversized.isError).toBe(true);
    expect(oversized.content[0]!.text).toContain("expression must be");
  });

  it("rejects a non-boolean screenshot flag and unknown engine", async () => {
    const { env } = envWithKv();
    const badShot = await callEval(env, {
      url: "https://dtako.ippoan.org/",
      expression: "1",
      screenshot: "yes",
    });
    expect(badShot.isError).toBe(true);
    expect(badShot.content[0]!.text).toContain("screenshot must be");
    const badEngine = await callEval(env, {
      url: "https://dtako.ippoan.org/",
      expression: "1",
      engine: "firefox",
    });
    expect(badEngine.isError).toBe(true);
    expect(badEngine.content[0]!.text).toContain("engine must be");
  });

  it("rejects a dev_axis that is neither a boolean nor \"true\" / \"false\" (Refs ippoan/rust-alc-api#680)", async () => {
    const { env } = envWithKv();
    for (const dev_axis of ["yes", "TRUE", 1, null]) {
      const result = await callEval(env, { url: "https://dtako.ippoan.org/", expression: "1", dev_axis });
      expect(result.isError).toBe(true);
      expect(result.content[0]!.text).toContain("dev_axis must be a boolean");
    }
  });

  it("accepts dev_axis as a boolean or the strings \"true\" / \"false\" (stale MCP clients send strings)", async () => {
    const { env } = envWithKv();
    for (const dev_axis of [true, false, "true", "false"]) {
      const result = await callEval(env, { url: "https://dtako.ippoan.org/", expression: "1", dev_axis });
      // 引数の検査は通り、その先のブラウザの binding 無しで落ちる
      expect(result.content[0]!.text).toContain("browser_binding_not_configured");
    }
  });

  it("503s when the browser binding is not configured", async () => {
    const { env } = envWithKv();
    const result = await callEval(env, {
      url: "https://dtako.ippoan.org/",
      expression: "document.title",
    });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("browser_binding_not_configured");
  });
});

describe("POST /mcp/tools — relay-origin aud", () => {
  it("accepts JWT whose aud is the relay origin (Authorization Code flow)", async () => {
    const relayOrigin = ISSUER.replace(/auth\./, "mcp.");
    const { env, kv } = envWithKv();
    await seedUserToken(kv, "alice", "gho_x");
    const jwt = await userJwt({ aud: relayOrigin });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "ping" }),
      env,
    );
    const body = await res.json() as { result: unknown };
    expect(body.result).toEqual({});
  });

  // issue #438: Google IdP surface の PRM は resource `<auth origin>/mcp/google`
  // を advertise するので、その URL が aud で焼かれた JWT も受理する。
  it("accepts JWT whose aud is <auth origin>/mcp/google (issue #438)", async () => {
    const { env } = envWithKv();
    const jwt = await userJwt({ aud: `${ISSUER}/mcp/google` });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "ping" }),
      env,
    );
    const body = await res.json() as { result: unknown };
    expect(body.result).toEqual({});
  });

  it("still rejects JWT with an unrelated origin aud", async () => {
    const { env } = envWithKv();
    const jwt = await userJwt({ aud: "https://attacker.example/mcp" });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "ping" }),
      env,
    );
    expect(res.status).toBe(401);
  });
});

// issue #438: Google IdP surface (`POST /mcp/google`) の 401 は surface 専用 PRM
// (`/.well-known/oauth-protected-resource/mcp/google`) へ誘導する。
describe("POST /mcp/google — google-surface WWW-Authenticate", () => {
  it("401 without Bearer points resource_metadata at the /mcp/google PRM", async () => {
    const { env } = envWithKv();
    const req = new Request(`${ISSUER}/mcp/google`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
    });
    const res = await handleMcpTools(req, env);
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      `Bearer realm="MCP", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/mcp/google"`,
    );
  });

  it("401 on the default /mcp/tools path keeps the base PRM URL", async () => {
    const { env } = envWithKv();
    const req = new Request(`${ISSUER}/mcp/tools`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
    });
    const res = await handleMcpTools(req, env);
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      `Bearer realm="MCP", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`,
    );
  });

  it("tools work identically on /mcp/google once authenticated (same handler)", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt();
    const req = new Request(`${ISSUER}/mcp/google`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const res = await handleMcpTools(req, env);
    expect(res.status).toBe(200);
    const body = await res.json() as { result: { tools: Array<{ name: string }> } };
    const names = body.result.tools.map((t) => t.name);
    expect(names).toContain("issue_dev_login_url");
  });
});

// ────────────────────────────────────────────────────────────────────────
// get_device_log (issue #513) — 端末に get_log command を送り、command_result を
// サーバ側でポーリングして 1 回の tool 呼び出しで返す。同じ仕組みの ota_device
// (issue #535) も末尾の入れ子の describe で helper を共用する。
// ────────────────────────────────────────────────────────────────────────
describe("POST /mcp/tools — get_device_log", () => {
  const ALLOWLIST = JSON.stringify(["google:dev@example.com"]);
  const TENANT_ID = "tenant-uuid-1";
  const DEVICE_ID = "device-example-0001";
  const GET_LOG_POLL_INTERVAL_MS = 500;
  const OTHER_TENANT_DEVICE_ID = "device-example-0002";
  const PRINT_DEVICE_ID = "device-example-0003";
  const TIMECARD_DEVICE_ID = "device-example-0004";
  const GW_DEVICE_ID = "device-example-0005";

  /** rust-alc-api の upsert-google 応答 (tenant 解決に使う)。 */
  function internalUserResponse(): Response {
    return new Response(
      JSON.stringify({
        id: "user-uuid-1",
        tenant_id: TENANT_ID,
        email: "dev@example.com",
        name: "Dev User",
        role: "admin",
        google_sub: "google-sub-xyz",
        lineworks_id: null,
        line_user_id: null,
        slug: "acme",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }

  /** ALC_RECORDER service binding を模した Fetcher。呼び出しを記録する。 */
  function mockRecorder(handler: (req: Request, body: string) => Response): {
    fetcher: { fetch: (input: RequestInfo, init?: RequestInit) => Promise<Response> };
    calls: Array<{ url: string; method: string; body: string }>;
  } {
    const calls: Array<{ url: string; method: string; body: string }> = [];
    const fetcher = {
      async fetch(input: RequestInfo, init?: RequestInit): Promise<Response> {
        const req = new Request(input as string, init);
        const body = init?.body ? String(init.body) : "";
        calls.push({ url: req.url, method: req.method, body });
        return handler(req, body);
      },
    };
    return { fetcher, calls };
  }

  /** allowlist + google_sub + tenant の device を仕込んだ env。 */
  function logEnv(recorder: unknown): Env {
    const authConfig = createMockKV({
      "origins:prod": "https://app.example.com",
      [`device:${DEVICE_ID}`]: JSON.stringify({
        device_id: DEVICE_ID,
        tenant_id: TENANT_ID,
        secret_hash: "0".repeat(64),
        label: "example-hub",
        role: DEVICE_ROLE_HUB,
      }),
      [`device:${OTHER_TENANT_DEVICE_ID}`]: JSON.stringify({
        device_id: OTHER_TENANT_DEVICE_ID,
        tenant_id: "tenant-uuid-other",
        secret_hash: "0".repeat(64),
        label: "example-hub-other",
        role: DEVICE_ROLE_HUB,
      }),
      // ota_device の機種別テスト用 (自テナント)。
      ...Object.fromEntries(
        [
          [PRINT_DEVICE_ID, DEVICE_ROLE_PRINT],
          [TIMECARD_DEVICE_ID, DEVICE_ROLE_TIMECARD],
          [GW_DEVICE_ID, DEVICE_ROLE_GATEWAY],
        ].map(([id, role]) => [
          `device:${id}`,
          JSON.stringify({
            device_id: id,
            tenant_id: TENANT_ID,
            secret_hash: "0".repeat(64),
            label: `example-${role}`,
            role,
          }),
        ]),
      ),
    });
    const { env, kv } = envWithKv({
      AUTH_CONFIG: authConfig,
      ALC_RECORDER: recorder as Env["ALC_RECORDER"],
    });
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    kv._data["google_sub:dev@example.com"] = "google-sub-xyz";
    globalThis.fetch = vi.fn().mockResolvedValue(internalUserResponse());
    return env;
  }

  /**
   * tool を呼び、fake timer を `stepMs` × 最大 `steps` 回進めて結果を取り出す。
   * 既定は get_device_log (500ms × 24 = 12 秒。8 秒の待ちを越える)。
   */
  async function callDeviceTool(
    env: Env,
    args: Record<string, unknown>,
    { tool = "get_device_log", stepMs = GET_LOG_POLL_INTERVAL_MS, steps = 24 } = {},
  ): Promise<{ isError: boolean; content: Array<{ text: string }> }> {
    const jwt = await googleUserJwt();
    const req = await authedReq(jwt, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: tool, arguments: args },
    });
    // fake timer を入れる前に本物の setTimeout を控える (下の yield 用)。
    const realSetTimeout = globalThis.setTimeout;
    vi.useFakeTimers();
    try {
      let settled = false;
      const pending = handleMcpTools(req, env).then((r) => {
        settled = true;
        return r;
      });
      // ポーリングの setTimeout は tool の await 数段あとに積まれる。crypto.subtle
      // (JWT 検証) の解決には実 event loop の 1 周が要るので、「実 tick を 1 回
      // 譲る → fake 時計を stepMs 進める」を結果が出るまで繰り返す (実時間は待たない)。
      for (let i = 0; i < steps && !settled; i++) {
        await new Promise((resolve) => realSetTimeout(resolve, 0));
        await vi.advanceTimersByTimeAsync(stepMs);
      }
      const res = await pending;
      const body = (await res.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      return body.result;
    } finally {
      vi.useRealTimers();
    }
  }

  function parsed(result: { content: Array<{ text: string }> }): Record<string, unknown> {
    return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
  }

  it("tools/list に get_device_log が出る (Google IdP セッション + mcp.write)", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).toContain("get_device_log");
  });

  it("tools/list から get_device_log を落とす (mcp.read だけのセッション)", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt({ scope: "mcp.read" });
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).not.toContain("get_device_log");
  });

  it("成功: get_log を送り、届いた command_result を device_id 付きで返す", async () => {
    let resultPolls = 0;
    const { fetcher, calls } = mockRecorder((req) => {
      if (req.method === "POST") {
        return new Response(JSON.stringify({ id: "cmd-1", delivered: 1 }), { status: 202 });
      }
      resultPolls += 1;
      // 1 回目はまだ結果なし (recorder 404) → 2 回目で届く
      if (resultPolls === 1) return new Response("{}", { status: 404 });
      return new Response(
        JSON.stringify({
          payload: {
            text: "boot ok\nwifi connected\n",
            bytes: 24,
            total_bytes: 4096,
            truncated: true,
            uptime_ms: 123456,
          },
        }),
        { status: 200 },
      );
    });
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID, max_bytes: 1200 });

    expect(result.isError).toBe(false);
    expect(parsed(result)).toEqual({
      text: "boot ok\nwifi connected\n",
      bytes: 24,
      total_bytes: 4096,
      truncated: true,
      uptime_ms: 123456,
      device_id: DEVICE_ID,
    });
    // command は tenant scope の path に action:get_log + max_bytes で送られる
    expect(calls[0]!.url).toBe(
      `https://alc-recorder.internal/tenants/${TENANT_ID}/devices/${DEVICE_ID}/command`,
    );
    expect(JSON.parse(calls[0]!.body)).toEqual({
      payload: { action: "get_log", max_bytes: 1200 },
    });
    expect(calls[1]!.url).toBe(
      `https://alc-recorder.internal/tenants/${TENANT_ID}/commands/cmd-1/result`,
    );
    expect(resultPolls).toBe(2);
  });

  it("max_bytes 省略時は 3000 で送る", async () => {
    const { fetcher, calls } = mockRecorder((req) =>
      req.method === "POST"
        ? new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 })
        : new Response(JSON.stringify({ payload: { text: "x", bytes: 1 } }), { status: 200 }),
    );
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID });
    expect(result.isError).toBe(false);
    expect(JSON.parse(calls[0]!.body)).toEqual({
      payload: { action: "get_log", max_bytes: 3000 },
    });
  });

  it("max_bytes が範囲外なら呼ぶ前に弾く", async () => {
    const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 200 }));
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID, max_bytes: 3801 });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("max_bytes must be an integer in [1, 3800]");
    expect(calls).toHaveLength(0);
  });

  it("offset を渡すとそのまま command に載せる (省略時は載せない)", async () => {
    const { fetcher, calls } = mockRecorder((req) =>
      req.method === "POST"
        ? new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 })
        : new Response(
            JSON.stringify({ payload: { text: "x\n", bytes: 2, total_bytes: 9000, offset: 3800 } }),
            { status: 200 },
          ),
    );
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID, offset: 3800 });
    expect(result.isError).toBe(false);
    expect(JSON.parse(calls[0]!.body)).toEqual({
      payload: { action: "get_log", max_bytes: 3000, offset: 3800 },
    });
    expect(parsed(result)).toMatchObject({ offset: 3800, total_bytes: 9000 });
  });

  it.each([-1, 1.5, "10"])("offset が非負の整数でなければ呼ぶ前に弾く (%s)", async (offset) => {
    const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 200 }));
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID, offset });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("offset must be a non-negative integer");
    expect(calls).toHaveLength(0);
  });

  it("device_not_connected: recorder が 404 を返したら待たずに返す", async () => {
    const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 404 }));
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID });
    expect(result.isError).toBe(false);
    expect(parsed(result)).toEqual({ device_id: DEVICE_ID, error: "device_not_connected" });
    expect(calls).toHaveLength(1); // POST のみ、結果ポーリングはしない
  });

  it("timeout: 8 秒のあいだ結果が届かなければ timeout", async () => {
    let resultPolls = 0;
    const { fetcher } = mockRecorder((req) => {
      if (req.method === "POST") {
        return new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 });
      }
      resultPolls += 1;
      return new Response("{}", { status: 404 });
    });
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID });
    expect(result.isError).toBe(false);
    expect(parsed(result)).toEqual({ device_id: DEVICE_ID, error: "timeout" });
    expect(resultPolls).toBe(16); // 500ms 間隔 × 8s
  });

  it("unsupported_firmware: 旧 firmware の空 ack ({}) は text が無いので区別する", async () => {
    const { fetcher } = mockRecorder((req) =>
      req.method === "POST"
        ? new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 })
        : new Response(JSON.stringify({ payload: {} }), { status: 200 }),
    );
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: DEVICE_ID });
    expect(result.isError).toBe(false);
    expect(parsed(result)).toEqual({ device_id: DEVICE_ID, error: "unsupported_firmware" });
  });

  it("他テナントの device_id は device_not_found (recorder へ届かない)", async () => {
    const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 202 }));
    const env = logEnv(fetcher);
    const result = await callDeviceTool(env, { device_id: OTHER_TENANT_DEVICE_ID });
    expect(result.isError).toBe(false);
    expect(parsed(result)).toEqual({
      device_id: OTHER_TENANT_DEVICE_ID,
      error: "device_not_found",
    });
    expect(calls).toHaveLength(0);
  });

  it("allowlist 外の subject は issue_dev_token と同じエラー型で拒否する", async () => {
    const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 202 }));
    const env = logEnv(fetcher);
    const jwt = await googleUserJwt({ email: "someone-else@example.com" });
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "get_device_log", arguments: { device_id: DEVICE_ID } },
      }),
      env,
    );
    const body = (await res.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0]!.text).toContain("not_in_allowlist");
    expect(calls).toHaveLength(0);
  });

  // ──────────────────────────────────────────────────────────────────────
  // ota_device (issue #535) — 機種の公式 firmware URL で ota command を送り、
  // 進捗 (command_result) を 2 秒間隔・最大 90 秒待つ。URL は入力に無い。
  // ──────────────────────────────────────────────────────────────────────
  describe("kiosk_command / kiosk_command_result (Refs ippoan/alc-app-s3#352)", () => {
    const KIOSK = "alarm-0123456789abcdef";
    const kiosk = (env: Env, args: Record<string, unknown>, steps = 24) =>
      callDeviceTool(env, args, { tool: "kiosk_command", stepMs: 1000, steps });

    it("★ 命令を送り、done の返事を device_id と id 付きで返す (途中経過は待ち続ける)", async () => {
      let polls = 0;
      const { fetcher, calls } = mockRecorder((req) => {
        if (req.method === "POST") return new Response(JSON.stringify({ id: "k-1", sent: 1 }), { status: 202 });
        polls += 1;
        if (polls === 1) return new Response("{}", { status: 404 });
        if (polls === 2) {
          return new Response(JSON.stringify({ payload: { done: false, stage: "waiting_finger" } }), { status: 200 });
        }
        return new Response(
          JSON.stringify({ payload: { done: true, ok: true, op: "vein_info", result: { users: 1 }, device_id: "x" } }),
          { status: 200 },
        );
      });
      const result = await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "vein_info", args: { a: 1 } });
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual({ done: true, ok: true, op: "vein_info", result: { users: 1 }, id: "k-1", device_id: KIOSK });
      expect(new URL(calls[0]!.url).pathname).toBe(`/tenants/${TENANT_ID}/kiosk-command`);
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "vein_info", args: { a: 1 } });
      expect(new URL(calls[1]!.url).pathname).toBe(`/tenants/${TENANT_ID}/commands/k-1/result`);
    });

    it("返事が来なければ最後の途中経過と timed_out を返す。wait_ms 0 は送るだけ", async () => {
      const { fetcher } = mockRecorder((req) =>
        req.method === "POST"
          ? new Response(JSON.stringify({ id: "k-2", sent: 1 }), { status: 202 })
          : new Response(JSON.stringify({ payload: { done: false, stage: "waiting_finger" } }), { status: 200 }),
      );
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "vein_verify", wait_ms: 3000 }))).toEqual({
        id: "k-2",
        device_id: KIOSK,
        timed_out: true,
        last: { done: false, stage: "waiting_finger" },
      });
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "hello", wait_ms: 0 }))).toEqual({
        id: "k-2",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
    });

    it("全キオスク宛て (*) は待てるだけ待って集まった返事を返す", async () => {
      const answers = { devices: { [KIOSK]: { done: true, ok: true, op: "hello" } } };
      const { fetcher } = mockRecorder((req) =>
        req.method === "POST"
          ? new Response(JSON.stringify({ id: "k-3", sent: 2 }), { status: 202 })
          : new Response(JSON.stringify({ payload: answers }), { status: 200 }),
      );
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: "*", op: "hello", wait_ms: 2000 }))).toEqual({
        id: "k-3",
        device_id: "*",
        sent: 2,
        answers,
      });
    });

    it("firmware_update を送れる (長いので wait_ms 0 で id だけ返し、結果は kiosk_command_result で取る)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-ota", sent: 2 }), { status: 202 }));
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "firmware_update", wait_ms: 0 }))).toEqual({
        id: "k-ota",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "firmware_update", args: {} });
    });

    it("vein_add_finger を送れる (その人の指をこの端末で撮り直させる)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-add", sent: 1 }), { status: 202 }));
      const args = { employee_id: "0f8fad5b-d9cb-469f-a165-70867728950e" };
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "vein_add_finger", args, wait_ms: 0 }))).toEqual({
        id: "k-add",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "vein_add_finger", args });
    });

    it("vein_study_check を送れる (id の枠の覚えを照らす。書き換えない)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-study", sent: 1 }), { status: 202 }));
      const args = { id: 3 };
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "vein_study_check", args, wait_ms: 0 }))).toEqual({
        id: "k-study",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "vein_study_check", args });
    });

    it.each(["vein_study_prune", "vein_relearn_reset"])("%s を送れる (id の枠の覚えを手入れする。管理画面のボタンと同じ)", async (op) => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-prune", sent: 1 }), { status: 202 }));
      const args = { id: 11 };
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op, args, wait_ms: 0 }))).toEqual({
        id: "k-prune",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op, args });
    });

    it("page_update を送れる (管理者の「画面を更新」と同じ。新しい版へ読み込み直させる)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-page", sent: 1 }), { status: 202 }));
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "page_update", wait_ms: 0 }))).toEqual({
        id: "k-page",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "page_update", args: {} });
    });

    it("log_upload を送れる (溜めた行を今すぐ R2 へ上げさせる)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response(JSON.stringify({ id: "k-log", sent: 1 }), { status: 202 }));
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "log_upload", wait_ms: 0 }))).toEqual({
        id: "k-log",
        device_id: KIOSK,
        timed_out: true,
        last: null,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "log_upload", args: {} });
    });

    it("windows_log を送れる (48 時間ちょうどまで。ログの中身は返事に載らず件数だけ)", async () => {
      const answer = { done: true, ok: true, result: { count: 12, truncated: false } };
      const { fetcher, calls } = mockRecorder((req) =>
        req.method === "POST"
          ? new Response(JSON.stringify({ id: "k-win", sent: 1 }), { status: 202 })
          : new Response(JSON.stringify({ payload: answer }), { status: 200 }),
      );
      const from = 1_798_000_000_000;
      const args = { from_ms: from, to_ms: from + 48 * 3_600_000 };
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: KIOSK, op: "windows_log", args }))).toEqual({
        ...answer,
        id: "k-win",
        device_id: KIOSK,
      });
      expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: KIOSK, op: "windows_log", args });
    });

    const WIN_FROM = 1_798_000_000_000;
    it.each<[string, string, unknown]>([
      ["48 時間 + 1ms", KIOSK, { from_ms: WIN_FROM, to_ms: WIN_FROM + 48 * 3_600_000 + 1 }],
      ["from = to", KIOSK, { from_ms: WIN_FROM, to_ms: WIN_FROM }],
      ["from > to", KIOSK, { from_ms: WIN_FROM + 1, to_ms: WIN_FROM }],
      ["from が小数", KIOSK, { from_ms: WIN_FROM + 0.5, to_ms: WIN_FROM + 1000 }],
      ["to が小数", KIOSK, { from_ms: WIN_FROM, to_ms: WIN_FROM + 1000.5 }],
      ["from が文字列", KIOSK, { from_ms: String(WIN_FROM), to_ms: WIN_FROM + 1000 }],
      ["to が文字列", KIOSK, { from_ms: WIN_FROM, to_ms: String(WIN_FROM + 1000) }],
      ["from が無い", KIOSK, { to_ms: WIN_FROM }],
      ["to が無い", KIOSK, { from_ms: WIN_FROM }],
      ["args が無い", KIOSK, undefined],
      ["from が負", KIOSK, { from_ms: -1, to_ms: 1000 }],
      ["全キオスク宛て (*)", "*", { from_ms: WIN_FROM, to_ms: WIN_FROM + 1000 }],
    ])("windows_log: %s は isError (recorder を呼ばない)", async (_name, deviceId, args) => {
      const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 202 }));
      const result = await kiosk(logEnv(fetcher), { device_id: deviceId, op: "windows_log", args });
      expect(result.isError).toBe(true);
      expect(result.content[0]!.text).toContain("windows_log");
      expect(calls).toHaveLength(0);
    });

    it("キオスクが居ない・recorder が無い・recorder のエラーはそのまま返す", async () => {
      const none = mockRecorder(() => new Response("{}", { status: 404 }));
      expect(parsed(await kiosk(logEnv(none.fetcher), { device_id: KIOSK, op: "hello" }))).toEqual({
        device_id: KIOSK,
        error: "kiosk_not_connected",
      });
      expect(parsed(await kiosk(logEnv(undefined), { device_id: KIOSK, op: "hello" }))).toEqual({
        device_id: KIOSK,
        error: "recorder_unavailable",
      });
      const broken = mockRecorder(() => new Response("{}", { status: 500 }));
      expect(parsed(await kiosk(logEnv(broken.fetcher), { device_id: KIOSK, op: "hello" }))).toEqual({
        device_id: KIOSK,
        error: "recorder_error",
        status: 500,
      });
      const pollFails = mockRecorder((req) =>
        req.method === "POST"
          ? new Response(JSON.stringify({ id: "k-4", sent: 1 }), { status: 202 })
          : new Response("{}", { status: 503 }),
      );
      expect(parsed(await kiosk(logEnv(pollFails.fetcher), { device_id: KIOSK, op: "hello" }))).toEqual({
        device_id: KIOSK,
        id: "k-4",
        error: "recorder_error",
        status: 503,
      });
    });

    it("recorder が id・sent を返さなくても落ちない", async () => {
      const { fetcher } = mockRecorder((req) =>
        req.method === "POST" ? new Response("{}", { status: 202 }) : new Response("{}", { status: 404 }),
      );
      expect(parsed(await kiosk(logEnv(fetcher), { device_id: "*", op: "hello", wait_ms: 1000 }))).toEqual({
        id: "",
        device_id: "*",
        sent: 0,
        answers: null,
      });
    });

    it("引数が外れていれば isError (recorder を呼ばない)", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 202 }));
      for (const args of [
        { op: "hello" },
        { device_id: "x".repeat(129), op: "hello" },
        { device_id: KIOSK, op: "rm_rf" },
        { device_id: KIOSK, op: "hello", args: [1] },
        { device_id: KIOSK, op: "hello", wait_ms: 110_001 },
        { device_id: KIOSK, op: "hello", wait_ms: 1.5 },
      ]) {
        expect((await kiosk(logEnv(fetcher), args)).isError).toBe(true);
      }
      expect(calls).toHaveLength(0);
    });

    it("kiosk_command_result: 返事・未着・エラーを返す", async () => {
      let status = 200;
      const { fetcher } = mockRecorder(() =>
        status === 200
          ? new Response(JSON.stringify({ payload: { done: true } }), { status: 200 })
          : new Response("{}", { status }),
      );
      const get = (args: Record<string, unknown>) =>
        callDeviceTool(logEnv(fetcher), args, { tool: "kiosk_command_result", stepMs: 1 });
      expect(parsed(await get({ id: "k-1" }))).toEqual({ id: "k-1", payload: { done: true } });
      status = 404;
      expect(parsed(await get({ id: "k-1" }))).toEqual({ id: "k-1", pending: true });
      status = 500;
      expect(parsed(await get({ id: "k-1" }))).toEqual({ id: "k-1", error: "recorder_error", status: 500 });
      expect((await get({})).isError).toBe(true);
    });
  });

  describe("ota_device", () => {
    /** 2 秒 × 最大 60 回 = 120 秒ぶん進める (90 秒の待ちを越える)。 */
    const OTA = { tool: "ota_device", stepMs: 2000, steps: 60 };
    const HUB_APP_URL = DEVICE_KINDS["cores3"]!.appUrl;

    /** POST には cmd-1 を返し、結果の GET には `results` を順に返す (尽きたら最後を繰り返す)。 */
    function otaRecorder(results: Array<() => Response>) {
      let polls = 0;
      const rec = mockRecorder((req) => {
        if (req.method === "POST") {
          return new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 });
        }
        polls += 1;
        return results[Math.min(polls, results.length) - 1]!();
      });
      return { ...rec, polls: () => polls };
    }
    /** recorder 404 = 端末がまだ結果を push していない。 */
    const notYet = () => new Response("{}", { status: 404 });
    const progress = (payload: unknown) => () =>
      new Response(JSON.stringify({ payload }), { status: 200 });

    function toolsCallReq(jwt: string, args: Record<string, unknown>): Promise<Request> {
      return authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ota_device", arguments: args },
      });
    }

    it("tools/list: mcp.write には出て URL の入力を持たない / mcp.read だけのセッションには出ない", async () => {
      const { env } = envWithKv();
      const list = async (scope?: string) => {
        const jwt = await googleUserJwt(scope ? { scope } : {});
        const res = await handleMcpTools(
          await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
          env,
        );
        const body = (await res.json()) as {
          result: {
            tools: Array<{ name: string; inputSchema: { properties: Record<string, unknown> } }>;
          };
        };
        return body.result.tools;
      };
      const ota = (await list()).find((t) => t.name === "ota_device");
      expect(Object.keys(ota!.inputSchema.properties).sort()).toEqual(["channel", "device_id"]);
      expect((await list("mcp.read")).map((t) => t.name)).not.toContain("ota_device");
    });

    it("mcp.read だけのセッションは tools/call も拒否する (recorder へ届かない)", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const jwt = await googleUserJwt({ scope: "mcp.read" });
      const res = await handleMcpTools(await toolsCallReq(jwt, { device_id: DEVICE_ID }), env);
      const body = (await res.json()) as { error: { code: number; message: string } };
      expect(body.error.code).toBe(-32000);
      expect(body.error.message).toContain("mcp.write required");
      expect(rec.calls).toHaveLength(0);
    });

    it("allowlist 外の subject は issue_dev_token と同じエラー型で拒否する", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const jwt = await googleUserJwt({ email: "someone-else@example.com" });
      const res = await handleMcpTools(await toolsCallReq(jwt, { device_id: DEVICE_ID }), env);
      const body = (await res.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(body.result.isError).toBe(true);
      expect(body.result.content[0]!.text).toContain("not_in_allowlist");
      expect(rec.calls).toHaveLength(0);
    });

    it("prod: 機種の appUrl で {action:\"ota\", url} を送り、phase ok まで待つ", async () => {
      const rec = otaRecorder([
        notYet,
        progress({ phase: "write", received: 1, total: 2 }),
        progress({ phase: "ok" }),
      ]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);

      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        channel: "prod",
        url: HUB_APP_URL,
        phase: "ok",
        last: { phase: "ok" },
        timed_out: false,
      });
      expect(rec.calls[0]!.url).toBe(
        `https://alc-recorder.internal/tenants/${TENANT_ID}/devices/${DEVICE_ID}/command`,
      );
      expect(JSON.parse(rec.calls[0]!.body)).toEqual({
        payload: { action: "ota", url: HUB_APP_URL },
      });
      expect(rec.polls()).toBe(3);
    });

    it("dev: 機種の devAppUrl を送る", async () => {
      const devUrl = DEVICE_KINDS["cores3"]!.devAppUrl;
      expect(devUrl).toBeDefined();
      const rec = otaRecorder([progress({ phase: "ok" })]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID, channel: "dev" }, OTA);
      expect(parsed(result)).toMatchObject({
        channel: "dev",
        url: devUrl,
        phase: "ok",
        timed_out: false,
      });
      expect(JSON.parse(rec.calls[0]!.body)).toEqual({ payload: { action: "ota", url: devUrl } });
    });

    it("印刷ブリッジ・タイムカードは各機種の appUrl を送る", async () => {
      for (const [deviceId, kindName] of [
        [PRINT_DEVICE_ID, "atoms3-print"],
        [TIMECARD_DEVICE_ID, "timecard"],
      ] as const) {
        const url = DEVICE_KINDS[kindName]!.appUrl;
        const rec = otaRecorder([progress({ phase: "ok" })]);
        const env = logEnv(rec.fetcher);
        const result = await callDeviceTool(env, { device_id: deviceId }, OTA);
        expect(parsed(result)).toMatchObject({ device_id: deviceId, url, phase: "ok" });
        expect(JSON.parse(rec.calls[0]!.body)).toEqual({ payload: { action: "ota", url } });
      }
    });

    it("dev ビルドの無い機種で channel dev は dev_build_not_available (送らない)", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(
        env,
        { device_id: PRINT_DEVICE_ID, channel: "dev" },
        OTA,
      );
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual({
        device_id: PRINT_DEVICE_ID,
        channel: "dev",
        error: "dev_build_not_available",
      });
      expect(rec.calls).toHaveLength(0);
    });

    it("channel が prod / dev 以外なら呼ぶ前に弾く", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID, channel: "beta" }, OTA);
      expect(result.isError).toBe(true);
      expect(result.content[0]!.text).toContain("channel must be 'prod' or 'dev'");
      expect(rec.calls).toHaveLength(0);
    });

    it("他テナント・未登録の device_id は device_not_found (recorder へ届かない)", async () => {
      for (const deviceId of [OTHER_TENANT_DEVICE_ID, "device-example-unknown"]) {
        const rec = otaRecorder([notYet]);
        const env = logEnv(rec.fetcher);
        const result = await callDeviceTool(env, { device_id: deviceId }, OTA);
        expect(parsed(result)).toEqual({ device_id: deviceId, error: "device_not_found" });
        expect(rec.calls).toHaveLength(0);
      }
    });

    it("p4-gw は unsupported_device_kind (管理対象でも送らない)", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: GW_DEVICE_ID }, OTA);
      expect(parsed(result)).toEqual({ device_id: GW_DEVICE_ID, error: "unsupported_device_kind" });
      expect(rec.calls).toHaveLength(0);
    });

    it("device_not_connected: recorder が 404 を返したら待たずに返す", async () => {
      const { fetcher, calls } = mockRecorder(() => new Response("{}", { status: 404 }));
      const env = logEnv(fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);
      expect(parsed(result)).toEqual({ device_id: DEVICE_ID, error: "device_not_connected" });
      expect(calls).toHaveLength(1);
    });

    it("phase error で抜け、端末の payload を last に載せる", async () => {
      const last = { phase: "error", error: "http 404" };
      const rec = otaRecorder([progress(last)]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        channel: "prod",
        url: HUB_APP_URL,
        phase: "error",
        last,
        timed_out: false,
      });
      expect(rec.polls()).toBe(1);
    });

    it("90 秒で ok / error に届かなければ timed_out と最後の進捗を返す", async () => {
      const last = { phase: "write", received: 10, total: 100 };
      // phase の無い応答 (payload 無し・空 object) は phase を変えない
      const rec = otaRecorder([
        notYet,
        () => new Response("{}", { status: 200 }),
        progress({}),
        progress(last),
      ]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        channel: "prod",
        url: HUB_APP_URL,
        phase: "write",
        last,
        timed_out: true,
      });
      expect(rec.polls()).toBe(45); // 2 秒間隔 × 90 秒
    });

    it("90 秒のあいだ結果が 1 度も届かなければ phase pending・last null", async () => {
      const rec = otaRecorder([notYet]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);
      expect(parsed(result)).toMatchObject({ phase: "pending", last: null, timed_out: true });
    });

    it("進捗の取得で recorder が落ちたら command_id 付きで返す (後から追える)", async () => {
      const rec = otaRecorder([() => new Response("{}", { status: 500 })]);
      const env = logEnv(rec.fetcher);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, OTA);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        channel: "prod",
        url: HUB_APP_URL,
        error: "recorder_error",
        status: 500,
      });
    });
  });

  describe("list_firmware_devices / serial_ota_device (Vein Station のファーム更新)", () => {
    const STATION_ID = "alarm-0123456789abcdef";
    const STATUS_ROWS = [
      { device_id: STATION_ID, kind: "timecard", version: "1.2.3" },
      { device_id: DEVICE_ID, kind: "cores3", version: "0.9.0" },
      { device_id: "alarm-fedcba9876543210", kind: "printer" },
      { device_id: "alarm-1111111111111111" },
      null,
      "junk",
      [1],
    ];

    /** ota-status の GET には `status` を、serial-ota の POST には `post` を返す recorder。 */
    function fwRecorder(
      status: () => Response = () => new Response(JSON.stringify({ devices: STATUS_ROWS }), { status: 200 }),
      post: () => Response = () => new Response(JSON.stringify({ sent: 2 }), { status: 200 }),
    ) {
      return mockRecorder((req) => {
        if (req.method === "GET" && req.url.endsWith(`/tenants/${TENANT_ID}/ota-status`)) return status();
        if (req.method === "POST" && req.url.endsWith(`/tenants/${TENANT_ID}/serial-ota`)) return post();
        return new Response("unexpected", { status: 500 });
      });
    }

    async function call(
      env: Env,
      name: string,
      args: Record<string, unknown>,
      jwtOpts: { scope?: string; email?: string } = {},
    ): Promise<Record<string, unknown>> {
      const jwt = await googleUserJwt(jwtOpts);
      const res = await handleMcpTools(
        await authedReq(jwt, {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
        env,
      );
      return (await res.json()) as Record<string, unknown>;
    }
    function resultOf(body: Record<string, unknown>): { isError: boolean; content: Array<{ text: string }> } {
      return body["result"] as { isError: boolean; content: Array<{ text: string }> };
    }

    it("tools/list: mcp.read には list だけ、mcp.write には両方が出る", async () => {
      const { env } = envWithKv();
      const names = async (scope?: string) => {
        const jwt = await googleUserJwt(scope ? { scope } : {});
        const res = await handleMcpTools(
          await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
          env,
        );
        const body = (await res.json()) as {
          result: { tools: Array<{ name: string; inputSchema: { required?: string[] } }> };
        };
        return body.result.tools;
      };
      const all = await names();
      expect(all.map((t) => t.name)).toEqual(
        expect.arrayContaining(["list_firmware_devices", "serial_ota_device"]),
      );
      expect(all.find((t) => t.name === "serial_ota_device")!.inputSchema.required).toEqual(["device_id"]);
      const readOnly = (await names("mcp.read")).map((t) => t.name);
      expect(readOnly).toContain("list_firmware_devices");
      expect(readOnly).not.toContain("serial_ota_device");
    });

    it("list: ota-status の行に登録簿のラベルを足す (無い端末は null、object でない要素は落とす)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const r = resultOf(await call(env, "list_firmware_devices", {}, { scope: "mcp.read" }));
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual({
        devices: [
          { device_id: STATION_ID, kind: "timecard", version: "1.2.3", label: null },
          { device_id: DEVICE_ID, kind: "cores3", version: "0.9.0", label: "example-hub" },
          { device_id: "alarm-fedcba9876543210", kind: "printer", label: null },
          { device_id: "alarm-1111111111111111", label: null },
        ],
      });
      expect(rec.calls).toHaveLength(1);
      expect(rec.calls[0]!.method).toBe("GET");
    });

    it("list: Vein Station は鍵の名前 (日報と同じ) で引く — ota-status の alarm-<fp> を alarm:<fp> に揃える", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const kv = env.AUTH_CONFIG as unknown as KVNamespace;
      await kv.put(`alarmkeys:${TENANT_ID}`, JSON.stringify(["0123456789abcdef", "1111111111111111"]));
      await kv.put(
        "alarmkey:0123456789abcdef",
        JSON.stringify({ pubkey: "pk", tenant_id: TENANT_ID, label: "example-station", usage: "kiosk", created_at: 1 }),
      );
      // 索引が指していても他テナントの鍵の名前は付けない
      await kv.put(
        "alarmkey:1111111111111111",
        JSON.stringify({ pubkey: "pk", tenant_id: "tenant-uuid-other", label: "other", usage: "kiosk", created_at: 1 }),
      );
      const out = parsed(resultOf(await call(env, "list_firmware_devices", {})));
      const byId = Object.fromEntries(
        (out["devices"] as Array<Record<string, unknown>>).map((d) => [d["device_id"], d["label"]]),
      );
      expect(byId).toEqual({
        [STATION_ID]: "example-station",
        [DEVICE_ID]: "example-hub",
        "alarm-fedcba9876543210": null,
        "alarm-1111111111111111": null,
      });
    });

    it("list: 登録簿が読めなくても一覧は出す (label は全部 null)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      (env.AUTH_CONFIG as unknown as { list: () => never }).list = () => {
        throw new Error("kv down");
      };
      const out = parsed(resultOf(await call(env, "list_firmware_devices", {})));
      const devices = out["devices"] as Array<Record<string, unknown>>;
      expect(devices).toHaveLength(4);
      expect(devices.every((d) => d["label"] === null)).toBe(true);
    });

    it("list: ota-status が取れない・形が違うは error を返す", async () => {
      const failing = logEnv(fwRecorder(() => new Response("x", { status: 503 })).fetcher);
      expect(parsed(resultOf(await call(failing, "list_firmware_devices", {})))).toEqual({
        error: "recorder_error",
        status: 503,
      });
      const broken = logEnv(fwRecorder(() => new Response("not json", { status: 200 })).fetcher);
      expect(parsed(resultOf(await call(broken, "list_firmware_devices", {})))).toEqual({
        error: "invalid_response",
      });
      const noBinding = logEnv(undefined);
      expect(parsed(resultOf(await call(noBinding, "list_firmware_devices", {})))).toEqual({
        error: "recorder_unavailable",
      });
    });

    it("list: allowlist 外は拒否 (recorder へ届かない)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const r = resultOf(await call(env, "list_firmware_devices", {}, { email: "someone-else@example.com" }));
      expect(r.isError).toBe(true);
      expect(r.content[0]!.text).toContain("not_in_allowlist");
      expect(rec.calls).toHaveLength(0);
    });

    describe("env_sensor_history (環境センサーの履歴)", () => {
      const END = Date.parse("2026-12-31T18:00:00+09:00");
      function sensorEnv() {
        const env = logEnv(undefined);
        const rpc = {
          devices: vi.fn(async () => [
            { id: "00000000000a", name: "釧路", last_seen_at: 1 },
            { id: "00000000000b", name: "帯広", last_seen_at: null },
          ]),
          history: vi.fn(async (_t: string, id: string) =>
            id === "00000000000a" ? ([[END - 1_800_000, 19.1, 50, null]] as Array<[number, number, number, null]>) : null,
          ),
        };
        env.ENV_SENSOR = rpc;
        return { env, rpc };
      }

      it("既定は全台・直近 24 時間・30 分ごと。時刻は JST", async () => {
        const { env, rpc } = sensorEnv();
        const before = Date.now();
        expect(parsed(resultOf(await call(env, "env_sensor_history", {})))).toEqual({
          columns: ["time_jst", "temperature_c", "humidity_pct", "pressure_hpa"],
          devices: [
            { id: "00000000000a", name: "釧路", rows: [["2026-12-31 17:30", 19.1, 50, null]] },
            { id: "00000000000b", name: "帯広", rows: [] },
          ],
        });
        const [tenant, id, from, to, step] = rpc.history.mock.calls[0] as unknown as [string, string, number, number, number];
        expect([tenant, id, to - from, step]).toEqual([TENANT_ID, "00000000000a", 86_400_000, 1_800_000]);
        expect(to).toBeGreaterThanOrEqual(before);
      });

      it("端末 (名前か id)・期間・間隔を選べる。知らない端末は一覧を添えて返す", async () => {
        const one = sensorEnv();
        await call(one.env, "env_sensor_history", { device: "帯広", hours: 1, step_minutes: 1, end: "2026-12-31T18:00:00+09:00" });
        expect(one.rpc.history.mock.calls).toEqual([[TENANT_ID, "00000000000b", END - 3_600_000, END, 60_000]]);
        const byId = sensorEnv();
        await call(byId.env, "env_sensor_history", { device: "00000000000b" });
        expect(byId.rpc.history.mock.calls.map((c) => c[1])).toEqual(["00000000000b"]);
        expect(parsed(resultOf(await call(sensorEnv().env, "env_sensor_history", { device: "札幌" })))).toEqual({
          error: "device_not_found",
          devices: [{ id: "00000000000a", name: "釧路" }, { id: "00000000000b", name: "帯広" }],
        });
      });

      it("引数の形・行数の上限・allowlist を確かめ、binding が無ければ error", async () => {
        const { env, rpc } = sensorEnv();
        for (const bad of [{ device: 1 }, { hours: 0 }, { hours: 745 }, { step_minutes: 0.5 }, { hours: 744, step_minutes: 1 }, { end: "2026-12-31" }]) {
          expect(resultOf(await call(env, "env_sensor_history", bad)).isError, JSON.stringify(bad)).toBe(true);
        }
        const denied = resultOf(await call(env, "env_sensor_history", {}, { email: "someone-else@example.com" }));
        expect(denied.content[0]!.text).toContain("not_in_allowlist");
        expect(rpc.devices).not.toHaveBeenCalled();
        expect(parsed(resultOf(await call(logEnv(undefined), "env_sensor_history", {})))).toEqual({ error: "env_sensor_unavailable" });
      });
    });

    describe("vein_station_log (診断ログの読み出し)", () => {
      const LOG = { device_id: "alarm:0123456789abcdef", objects: 1, lines: ["12/11 10:00:00.000 EVT x"], truncated: false };
      function logRecorder(res: () => Response = () => new Response(JSON.stringify(LOG), { status: 200 })) {
        return mockRecorder((req) =>
          req.method === "GET" && req.url.includes(`/tenants/${TENANT_ID}/device-log?`)
            ? res()
            : new Response("unexpected", { status: 500 }),
        );
      }

      it("tools/list: mcp.read にも出る", async () => {
        const { env } = envWithKv();
        const jwt = await googleUserJwt({ scope: "mcp.read" });
        const res = await handleMcpTools(
          await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
          env,
        );
        const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
        expect(body.result.tools.map((t) => t.name)).toContain("vein_station_log");
      });

      it("既定 30 分・alarm- を alarm: に直して recorder を呼び、返り値はそのまま", async () => {
        const rec = logRecorder();
        const env = logEnv(rec.fetcher);
        const before = Date.now();
        const r = resultOf(
          await call(env, "vein_station_log", { device_id: "alarm-0123456789ABCDEF" }, { scope: "mcp.read" }),
        );
        expect(r.isError).toBe(false);
        expect(parsed(r)).toEqual(LOG);
        const url = new URL(rec.calls[0]!.url);
        expect(url.searchParams.get("device")).toBe("alarm:0123456789abcdef");
        const since = Number(url.searchParams.get("since_ms"));
        expect(since).toBeGreaterThanOrEqual(before - 30 * 60_000);
        expect(since).toBeLessThanOrEqual(Date.now() - 30 * 60_000);
        expect(url.searchParams.has("grep")).toBe(false);
        expect(url.searchParams.has("limit")).toBe(false);
      });

      it("minutes・grep・limit を渡す", async () => {
        const rec = logRecorder();
        const env = logEnv(rec.fetcher);
        await call(env, "vein_station_log", {
          device_id: "alarm:0123456789abcdef",
          minutes: 1440,
          grep: "FP verify",
          limit: 50,
        });
        const url = new URL(rec.calls[0]!.url);
        expect(url.searchParams.get("grep")).toBe("FP verify");
        expect(url.searchParams.get("limit")).toBe("50");
        expect(Date.now() - Number(url.searchParams.get("since_ms"))).toBeGreaterThanOrEqual(1440 * 60_000);
      });

      it("入力が不正なら recorder へ届かず error", async () => {
        const rec = logRecorder();
        const env = logEnv(rec.fetcher);
        const bad: Array<Record<string, unknown>> = [
          {},
          { device_id: "alarm:xyz" },
          { device_id: "alarm:0123456789abcdef", minutes: 0 },
          { device_id: "alarm:0123456789abcdef", minutes: 1441 },
          { device_id: "alarm:0123456789abcdef", minutes: "30" },
          { device_id: "alarm:0123456789abcdef", limit: 5001 },
          { device_id: "alarm:0123456789abcdef", limit: "5" },
          { device_id: "alarm:0123456789abcdef", grep: 1 },
        ];
        for (const args of bad) {
          const r = resultOf(await call(env, "vein_station_log", args));
          expect(r.isError, JSON.stringify(args)).toBe(true);
        }
        expect(rec.calls).toHaveLength(0);
      });

      it("recorder の失敗は {error, status, body} で返す", async () => {
        const args = { device_id: "alarm:0123456789abcdef" };
        const failing = logEnv(logRecorder(() => new Response('{"error":"invalid_device"}', { status: 400 })).fetcher);
        expect(parsed(resultOf(await call(failing, "vein_station_log", args)))).toEqual({
          error: "recorder_error",
          status: 400,
          body: '{"error":"invalid_device"}',
        });
        const broken = logEnv(logRecorder(() => new Response("not json", { status: 200 })).fetcher);
        expect(parsed(resultOf(await call(broken, "vein_station_log", args)))).toEqual({ error: "invalid_response" });
        const unreadable = logEnv(
          logRecorder(() => {
            const res = new Response("x", { status: 502 });
            res.text = () => Promise.reject(new Error("boom"));
            return res;
          }).fetcher,
        );
        expect(parsed(resultOf(await call(unreadable, "vein_station_log", args)))).toEqual({
          error: "recorder_error",
          status: 502,
          body: "",
        });
        expect(parsed(resultOf(await call(logEnv(undefined), "vein_station_log", args)))).toEqual({
          error: "recorder_unavailable",
        });
      });

      it("allowlist 外は拒否 (recorder へ届かない)", async () => {
        const rec = logRecorder();
        const env = logEnv(rec.fetcher);
        const r = resultOf(
          await call(env, "vein_station_log", { device_id: "alarm:0123456789abcdef" }, { email: "someone-else@example.com" }),
        );
        expect(r.isError).toBe(true);
        expect(r.content[0]!.text).toContain("not_in_allowlist");
        expect(rec.calls).toHaveLength(0);
      });
    });

    it("serial: timecard は timecard-station で、device_id 付きで送り、その端末の行を返す", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const r = resultOf(await call(env, "serial_ota_device", { device_id: STATION_ID }));
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual({
        device_id: STATION_ID,
        target: "timecard-station",
        sent: 2,
        device: { device_id: STATION_ID, kind: "timecard", version: "1.2.3" },
      });
      expect(rec.calls.map((c) => c.method)).toEqual(["GET", "POST"]);
      expect(JSON.parse(rec.calls[1]!.body)).toEqual({ target: "timecard-station", device_id: STATION_ID });
    });

    it("serial: cores3 は cores3 で送る / recorder が sent を返さなければ 0", async () => {
      const rec = fwRecorder(undefined, () => new Response("{}", { status: 200 }));
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: DEVICE_ID })));
      expect(out).toMatchObject({ device_id: DEVICE_ID, target: "cores3", sent: 0 });
      expect(JSON.parse(rec.calls[1]!.body)).toEqual({ target: "cores3", device_id: DEVICE_ID });
    });

    it("serial: mcp.read だけのセッションは拒否 (recorder へ届かない)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const body = await call(env, "serial_ota_device", { device_id: STATION_ID }, { scope: "mcp.read" });
      const err = body["error"] as { code: number; message: string };
      expect(err.code).toBe(-32000);
      expect(err.message).toContain("mcp.write required");
      expect(rec.calls).toHaveLength(0);
    });

    it("serial: allowlist 外は拒否 (recorder へ届かない)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const r = resultOf(
        await call(env, "serial_ota_device", { device_id: STATION_ID }, { email: "someone-else@example.com" }),
      );
      expect(r.isError).toBe(true);
      expect(r.content[0]!.text).toContain("not_in_allowlist");
      expect(rec.calls).toHaveLength(0);
    });

    it.each([
      ["欠落", {}],
      ["空文字", { device_id: "" }],
      ["形違い (スラッシュ)", { device_id: "alarm-0123/../x" }],
      ["長すぎる", { device_id: "a".repeat(65) }],
      ["文字列でない", { device_id: 12 }],
    ])("serial: device_id %s は送らずに拒否", async (_label, args) => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const r = resultOf(await call(env, "serial_ota_device", args));
      expect(r.isError).toBe(true);
      expect(r.content[0]!.text).toContain("device_id");
      expect(rec.calls).toHaveLength(0);
    });

    it("serial: 報告の無い端末は no_report (送らない)", async () => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: "alarm-9999999999999999" })));
      expect(out).toEqual({ device_id: "alarm-9999999999999999", error: "no_report" });
      expect(rec.calls.map((c) => c.method)).toEqual(["GET"]);
    });

    it.each([
      ["知らない kind", "alarm-fedcba9876543210"],
      ["kind が無い", "alarm-1111111111111111"],
    ])("serial: %s は unknown_kind (送らない)", async (_label, id) => {
      const rec = fwRecorder();
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: id })));
      expect(out).toMatchObject({ device_id: id, error: "unknown_kind" });
      expect(rec.calls.map((c) => c.method)).toEqual(["GET"]);
    });

    it("serial: kind がプロトタイプの名前でも unknown_kind", async () => {
      const rec = fwRecorder(
        () => new Response(JSON.stringify({ devices: [{ device_id: STATION_ID, kind: "toString" }] }), { status: 200 }),
      );
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: STATION_ID })));
      expect(out).toMatchObject({ error: "unknown_kind" });
      expect(rec.calls.map((c) => c.method)).toEqual(["GET"]);
    });

    it.each([
      ["200 以外", () => new Response("x", { status: 500 }), { error: "recorder_error", status: 500 }],
      ["JSON でない", () => new Response("<html>", { status: 200 }), { error: "invalid_response" }],
      ["devices が配列でない", () => new Response(JSON.stringify({ devices: {} }), { status: 200 }), { error: "invalid_response" }],
    ])("serial: ota-status が %s なら送らない (fail-closed)", async (_label, status, expected) => {
      const rec = fwRecorder(status);
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: STATION_ID })));
      expect(out).toEqual({ device_id: STATION_ID, ...expected });
      expect(rec.calls.map((c) => c.method)).toEqual(["GET"]);
    });

    it("serial: recorder binding が無ければ recorder_unavailable (送らない)", async () => {
      const env = logEnv(undefined);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: STATION_ID })));
      expect(out).toEqual({ device_id: STATION_ID, error: "recorder_unavailable" });
    });

    it("serial: serial-ota の POST が失敗したら recorder_error を返す", async () => {
      const rec = fwRecorder(undefined, () => new Response("x", { status: 502 }));
      const env = logEnv(rec.fetcher);
      const out = parsed(resultOf(await call(env, "serial_ota_device", { device_id: STATION_ID })));
      expect(out).toEqual({
        device_id: STATION_ID,
        target: "timecard-station",
        error: "recorder_error",
        status: 502,
      });
    });
  });

  describe("create_test_record", () => {
    /** 機体の答え 500ms × 16 + 行の待ち 1.5 秒 × 10 を越えるぶん進める。 */
    const TR = { tool: "create_test_record", stepMs: 500, steps: 80 };
    const ROW = {
      id: "row-1",
      tenant_id: TENANT_ID,
      device_id: "alarm:0123456789abcdef",
      kind: "test",
      payload: { type: "test", command_id: "cmd-1" },
      seq: 7,
      session_id: null,
      via_device_id: DEVICE_ID,
      machine_id: "alarm:0123456789abcdef",
      recorded_at: "2026-10-25T00:00:00Z",
      created_at: "2026-10-25T00:00:01Z",
    };

    /** POST には cmd-1 を返し、結果の GET には `answer` を返す (null なら 404 = まだ)。 */
    function trRecorder(answer: unknown) {
      return mockRecorder((req) => {
        if (req.method === "POST") return new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 });
        return answer === null
          ? new Response("{}", { status: 404 })
          : new Response(JSON.stringify({ payload: answer }), { status: 200 });
      });
    }

    /** tenant 解決は既存の応答、backend の一覧は `lists` を順に返す (尽きたら最後を繰り返す)。 */
    function trEnv(recorder: unknown, lists: Array<() => Response>) {
      const env = logEnv(recorder);
      // 一覧 (`GET /api/hub/measurements`、表の rpc の行) は alc-people の binding へ行く (W9、Cloud Run 退避は撤去)。
      env.ALC_PEOPLE = {
        fetch: (input: RequestInfo, init?: RequestInit) => globalThis.fetch(input, init),
      } as unknown as Fetcher;
      const backend: Array<{ url: string; headers: Headers }> = [];
      globalThis.fetch = vi.fn(async (input: RequestInfo, init?: RequestInit) => {
        const req = new Request(input as string, init);
        if (new URL(req.url).pathname === "/api/hub/measurements") {
          backend.push({ url: req.url, headers: req.headers });
          return lists[Math.min(backend.length, lists.length) - 1]!();
        }
        return internalUserResponse();
      }) as typeof fetch;
      return { env, backend };
    }
    const list = (items: unknown[]) => () =>
      new Response(JSON.stringify({ items, limit: 20, offset: 0, has_more: false }), { status: 200 });

    it("★ test_record を送り、開発の軸の一覧から command_id の行を返す", async () => {
      const rec = trRecorder({ ok: true, seq: 7 });
      const { env, backend } = trEnv(rec.fetcher, [
        list([]),
        list([{ ...ROW, id: "row-0", payload: { type: "test", command_id: "cmd-0" } }, ROW]),
      ]);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID }, TR);
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        seq: 7,
        record: { ...ROW, is_dev: true },
        pending: false,
      });
      expect(JSON.parse(rec.calls[0]!.body)).toEqual({ payload: { action: "test_record" } });
      expect(backend).toHaveLength(2);
      const url = new URL(backend[0]!.url);
      expect(url.searchParams.get("kind")).toBe("test");
      expect(backend[0]!.headers.get("X-Device-Dev")).toBe("1");
      expect(backend[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(backend[0]!.headers.get("Authorization")).toBeNull();
    });

    it("command_id を渡すと読み返すだけ (機体へ送らない)。行がまだなら pending", async () => {
      const rec = trRecorder(null);
      const { env, backend } = trEnv(rec.fetcher, [list([])]);
      const result = await callDeviceTool(env, { device_id: DEVICE_ID, command_id: "cmd-9" }, TR);
      expect(parsed(result)).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-9",
        seq: null,
        record: null,
        pending: true,
      });
      expect(rec.calls).toHaveLength(0);
      expect(backend).toHaveLength(10);
    });

    it("機体の断り・旧ファーム・無応答は error で返し、一覧を読まない", async () => {
      for (const [answer, error] of [
        [{ ok: false, error: "busy" }, "busy"],
        [{ ok: false }, "device_error"],
        [{}, "unsupported_firmware"],
        [{ ok: true }, "unsupported_firmware"],
        [null, "timeout"],
      ] as const) {
        const rec = trRecorder(answer);
        const { env, backend } = trEnv(rec.fetcher, [list([ROW])]);
        const result = await callDeviceTool(env, { device_id: DEVICE_ID }, TR);
        expect(parsed(result)).toEqual({ device_id: DEVICE_ID, command_id: "cmd-1", error });
        expect(backend).toHaveLength(0);
      }
    });

    it("recorder が結果を返せなければ recorder_error (status つき)", async () => {
      const rec = mockRecorder((req) =>
        req.method === "POST"
          ? new Response(JSON.stringify({ id: "cmd-1" }), { status: 202 })
          : new Response("{}", { status: 500 }),
      );
      const { env } = trEnv(rec.fetcher, [list([])]);
      expect(parsed(await callDeviceTool(env, { device_id: DEVICE_ID }, TR))).toEqual({
        device_id: DEVICE_ID,
        command_id: "cmd-1",
        error: "recorder_error",
        status: 500,
      });
      const down = mockRecorder(() => new Response("{}", { status: 500 }));
      const d = trEnv(down.fetcher, [list([])]);
      expect(parsed(await callDeviceTool(d.env, { device_id: DEVICE_ID }, TR))).toEqual({
        device_id: DEVICE_ID,
        error: "recorder_error",
        status: 500,
      });
    });

    it("backend が答えなければ backend_error", async () => {
      for (const res of [() => new Response("no", { status: 502 }), () => new Response("not json", { status: 200 })]) {
        const rec = trRecorder({ ok: true, seq: 7 });
        const { env } = trEnv(rec.fetcher, [res]);
        const result = await callDeviceTool(env, { device_id: DEVICE_ID }, TR);
        expect(parsed(result)).toEqual({
          device_id: DEVICE_ID,
          command_id: "cmd-1",
          seq: 7,
          error: "backend_error",
        });
      }
    });

    it("hub 以外・他テナント・未接続・入力の誤り", async () => {
      const rec = trRecorder({ ok: true, seq: 7 });
      const { env } = trEnv(rec.fetcher, [list([])]);
      expect(parsed(await callDeviceTool(env, { device_id: PRINT_DEVICE_ID }, TR))).toEqual({
        device_id: PRINT_DEVICE_ID,
        error: "unsupported_device_kind",
      });
      expect(parsed(await callDeviceTool(env, { device_id: OTHER_TENANT_DEVICE_ID }, TR))).toEqual({
        device_id: OTHER_TENANT_DEVICE_ID,
        error: "device_not_found",
      });
      expect(rec.calls).toHaveLength(0);
      const bad = await callDeviceTool(env, { device_id: DEVICE_ID, command_id: "" }, TR);
      expect(bad.isError).toBe(true);
      expect(bad.content[0]!.text).toContain("command_id must be a non-empty string");

      const offline = mockRecorder(() => new Response("{}", { status: 404 }));
      const off = trEnv(offline.fetcher, [list([])]);
      expect(parsed(await callDeviceTool(off.env, { device_id: DEVICE_ID }, TR))).toEqual({
        device_id: DEVICE_ID,
        error: "device_not_connected",
      });
    });
  });

  describe("vein_auth_shots / vein_auth_rejudge (Refs ippoan/alc-app-s3#352)", () => {
    function veinEnv(veinHandler: (req: Request) => Response) {
      const env = logEnv(mockRecorder(() => new Response("{}", { status: 404 })).fetcher);
      const seen: Array<{ url: string; method: string; headers: Headers; body: string }> = [];
      env.ALC_VEIN = {
        fetch: async (input: RequestInfo, init?: RequestInit) => {
          const req = new Request(input as string, init);
          seen.push({ url: req.url, method: req.method, headers: req.headers, body: await req.clone().text() });
          return veinHandler(req);
        },
      } as unknown as Fetcher;
      globalThis.fetch = vi.fn(async () => internalUserResponse()) as typeof fetch;
      return { env, seen };
    }
    const okJson = (v: unknown) => () => new Response(JSON.stringify(v), { status: 200 });

    it("tools/list に両方出る", async () => {
      const { env } = envWithKv();
      const res = await handleMcpTools(
        await authedReq(await googleUserJwt(), { jsonrpc: "2.0", id: 1, method: "tools/list" }),
        env,
      );
      const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      const names = body.result.tools.map((t) => t.name);
      expect(names).toContain("vein_auth_shots");
      expect(names).toContain("vein_auth_rejudge");
      expect(names).toContain("vein_approval_check");
      expect(names).toContain("vein_daily_report");
      expect(names).toContain("vein_record_entries");
      expect(names).toContain("vein_auth_log");
      expect(names).toContain("vein_diagnosis_reports");
    });

    it("vein_auth_log: GET /api/vein/auth-log?day=&device_id= を呼び手のテナントと X-User-Developer 付きで転送し、JSON をそのまま返す", async () => {
      const payload = {
        day: "2026-12-11",
        device_id: "alarm:0123456789abcdef",
        entries: [
          {
            at: "2026-12-11T00:01:02Z",
            device_id: "alarm:0123456789abcdef",
            device_name: "事務所の端末",
            employee_id: "e-1",
            employee_name: "山田",
            module_result: "IDENTIFIED",
          },
        ],
        more: false,
      };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(
        env,
        { day: "2026-12-11", device_id: "alarm:0123456789abcdef" },
        { tool: "vein_auth_log" },
      );
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/vein/auth-log");
      expect(u.searchParams.get("day")).toBe("2026-12-11");
      expect(u.searchParams.get("device_id")).toBe("alarm:0123456789abcdef");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.body).toBe("");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(seen[0]!.headers.get("Authorization")).toBeNull();
    });

    it("vein_auth_log: 引数を省くと query なし (vein の既定 = 今日・全端末)、day だけ・device_id だけも渡す", async () => {
      const { env, seen } = veinEnv(okJson({ entries: [] }));
      await callDeviceTool(env, {}, { tool: "vein_auth_log" });
      await callDeviceTool(env, { day: "2026-12-10" }, { tool: "vein_auth_log" });
      await callDeviceTool(env, { device_id: "alarm-0a1b" }, { tool: "vein_auth_log" });
      expect(seen.map((r) => new URL(r.url).search)).toEqual(["", "?day=2026-12-10", "?device_id=alarm-0a1b"]);
    });

    it("vein_auth_log: 不正な day・device_id は 400 で拒否し、vein へ届かない", async () => {
      const { env, seen } = veinEnv(okJson({}));
      for (const day of ["2026/12/11", "today", "", 20261211]) {
        const bad = await callDeviceTool(env, { day }, { tool: "vein_auth_log" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("day");
      }
      for (const device_id of ["a b", "", "x".repeat(65), 5]) {
        const bad = await callDeviceTool(env, { device_id }, { tool: "vein_auth_log" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("device_id");
      }
      expect(seen).toHaveLength(0);
    });

    it("vein_auth_log: vein の 400 は {error:backend_error, status, body} で返す", async () => {
      const { env } = veinEnv(() => new Response('{"error":"bad_day"}', { status: 400 }));
      const r = await callDeviceTool(env, { day: "2099-01-01" }, { tool: "vein_auth_log" });
      expect(parsed(r)).toEqual({ error: "backend_error", status: 400, body: '{"error":"bad_day"}' });
    });

    it("vein_diagnosis_reports: GET /api/vein/diagnosis-reports?employee_id=&limit= を呼び手のテナントと X-User-Developer 付きで転送し、JSON をそのまま返す", async () => {
      const EMP = "22222222-2222-2222-2222-222222222222";
      const payload = { reports: [{ employee_id: EMP, attempts: [{ score: 0.5 }], top10: [], caplog: [], matchlog: [] }] };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(env, { employee_id: EMP, limit: 5 }, { tool: "vein_diagnosis_reports" });
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/vein/diagnosis-reports");
      expect(u.searchParams.get("employee_id")).toBe(EMP);
      expect(u.searchParams.get("limit")).toBe("5");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    });

    it("vein_diagnosis_reports: 引数を省くと query なし (vein の既定)、limit だけも渡す", async () => {
      const { env, seen } = veinEnv(okJson({ reports: [] }));
      await callDeviceTool(env, {}, { tool: "vein_diagnosis_reports" });
      await callDeviceTool(env, { limit: 50 }, { tool: "vein_diagnosis_reports" });
      expect(seen.map((r) => new URL(r.url).search)).toEqual(["", "?limit=50"]);
    });

    it("vein_diagnosis_reports: 不正な employee_id・範囲外の limit は 400 で拒否し、vein へ届かない", async () => {
      const { env, seen } = veinEnv(okJson({}));
      for (const employee_id of ["not-a-uuid", "", 5]) {
        const bad = await callDeviceTool(env, { employee_id }, { tool: "vein_diagnosis_reports" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("employee_id");
      }
      for (const limit of [0, 51, 1.5, "10"]) {
        const bad = await callDeviceTool(env, { limit }, { tool: "vein_diagnosis_reports" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("limit");
      }
      expect(seen).toHaveLength(0);
    });

    it("vein_diagnosis_reports: vein の 403 は {error:backend_error, status, body} で返す", async () => {
      const { env } = veinEnv(() => new Response('{"error":"developer_only"}', { status: 403 }));
      const r = await callDeviceTool(env, {}, { tool: "vein_diagnosis_reports" });
      expect(parsed(r)).toEqual({ error: "backend_error", status: 403, body: '{"error":"developer_only"}' });
    });

    it("vein_approval_check: GET /api/vein/devices/approval-check を呼び手のテナントと X-User-Developer 付きで転送し、JSON をそのまま返す", async () => {
      const payload = {
        since: "2026-11-09T15:00:00Z",
        min_matches: 4,
        logic_version: "v-test",
        records: [
          {
            employee_id: "e-1",
            device_id: "d-1",
            approved_at: "2026-11-10T01:02:03Z",
            compared: 2,
            verified: { matched: 5, entries: 6 },
            passes: { matched: 2, entries: 6 },
            auto_approve_now: false,
            others: [{ employee_id: "e-2", matched: 3 }],
          },
        ],
      };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(
        env,
        { since: "2026-11-10T00:00:00+09:00" },
        { tool: "vein_approval_check" },
      );
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/vein/devices/approval-check");
      // 時差つきの表記は UTC の RFC 3339 に揃えて渡す (+ が空白に化けない)
      expect(u.searchParams.get("since")).toBe("2026-11-09T15:00:00.000Z");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.body).toBe("");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(seen[0]!.headers.get("Authorization")).toBeNull();
    });

    it("vein_approval_check: since 省略は query なし (vein の既定 = 直近 24 時間)、不正な since は拒否", async () => {
      const { env, seen } = veinEnv(okJson({ records: [] }));
      await callDeviceTool(env, {}, { tool: "vein_approval_check" });
      expect(new URL(seen[0]!.url).search).toBe("");
      for (const since of ["yesterday", "", 5]) {
        const bad = await callDeviceTool(env, { since }, { tool: "vein_approval_check" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("since");
      }
      expect(seen).toHaveLength(1);
    });

    it("vein_approval_check: vein の 403 developer_only は {error:backend_error, status, body} で返す", async () => {
      const { env } = veinEnv(() => new Response('{"error":"developer_only"}', { status: 403 }));
      const r = await callDeviceTool(env, {}, { tool: "vein_approval_check" });
      expect(parsed(r)).toEqual({ error: "backend_error", status: 403, body: '{"error":"developer_only"}' });
    });

    it("vein_daily_report: GET /api/vein/daily-report?day= を呼び手のテナントと X-User-Developer 付きで転送し、JSON をそのまま返す", async () => {
      const payload = { day: "2026-12-03", subject: "指静脈の日報", body: "本文", recipients: ["a@example.com"] };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(env, { day: "2026-12-03" }, { tool: "vein_daily_report" });
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/vein/daily-report");
      expect(u.searchParams.get("day")).toBe("2026-12-03");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.body).toBe("");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(seen[0]!.headers.get("Authorization")).toBeNull();
    });

    it("vein_daily_report: day 省略は query なし (vein の既定 = 前日)、send: false も送らない", async () => {
      const { env, seen } = veinEnv(okJson({ day: "2026-12-03" }));
      await callDeviceTool(env, {}, { tool: "vein_daily_report" });
      await callDeviceTool(env, { send: false }, { tool: "vein_daily_report" });
      expect(seen).toHaveLength(2);
      for (const req of seen) {
        expect(new URL(req.url).pathname).toBe("/api/vein/daily-report");
        expect(new URL(req.url).search).toBe("");
        expect(req.method).toBe("GET");
      }
    });

    it("vein_daily_report: send: true は POST /api/vein/daily-report/send に day を body で渡す (day 省略は {})", async () => {
      const payload = { day: "2026-12-02", sent: 2, failed: 0 };
      const { env, seen } = veinEnv(okJson(payload));
      const r = await callDeviceTool(env, { day: "2026-12-02", send: true }, { tool: "vein_daily_report" });
      expect(parsed(r)).toEqual(payload);
      await callDeviceTool(env, { send: true }, { tool: "vein_daily_report" });
      expect(seen).toHaveLength(2);
      for (const req of seen) {
        const u = new URL(req.url);
        expect(u.pathname).toBe("/api/vein/daily-report/send");
        expect(u.search).toBe("");
        expect(req.method).toBe("POST");
        expect(req.headers.get("Content-Type")).toBe("application/json");
        expect(req.headers.get("X-User-Developer")).toBe("1");
        expect(req.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      }
      expect(JSON.parse(seen[0]!.body)).toEqual({ day: "2026-12-02" });
      expect(JSON.parse(seen[1]!.body)).toEqual({});
    });

    it("vein_daily_report: 不正な day・send は 400 で拒否し、vein へ届かない", async () => {
      const { env, seen } = veinEnv(okJson({}));
      for (const day of ["2026/12/03", "yesterday", "", 20261203]) {
        const bad = await callDeviceTool(env, { day }, { tool: "vein_daily_report" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("day");
      }
      for (const send of ["true", 1, null]) {
        const bad = await callDeviceTool(env, { send }, { tool: "vein_daily_report" });
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("send");
      }
      expect(seen).toHaveLength(0);
    });

    it("vein_daily_report: vein の 403 developer_only は {error:backend_error, status, body} で返す", async () => {
      const { env } = veinEnv(() => new Response('{"error":"developer_only"}', { status: 403 }));
      const r = await callDeviceTool(env, { send: true }, { tool: "vein_daily_report" });
      expect(parsed(r)).toEqual({ error: "backend_error", status: 403, body: '{"error":"developer_only"}' });
    });

    it("vein_auth_shots: GET /api/vein/auth-shots?limit= を呼び手のテナントと X-User-Developer 付きで転送し、JSON をそのまま返す", async () => {
      const payload = { items: [{ id: "s-1", judgment: null }] };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(env, { limit: 5 }, { tool: "vein_auth_shots" });
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/vein/auth-shots");
      expect(u.searchParams.get("limit")).toBe("5");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(seen[0]!.headers.get("Authorization")).toBeNull();
    });

    it("vein_auth_shots: limit の既定は 20", async () => {
      const { env, seen } = veinEnv(okJson({ items: [] }));
      await callDeviceTool(env, {}, { tool: "vein_auth_shots" });
      expect(new URL(seen[0]!.url).searchParams.get("limit")).toBe("20");
    });

    for (const limit of [0, 201, 1.5, "5"]) {
      it(`vein_auth_shots: limit=${JSON.stringify(limit)} は拒否 (vein へ届かない)`, async () => {
        const { env, seen } = veinEnv(okJson({}));
        const result = await callDeviceTool(env, { limit }, { tool: "vein_auth_shots" });
        expect(result.isError).toBe(true);
        expect(result.content[0]!.text).toContain("limit");
        expect(seen).toHaveLength(0);
      });
    }

    it("vein_auth_rejudge: POST /api/vein/auth-shots/rejudge に {since} を載せて転送する", async () => {
      const payload = { judged: 3, logic_version: "v-test", more: false };
      const { env, seen } = veinEnv(okJson(payload));
      const result = await callDeviceTool(
        env,
        { since: "2026-11-04T00:00:00Z" },
        { tool: "vein_auth_rejudge" },
      );
      expect(parsed(result)).toEqual(payload);
      expect(new URL(seen[0]!.url).pathname).toBe("/api/vein/auth-shots/rejudge");
      expect(seen[0]!.method).toBe("POST");
      expect(JSON.parse(seen[0]!.body)).toEqual({ since: "2026-11-04T00:00:00Z" });
      expect(seen[0]!.headers.get("Content-Type")).toBe("application/json");
      expect(seen[0]!.headers.get("X-User-Developer")).toBe("1");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    });

    it("vein_auth_rejudge: since 省略は {} 、不正な since は拒否", async () => {
      const { env, seen } = veinEnv(okJson({ judged: 0, logic_version: "v" }));
      await callDeviceTool(env, {}, { tool: "vein_auth_rejudge" });
      expect(JSON.parse(seen[0]!.body)).toEqual({});
      const bad = await callDeviceTool(env, { since: "yesterday" }, { tool: "vein_auth_rejudge" });
      expect(bad.isError).toBe(true);
      expect(seen).toHaveLength(1);
    });

    it("vein の 403 developer_only・非 JSON は {error:backend_error, status, body} で返す", async () => {
      const { env } = veinEnv(() => new Response('{"error":"developer_only"}', { status: 403 }));
      const r1 = await callDeviceTool(env, {}, { tool: "vein_auth_shots" });
      expect(parsed(r1)).toEqual({ error: "backend_error", status: 403, body: '{"error":"developer_only"}' });
      const { env: env2 } = veinEnv(() => new Response("oops", { status: 200 }));
      const r2 = await callDeviceTool(env2, {}, { tool: "vein_auth_rejudge" });
      expect(parsed(r2)).toMatchObject({ error: "backend_error", status: 200, body: "oops" });
    });

    describe("vein_record_entries (Refs ippoan/alc-app#745)", () => {
      const DEV = "alarm:0123456789abcdef";
      const EMP_A = "11111111-1111-4111-8111-111111111111";
      const EMP_B = "22222222-2222-4222-8222-222222222222";
      const PARTNER = "33333333-3333-4333-8333-333333333333";
      const tool = "vein_record_entries";
      const cand = (kinds: Array<{ pass: boolean; scores: number[]; verified?: boolean; coarse?: number } | null>) => ({
        employee_id: EMP_A,
        device_id: DEV,
        record_kind: "composed",
        active_trim: null,
        templates: kinds.map((self, index) => ({ index, self, partner: null, suggested: false })),
      });

      it("employee_id 指定: 候補の口を管理者の identity 付きで呼び、JSON をそのまま返す", async () => {
        const payload = cand([{ pass: true, scores: [90, 80, 70] }]);
        const { env, seen } = veinEnv(okJson(payload));
        const r = await callDeviceTool(
          env,
          { device_id: "alarm-0123456789abcdef", employee_id: EMP_A, partner_id: PARTNER, pick: "own" },
          { tool },
        );
        expect(r.isError).toBe(false);
        expect(parsed(r)).toEqual(payload);
        expect(seen).toHaveLength(1);
        const u = new URL(seen[0]!.url);
        expect(u.pathname).toBe("/api/vein/record-trims/candidates");
        expect(u.searchParams.get("employee_id")).toBe(EMP_A);
        expect(u.searchParams.get("device_id")).toBe(DEV);
        expect(u.searchParams.get("partner_id")).toBe(PARTNER);
        expect(u.searchParams.get("pick")).toBe("own");
        expect(seen[0]!.method).toBe("GET");
        expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
        expect(seen[0]!.headers.get("X-User-Role")).toBe("admin");
        expect(seen[0]!.headers.get("X-User-ID")).toBe("user-uuid-1");
        expect(seen[0]!.headers.get("X-User-Email")).toBe("dev@example.com");
        expect(seen[0]!.headers.get("X-User-Developer")).toBeNull();
      });

      it("partner_id・pick を省略したら query に載せない (古い vein の 400 はそのまま返す)", async () => {
        const { env, seen } = veinEnv(() => new Response('{"error":"bad_request"}', { status: 400 }));
        const r = await callDeviceTool(env, { device_id: DEV, employee_id: EMP_A }, { tool });
        const u = new URL(seen[0]!.url);
        expect(u.searchParams.has("partner_id")).toBe(false);
        expect(u.searchParams.has("pick")).toBe(false);
        expect(parsed(r)).toEqual({ error: "backend_error", status: 400, body: '{"error":"bad_request"}' });
      });

      it("employee_id 省略: 承認済みの全員を逐次引き、marks (○ × −) で返す。失敗した人は error で続ける", async () => {
        const { env, seen } = veinEnv((req) => {
          const u = new URL(req.url);
          if (u.pathname === "/api/vein/templates/approved") {
            return new Response(
              JSON.stringify([
                { employee_id: EMP_A, updated_at: "2026-12-01T00:00:00Z" },
                { employee_id: EMP_B, updated_at: "2026-12-01T00:00:00Z" },
                { updated_at: "2026-12-01T00:00:00Z" },
              ]),
              { status: 200 },
            );
          }
          if (u.searchParams.get("employee_id") === EMP_A) {
            return new Response(
              JSON.stringify({
                ...cand([
                  { pass: true, scores: [90, 80, 70] },
                  { pass: false, scores: [10, 5, 3] },
                  { pass: false, scores: [0, 0, 0] },
                  null,
                  // 端末の規則で合えば、厳しい線 (pass) に落ちても ○ (管理画面と同じ)
                  { pass: false, verified: true, coarse: 43, scores: [59, 74, 80] },
                  // 端末の規則で合わなければ、pass が true でも ×
                  { pass: true, verified: false, scores: [50, 50, 70] },
                  { pass: false, verified: true, scores: [0, 0, 0] },
                ]),
                active_trim: { id: "t-1", removed_indexes: [2], created_at: "2026-12-02T00:00:00Z" },
              }),
              { status: 200 },
            );
          }
          return new Response('{"error":"no_approved_module_record"}', { status: 404 });
        });
        const r = await callDeviceTool(env, { device_id: DEV }, { tool });
        expect(r.isError).toBe(false);
        expect(parsed(r)).toEqual({
          device_id: DEV,
          people: [
            {
              employee_id: EMP_A,
              record_kind: "composed",
              active_trim: { id: "t-1", removed_indexes: [2], created_at: "2026-12-02T00:00:00Z" },
              marks: "○×−−○×−",
            },
            {
              employee_id: EMP_B,
              error: "backend_error",
              status: 404,
              body: '{"error":"no_approved_module_record"}',
            },
          ],
        });
        expect(seen.map((s) => new URL(s.url).pathname)).toEqual([
          "/api/vein/templates/approved",
          "/api/vein/record-trims/candidates",
          "/api/vein/record-trims/candidates",
        ]);
        expect(seen[0]!.headers.get("X-User-Role")).toBe("admin");
      });

      it("承認済みの一覧が取れなければ {error, status, body}、読めない応答の人は空の marks", async () => {
        const bad = veinEnv(() => new Response("oops", { status: 502 }));
        expect(parsed(await callDeviceTool(bad.env, { device_id: DEV }, { tool }))).toEqual({
          error: "backend_error",
          status: 502,
          body: "oops",
        });
        const odd = veinEnv((req) =>
          new URL(req.url).pathname === "/api/vein/templates/approved"
            ? new Response(JSON.stringify([{ employee_id: EMP_A }]), { status: 200 })
            : new Response("[]", { status: 200 }),
        );
        expect(parsed(await callDeviceTool(odd.env, { device_id: DEV }, { tool }))).toEqual({
          device_id: DEV,
          people: [{ employee_id: EMP_A, record_kind: null, active_trim: null, marks: "" }],
        });
        const none = veinEnv(okJson({}));
        expect(parsed(await callDeviceTool(none.env, { device_id: DEV }, { tool }))).toEqual({
          device_id: DEV,
          people: [],
        });
      });

      it("引数が不正なら vein へ届かず拒否する", async () => {
        const { env, seen } = veinEnv(okJson({}));
        for (const a of [
          {},
          { device_id: "alarm:xyz" },
          { device_id: "kiosk-0123456789abcdef" },
          { device_id: DEV, employee_id: "nope" },
          { device_id: DEV, partner_id: 5 },
          { device_id: DEV, pick: "other" },
        ]) {
          const r = await callDeviceTool(env, a, { tool });
          expect(r.isError).toBe(true);
        }
        expect(seen).toHaveLength(0);
      });

      it("呼び手が admin でなければ forbidden を返し、vein へ届かない", async () => {
        const { env, seen } = veinEnv(okJson({}));
        globalThis.fetch = vi.fn(async () => {
          const res = internalUserResponse();
          return new Response(JSON.stringify({ ...((await res.json()) as Record<string, unknown>), role: "member" }), { status: 200 });
        }) as typeof fetch;
        const r = await callDeviceTool(env, { device_id: DEV }, { tool });
        expect(parsed(r)).toEqual({ error: "forbidden" });
        expect(seen).toHaveLength(0);
      });
    });

    for (const tool of ["vein_auth_shots", "vein_auth_rejudge", "vein_approval_check", "vein_daily_report", "vein_record_entries", "vein_diagnosis_reports"]) {
      it(`${tool}: allowlist 外の subject は issue_dev_token と同じエラーで拒否 (vein へ届かない)`, async () => {
        const { env, seen } = veinEnv(okJson({}));
        const jwt = await googleUserJwt({ email: "someone-else@example.com" });
        const res = await handleMcpTools(
          await authedReq(jwt, {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: tool, arguments: tool === "vein_record_entries" ? { device_id: "alarm:0123456789abcdef" } : {} },
          }),
          env,
        );
        const body = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
        expect(body.result.isError).toBe(true);
        expect(body.result.content[0]!.text).toContain("not_in_allowlist");
        expect(seen).toHaveLength(0);
      });
    }

    it("mcp.read だけのセッションは tools/call も拒否する", async () => {
      const { env, seen } = veinEnv(okJson({}));
      const jwt = await googleUserJwt({ scope: "mcp.read" });
      const res = await handleMcpTools(
        await authedReq(jwt, {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "vein_auth_rejudge", arguments: {} },
        }),
        env,
      );
      const body = (await res.json()) as { error: { message: string } };
      expect(body.error.message).toContain("mcp.write required");
      expect(seen).toHaveLength(0);
    });
  });

  describe("tenko_seat_manager_changes (IT点呼の席の運行管理者の交代の記録)", () => {
    const tool = "tenko_seat_manager_changes";
    const OFFICE = "44444444-4444-4444-8444-444444444444";
    function tenkoEnv(handler: (req: Request) => Response) {
      const env = logEnv(mockRecorder(() => new Response("{}", { status: 404 })).fetcher);
      const seen: Array<{ url: string; method: string; headers: Headers }> = [];
      env.ALC_TENKO = {
        fetch: async (input: RequestInfo, init?: RequestInit) => {
          const req = new Request(input as string, init);
          seen.push({ url: req.url, method: req.method, headers: req.headers });
          return handler(req);
        },
      } as unknown as Fetcher;
      globalThis.fetch = vi.fn(async () => internalUserResponse()) as typeof fetch;
      return { env, seen };
    }

    it("tools/list に出る", async () => {
      const { env } = envWithKv();
      const res = await handleMcpTools(
        await authedReq(await googleUserJwt(), { jsonrpc: "2.0", id: 1, method: "tools/list" }),
        env,
      );
      const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      expect(body.result.tools.map((t) => t.name)).toContain(tool);
    });

    it("絞り込みを query に載せ、管理者の identity 付きで alc-tenko へ GET し、JSON をそのまま返す", async () => {
      const payload = { changes: [{ id: "c-1", device_id: "seat-1" }] };
      const { env, seen } = tenkoEnv(() => new Response(JSON.stringify(payload), { status: 200 }));
      const r = await callDeviceTool(
        env,
        { office_id: OFFICE, device_id: "seat-1", from: "2026-12-01T00:00:00+09:00", to: "2026-12-11T00:00:00Z", limit: 50 },
        { tool },
      );
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual(payload);
      expect(seen).toHaveLength(1);
      const u = new URL(seen[0]!.url);
      expect(u.pathname).toBe("/api/tenko/seat-manager-changes");
      expect(u.searchParams.get("office_id")).toBe(OFFICE);
      expect(u.searchParams.get("device_id")).toBe("seat-1");
      expect(u.searchParams.get("from")).toBe("2026-12-01T00:00:00+09:00");
      expect(u.searchParams.get("to")).toBe("2026-12-11T00:00:00Z");
      expect(u.searchParams.get("limit")).toBe("50");
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(seen[0]!.headers.get("X-User-Role")).toBe("admin");
      expect(seen[0]!.headers.get("X-User-ID")).toBe("user-uuid-1");
    });

    it("引数なしは query なし、alc-tenko の失敗は {error, status, body}", async () => {
      const { env, seen } = tenkoEnv(() => new Response('{"error":"forbidden"}', { status: 403 }));
      const r = await callDeviceTool(env, {}, { tool });
      expect(new URL(seen[0]!.url).search).toBe("");
      expect(parsed(r)).toEqual({ error: "backend_error", status: 403, body: '{"error":"forbidden"}' });
    });

    it("引数が不正なら alc-tenko へ届かず拒否する", async () => {
      const { env, seen } = tenkoEnv(() => new Response("{}", { status: 200 }));
      for (const a of [
        { office_id: "nope" },
        { office_id: 1 },
        { device_id: "a b" },
        { device_id: 5 },
        { from: "2026-12-01" },
        { to: 3 },
        { from: "2026-13-45T99:99:99Z" },
        { limit: 0 },
        { limit: 1001 },
        { limit: 1.5 },
        { limit: "10" },
      ]) {
        const r = await callDeviceTool(env, a, { tool });
        expect(r.isError).toBe(true);
      }
      expect(seen).toHaveLength(0);
    });

    it("呼び手が admin でなければ forbidden を返し、alc-tenko へ届かない", async () => {
      const { env, seen } = tenkoEnv(() => new Response("{}", { status: 200 }));
      globalThis.fetch = vi.fn(async () => {
        const res = internalUserResponse();
        return new Response(JSON.stringify({ ...((await res.json()) as Record<string, unknown>), role: "viewer" }), { status: 200 });
      }) as typeof fetch;
      expect(parsed(await callDeviceTool(env, {}, { tool }))).toEqual({ error: "forbidden" });
      expect(seen).toHaveLength(0);
    });

    it("allowlist 外の subject は issue_dev_token と同じエラーで拒否 (alc-tenko へ届かない)", async () => {
      const { env, seen } = tenkoEnv(() => new Response("{}", { status: 200 }));
      const jwt = await googleUserJwt({ email: "someone-else@example.com" });
      const res = await handleMcpTools(
        await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: {} } }),
        env,
      );
      const body = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      expect(body.result.isError).toBe(true);
      expect(body.result.content[0]!.text).toContain("not_in_allowlist");
      expect(seen).toHaveLength(0);
    });
  });

  describe("equipment_failures_list / equipment_failure_create / equipment_failure_resolve (故障記録)", () => {
    const LIST = "equipment_failures_list";
    const CREATE = "equipment_failure_create";
    const RESOLVE = "equipment_failure_resolve";
    const FAILURE_ID = "55555555-5555-4555-8555-555555555555";
    const SESSION = "66666666-6666-4666-8666-666666666666";
    const PATH = "/api/tenko/equipment-failures";
    /** 各ツールの通る引数 */
    const VALID: Array<[string, Record<string, unknown>]> = [
      [LIST, {}],
      [CREATE, { failure_type: "manual_report", description: "止まった" }],
      [RESOLVE, { id: FAILURE_ID }],
    ];
    function tenkoEnv(status: number, body: string) {
      const env = logEnv(mockRecorder(() => new Response("{}", { status: 404 })).fetcher);
      const seen: Array<{ url: URL; method: string; headers: Headers; body: string }> = [];
      env.ALC_TENKO = {
        fetch: async (input: RequestInfo, init?: RequestInit) => {
          const req = new Request(input as string, init);
          seen.push({ url: new URL(req.url), method: req.method, headers: req.headers, body: await req.text() });
          return new Response(body, { status });
        },
      } as unknown as Fetcher;
      globalThis.fetch = vi.fn(async () => internalUserResponse()) as typeof fetch;
      return { env, seen };
    }
    function expectAdminIdentity(headers: Headers) {
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(headers.get("X-User-Role")).toBe("admin");
      expect(headers.get("X-User-ID")).toBe("user-uuid-1");
    }
    async function listedTools(scope?: string): Promise<string[]> {
      const { env } = envWithKv();
      const jwt = await googleUserJwt(scope === undefined ? {} : { scope });
      const res = await handleMcpTools(await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }), env);
      const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      return body.result.tools.map((t) => t.name);
    }

    it("tools/list に 3 つとも出る。mcp.read だけなら一覧だけ", async () => {
      expect(await listedTools()).toEqual(expect.arrayContaining([LIST, CREATE, RESOLVE]));
      const readOnly = await listedTools("mcp.read");
      expect(readOnly).toContain(LIST);
      expect(readOnly).not.toContain(CREATE);
      expect(readOnly).not.toContain(RESOLVE);
    });

    it("一覧: 絞り込みを query に載せ、管理者として GET し、JSON をそのまま返す", async () => {
      const payload = { failures: [{ id: FAILURE_ID }], total: 1, page: 2, per_page: 10 };
      const { env, seen } = tenkoEnv(200, JSON.stringify(payload));
      const args = {
        failure_type: "printer_error",
        resolved: false,
        session_id: SESSION,
        date_from: "2026-12-01T00:00:00+09:00",
        date_to: "2026-12-31T00:00:00Z",
        page: 2,
        per_page: 10,
      };
      const r = await callDeviceTool(env, args, { tool: LIST });
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual(payload);
      expect(seen).toHaveLength(1);
      expect(seen[0]!.method).toBe("GET");
      expect(seen[0]!.url.pathname).toBe(PATH);
      expect(Object.fromEntries(seen[0]!.url.searchParams)).toEqual({
        ...args,
        resolved: "false",
        page: "2",
        per_page: "10",
      });
      expectAdminIdentity(seen[0]!.headers);
    });

    it("一覧: 引数なしは query なし", async () => {
      const { env, seen } = tenkoEnv(200, "{}");
      await callDeviceTool(env, {}, { tool: LIST });
      expect(seen[0]!.url.search).toBe("");
    });

    it("記録: 過去の時刻と機器を本文に載せて POST し、201 を成功として返す", async () => {
      const row = { id: FAILURE_ID, resolved_at: null };
      const { env, seen } = tenkoEnv(201, JSON.stringify(row));
      const args = {
        failure_type: "kiosk_offline",
        description: "USB シリアルが止まり、鍵を更新できず席が通信できなくなった",
        affected_device: "指静脈の機械 (Vein Station)",
        detected_at: "2026-12-29T08:00:00+09:00",
        detected_by: "ログの調査",
        session_id: SESSION,
      };
      const r = await callDeviceTool(env, args, { tool: CREATE });
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual(row);
      expect(seen).toHaveLength(1);
      expect(seen[0]!.method).toBe("POST");
      expect(seen[0]!.url.pathname).toBe(PATH);
      expect(seen[0]!.headers.get("Content-Type")).toBe("application/json");
      expect(JSON.parse(seen[0]!.body)).toEqual(args);
      expectAdminIdentity(seen[0]!.headers);
    });

    it("記録: 省いた引数は本文に載せない", async () => {
      const { env, seen } = tenkoEnv(201, "{}");
      await callDeviceTool(env, VALID[1]![1], { tool: CREATE });
      expect(JSON.parse(seen[0]!.body)).toEqual(VALID[1]![1]);
    });

    it("解決: id を path に、内容を本文に載せて PUT する", async () => {
      const row = { id: FAILURE_ID, resolved_at: "2026-12-30T00:00:00Z" };
      const { env, seen } = tenkoEnv(200, JSON.stringify(row));
      const r = await callDeviceTool(env, { id: FAILURE_ID, resolution_notes: "再起動で復旧" }, { tool: RESOLVE });
      expect(r.isError).toBe(false);
      expect(parsed(r)).toEqual(row);
      expect(seen).toHaveLength(1);
      expect(seen[0]!.method).toBe("PUT");
      expect(seen[0]!.url.pathname).toBe(`${PATH}/${FAILURE_ID}`);
      expect(seen[0]!.headers.get("Content-Type")).toBe("application/json");
      expect(JSON.parse(seen[0]!.body)).toEqual({ resolution_notes: "再起動で復旧" });
      expectAdminIdentity(seen[0]!.headers);
    });

    it.each(VALID)("%s: alc-tenko の失敗は {error, status, body}", async (tool, args) => {
      const { env, seen } = tenkoEnv(500, "boom");
      expect(parsed(await callDeviceTool(env, args, { tool }))).toEqual({ error: "backend_error", status: 500, body: "boom" });
      expect(seen).toHaveLength(1);
    });

    it.each(VALID)("%s: 呼び手が admin でなければ forbidden を返し、alc-tenko へ届かない", async (tool, args) => {
      const { env, seen } = tenkoEnv(200, "{}");
      globalThis.fetch = vi.fn(async () => {
        const user = (await internalUserResponse().json()) as Record<string, unknown>;
        return new Response(JSON.stringify({ ...user, role: "viewer" }), { status: 200 });
      }) as typeof fetch;
      expect(parsed(await callDeviceTool(env, args, { tool }))).toEqual({ error: "forbidden" });
      expect(seen).toHaveLength(0);
    });

    it.each(VALID)("%s: allowlist 外の subject は拒否 (alc-tenko へ届かない)", async (tool, args) => {
      const { env, seen } = tenkoEnv(200, "{}");
      const jwt = await googleUserJwt({ email: "someone-else@example.com" });
      const res = await handleMcpTools(
        await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: args } }),
        env,
      );
      const body = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      expect(body.result.isError).toBe(true);
      expect(body.result.content[0]!.text).toContain("not_in_allowlist");
      expect(seen).toHaveLength(0);
    });

    it.each(VALID.slice(1))("%s: mcp.read だけの token では拒否し、alc-tenko へ届かない", async (tool, args) => {
      const { env, seen } = tenkoEnv(200, "{}");
      const jwt = await googleUserJwt({ scope: "mcp.read" });
      const res = await handleMcpTools(
        await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: args } }),
        env,
      );
      const body = (await res.json()) as { error: { message: string } };
      expect(body.error.message).toContain("mcp.write required");
      expect(seen).toHaveLength(0);
    });

    it("引数が不正なら alc-tenko へ届かず拒否する", async () => {
      const { env, seen } = tenkoEnv(200, "{}");
      const base = VALID[1]![1];
      const bad: Array<[string, Record<string, unknown>]> = [
        [LIST, { failure_type: "unknown" }],
        [LIST, { resolved: "true" }],
        [LIST, { session_id: "nope" }],
        [LIST, { date_from: "2026-12-01" }],
        [LIST, { date_to: "2026-13-45T99:99:99Z" }],
        [LIST, { page: 0 }],
        [LIST, { page: "1" }],
        [LIST, { per_page: 101 }],
        [LIST, { per_page: 0 }],
        [LIST, { per_page: 1.5 }],
        [CREATE, {}],
        [CREATE, { failure_type: "manual_report" }],
        [CREATE, { description: "x" }],
        [CREATE, { ...base, failure_type: "unknown" }],
        [CREATE, { ...base, description: " " }],
        [CREATE, { ...base, affected_device: 1 }],
        [CREATE, { ...base, detected_at: "昨日" }],
        [CREATE, { ...base, detected_by: "" }],
        [CREATE, { ...base, session_id: 5 }],
        [CREATE, { ...base, detectd_at: "2026-12-29T08:00:00+09:00" }],
        [RESOLVE, {}],
        [RESOLVE, { id: "../csv" }],
        [RESOLVE, { id: FAILURE_ID, resolution_notes: 1 }],
      ];
      for (const [tool, args] of bad) {
        const r = await callDeviceTool(env, args, { tool });
        expect(r.isError, `${tool} ${JSON.stringify(args)}`).toBe(true);
      }
      expect(seen).toHaveLength(0);
    });
  });

  describe("run_cam_clips_auto", () => {
    const CAMERA_ID = "0f4be522-ae22-4903-859d-e16a48b645a1";
    const RC = { tool: "run_cam_clips_auto" };

    /** ALC_CAM_CLIPS (alc-cam-sd-ingest) を模した Fetcher。受けた要求を記録する。 */
    function camEnv(handler: () => Response): { env: Env; calls: Array<{ url: string; headers: Headers; body: string }> } {
      const env = logEnv(undefined);
      const calls: Array<{ url: string; headers: Headers; body: string }> = [];
      env.ALC_CAM_CLIPS = {
        async fetch(input: RequestInfo, init?: RequestInit): Promise<Response> {
          const req = new Request(input as string, init);
          calls.push({ url: req.url, headers: req.headers, body: init?.body ? String(init.body) : "" });
          return handler();
        },
      } as unknown as Env["ALC_CAM_CLIPS"];
      return { env, calls };
    }

    it("tools/list に run_cam_clips_auto が出る (mcp.write)", async () => {
      const { env } = envWithKv();
      const jwt = await googleUserJwt();
      const res = await handleMcpTools(
        await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
        env,
      );
      const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      expect(body.result.tools.map((t) => t.name)).toContain("run_cam_clips_auto");
    });

    it("★ 自テナントの管理者として ingest の /auto-run を叩き、応答をそのまま返す", async () => {
      const answer = { cameras: [{ camera_id: CAMERA_ID, clipped: 1, failed: 0 }] };
      const { env, calls } = camEnv(() => new Response(JSON.stringify(answer), { status: 200 }));
      const result = await callDeviceTool(env, { camera_id: CAMERA_ID }, RC);
      expect(result.isError).toBe(false);
      expect(parsed(result)).toEqual({ camera_id: CAMERA_ID, status: 200, result: answer });
      expect(calls).toHaveLength(1);
      expect(new URL(calls[0]!.url).pathname).toBe("/api/cam-clips/auto-run");
      expect(calls[0]!.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(calls[0]!.headers.get("X-User-Role")).toBe("admin");
      expect(JSON.parse(calls[0]!.body)).toEqual({ camera_id: CAMERA_ID });
    });

    it("ingest が失敗・JSON でない応答は backend_error (status と body つき)", async () => {
      for (const [res, status, body] of [
        [() => new Response("nope", { status: 404 }), 404, "nope"],
        [() => new Response("not json", { status: 200 }), 200, "not json"],
      ] as const) {
        const { env } = camEnv(res);
        expect(parsed(await callDeviceTool(env, { camera_id: CAMERA_ID }, RC))).toEqual({
          camera_id: CAMERA_ID,
          error: "backend_error",
          status,
          body,
        });
      }
    });

    it("binding が無ければ not_configured・管理者でなければ forbidden (ingest を叩かない)", async () => {
      const none = logEnv(undefined);
      expect(parsed(await callDeviceTool(none, { camera_id: CAMERA_ID }, RC))).toEqual({
        camera_id: CAMERA_ID,
        error: "not_configured",
      });

      const { env, calls } = camEnv(() => new Response("{}", { status: 200 }));
      const viewer = await internalUserResponse().json();
      globalThis.fetch = vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ ...(viewer as object), role: "viewer" }), { status: 200 }),
      );
      expect(parsed(await callDeviceTool(env, { camera_id: CAMERA_ID }, RC))).toEqual({
        camera_id: CAMERA_ID,
        error: "forbidden",
      });
      expect(calls).toHaveLength(0);
    });

    it("dev-login の allowlist に無ければ拒否 (ingest を叩かない)", async () => {
      const { env, calls } = camEnv(() => new Response("{}", { status: 200 }));
      (env.MCP_OAUTH_KV as unknown as { _data: Record<string, string> })._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] =
        JSON.stringify(["google:someone-else@example.com"]);
      const denied = await callDeviceTool(env, { camera_id: CAMERA_ID }, RC);
      expect(denied.isError).toBe(true);
      expect(calls).toHaveLength(0);
    });

    it("camera_id が UUID でなければ入力の誤り", async () => {
      const { env, calls } = camEnv(() => new Response("{}", { status: 200 }));
      for (const args of [{}, { camera_id: "" }, { camera_id: "cam-1" }]) {
        const bad = await callDeviceTool(env, args, RC);
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("camera_id must be a UUID");
      }
      expect(calls).toHaveLength(0);
    });
  });

  describe("filing_archive_upload_url", () => {
    const FU = { tool: "filing_archive_upload_url" };
    const ARRIVE = "20991231235959001e";

    it("tools/list に出る (mcp.write)", async () => {
      const { env } = envWithKv();
      const jwt = await googleUserJwt();
      const res = await handleMcpTools(await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }), env);
      const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      expect(body.result.tools.map((t) => t.name)).toContain("filing_archive_upload_url");
    });

    it("★ 自テナントの管理者に 1 回きりの PUT 先を発行し、KV に発行した人と到達番号を置く", async () => {
      const env = logEnv(undefined);
      const result = await callDeviceTool(env, { arrive_id: ARRIVE }, FU);
      expect(result.isError).toBe(false);
      const out = parsed(result);
      expect([out.arrive_id, out.method, out.expires_in]).toEqual([ARRIVE, "PUT", 600]);
      const id = String(out.upload_url).split("/mcp/filing-upload/")[1]!;
      expect(id).toMatch(/^[0-9a-f]{64}$/);
      const stored = (env.MCP_OAUTH_KV as unknown as { _data: Record<string, string> })._data[`filing_upload:${id}`]!;
      expect(JSON.parse(stored)).toEqual({
        tenant_id: TENANT_ID,
        user_id: "user-uuid-1",
        email: "dev@example.com",
        arrive_id: ARRIVE,
        name: `${ARRIVE}.zip`,
      });
      // tenant の解決の応答は 1 回読むと空になるので、2 回目の呼び出しの前に作り直す
      globalThis.fetch = vi.fn().mockResolvedValue(internalUserResponse());
      const named = parsed(await callDeviceTool(env, { arrive_id: ARRIVE, name: "控え.zip" }, FU));
      const id2 = String(named.upload_url).split("/mcp/filing-upload/")[1]!;
      expect(JSON.parse((env.MCP_OAUTH_KV as unknown as { _data: Record<string, string> })._data[`filing_upload:${id2}`]!).name).toBe("控え.zip");
    });

    it("管理者でなければ forbidden (発行しない)", async () => {
      const env = logEnv(undefined);
      globalThis.fetch = vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ id: "u", tenant_id: TENANT_ID, email: "dev@example.com", name: "x", role: "viewer" }), { status: 200 }),
      );
      expect(parsed(await callDeviceTool(env, { arrive_id: ARRIVE }, FU))).toEqual({ arrive_id: ARRIVE, error: "forbidden" });
      const keys = Object.keys((env.MCP_OAUTH_KV as unknown as { _data: Record<string, string> })._data);
      expect(keys.some((k) => k.startsWith("filing_upload:"))).toBe(false);

    });

    it("到達番号・名前の誤りは入力の誤り。allowlist に無ければ拒否", async () => {
      const env = logEnv(undefined);
      for (const args of [{}, { arrive_id: "x" }, { arrive_id: "209912312359590" }, { arrive_id: "2099123123595900E" }]) {
        const bad = await callDeviceTool(env, args, FU);
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("arrive_id must be an e-Gov arrive number");
      }
      for (const name of [" ", "a".repeat(201)]) {
        const bad = await callDeviceTool(env, { arrive_id: ARRIVE, name }, FU);
        expect(bad.isError).toBe(true);
        expect(bad.content[0]!.text).toContain("name must be 1-200 characters");
      }
      (env.MCP_OAUTH_KV as unknown as { _data: Record<string, string> })._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] =
        JSON.stringify(["google:someone-else@example.com"]);
      expect((await callDeviceTool(env, { arrive_id: ARRIVE }, FU)).isError).toBe(true);
    });
  });
});

// ────────────────────────────────────────────────────────────────────────
// lineworks_get (#540 の掲示板調査用)。LINE WORKS 側の GET (worksApiGet) だけを差し替え、
// rust の bot config 一覧は URL で振り分けた fetch mock、access token は ALC_LINEWORKS の
// binding の偽物 (alc-lineworks の token の口) で受ける。
// vi.hoisted / vi.mock はファイル先頭へ巻き上げられるので、この位置でも全体に効く
// (他の describe は worksApiGet を使わない)。
// ────────────────────────────────────────────────────────────────────────
const worksApiGetMock = vi.hoisted(() => vi.fn());
vi.mock("../../src/lib/lineworks-bot-api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/lineworks-bot-api")>()),
  worksApiGet: worksApiGetMock,
}));

describe("POST /mcp/tools — lineworks_get", () => {
  const ALLOWLIST = JSON.stringify(["google:dev@example.com"]);
  const ACCESS_TOKEN = "ACCESS-TOKEN-XYZ";
  const origFetch = globalThis.fetch;
  /** Bot 設定の一覧の口 (ALC_LINEWORKS の `/api/admin/bot/configs`) と、一覧以外の bot config の口 (叩かない) に届いた URL */
  let rustUrls: string[] = [];
  /** ALC_LINEWORKS の Bot 設定の一覧が返す行 */
  let botConfigs: unknown[] = [];
  /** ALC_LINEWORKS の token の口に届いた要求 */
  let tokenCalls: Request[] = [];
  /** token の口の応答 (既定は 200) */
  let tokenResponse: () => Response;

  function jsonRes(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }

  function routeFetch(configs: unknown[]): void {
    rustUrls = [];
    botConfigs = configs;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/admin/bot/configs/")) {
        // /secrets 等、一覧以外の bot config の口は叩かない (叩いたら記録して失敗させる)
        rustUrls.push(url);
        return jsonRes({ error: "unexpected" }, 599);
      }
      // mintDevToken の tenant 解決 (internal user lookup)
      return jsonRes({
        id: "user-uuid-1",
        tenant_id: "tenant-uuid-1",
        email: "dev@example.com",
        name: "Dev User",
        role: "admin",
        google_sub: "google-sub-xyz",
        lineworks_id: null,
        line_user_id: null,
        slug: "acme",
      });
    }) as typeof fetch;
  }

  function allowedEnv(): Env {
    const { env, kv } = envWithKv();
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    kv._data["google_sub:dev@example.com"] = "google-sub-xyz";
    tokenCalls = [];
    tokenResponse = () =>
      jsonRes({ access_token: ACCESS_TOKEN, expires_at: 1700000000, bot_id: "bid" });
    env.ALC_LINEWORKS = {
      fetch: vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        // Bot 設定の一覧は振り分けの表で alc-lineworks-worker へ来る (Refs ippoan/rust-alc-api#680)
        if (new URL(req.url).pathname === "/api/admin/bot/configs") {
          rustUrls.push(new URL(req.url).pathname);
          return jsonRes({ configs: botConfigs });
        }
        tokenCalls.push(req);
        return tokenResponse();
      }),
    } as unknown as Fetcher;
    return env;
  }

  type RpcBody = {
    result?: { isError: boolean; content: Array<{ text: string }> };
    error?: { code: number; message: string };
  };

  async function callLineworksGet(env: Env, args: unknown): Promise<RpcBody> {
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "lineworks_get", arguments: args },
      }),
      env,
    );
    return (await res.json()) as RpcBody;
  }

  afterEach(() => {
    globalThis.fetch = origFetch;
    worksApiGetMock.mockReset();
  });

  it("tools/list includes lineworks_get for a Google-IdP session", async () => {
    const { env } = envWithKv();
    const jwt = await googleUserJwt();
    const res = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools.map((t) => t.name)).toContain("lineworks_get");
  });

  it("GETs the path with the tenant's first enabled lineworks bot and the path's scope", async () => {
    const env = allowedEnv();
    routeFetch([
      { id: "c-line", provider: "line", enabled: true, name: "a" },
      { id: "c-off", provider: "lineworks", enabled: false, name: "b" },
      { id: "c-on", provider: "lineworks", enabled: true, name: "c" },
    ]);
    worksApiGetMock.mockResolvedValueOnce(
      new Response('{"readers":[{"userId":"u1","isRead":true}]}', { status: 200 }),
    );

    const body = await callLineworksGet(env, {
      path: "/v1.0/boards/1/posts/2/readers",
      query: { count: "100" },
    });

    expect(body.result?.isError).toBe(false);
    const text = body.result!.content[0]!.text;
    expect(JSON.parse(text)).toEqual({
      status: 200,
      scope: "board.read",
      body: '{"readers":[{"userId":"u1","isRead":true}]}',
    });
    const [accessToken, url] = worksApiGetMock.mock.calls[0]!;
    expect(accessToken).toBe(ACCESS_TOKEN);
    expect(url).toBe("https://www.worksapis.com/v1.0/boards/1/posts/2/readers?count=100");
    // bot config は一覧だけ (alc-lineworks-worker。/secrets 等の口は叩かない)
    expect(rustUrls).toEqual(["/api/admin/bot/configs"]);
    // token は alc-lineworks から、caller の tenant・選んだ bot config・path の scope で取る
    expect(tokenCalls).toHaveLength(1);
    expect(new URL(tokenCalls[0]!.url).pathname).toBe("/api/internal/lineworks/token");
    expect(tokenCalls[0]!.headers.get("X-Tenant-ID")).toBe("tenant-uuid-1");
    expect(await tokenCalls[0]!.json()).toEqual({ bot_config_id: "c-on", scope: "board.read" });
    expect(text).not.toContain(ACCESS_TOKEN);
  });

  it("asks for scope=directory.read on /v1.0/users", async () => {
    const env = allowedEnv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);
    worksApiGetMock.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    await callLineworksGet(env, { path: "/v1.0/users" });
    expect(((await tokenCalls[0]!.json()) as { scope: string }).scope).toBe("directory.read");
  });

  it("returns non-JSON bodies as text and truncates oversized bodies", async () => {
    const env = allowedEnv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);

    worksApiGetMock.mockResolvedValueOnce(new Response("plain text", { status: 404 }));
    const plain = await callLineworksGet(env, { path: "/v1.0/users" });
    expect(JSON.parse(plain.result!.content[0]!.text)).toEqual({
      status: 404,
      scope: "directory.read",
      body: "plain text",
    });

    worksApiGetMock.mockResolvedValueOnce(new Response("x".repeat(64 * 1024 + 1), { status: 200 }));
    const big = await callLineworksGet(env, { path: "/v1.0/boards" });
    const parsed = JSON.parse(big.result!.content[0]!.text) as {
      body: string;
      body_truncated: boolean;
    };
    expect(parsed.body_truncated).toBe(true);
    expect(parsed.body).toHaveLength(64 * 1024);
  });

  it("returns the upstream body as raw text so 64bit board/post ids stay exact", async () => {
    const env = allowedEnv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);
    const upstream = '{"posts":[{"boardId":4000000000000000001,"postId":4000000000000000003}]}';
    worksApiGetMock.mockResolvedValueOnce(new Response(upstream, { status: 200 }));
    const body = await callLineworksGet(env, { path: "/v1.0/boards/4000000000000000001/posts" });
    // 素の JSON.parse を通すと 4000000000000000001 は 4000000000000000000 に丸まる。
    expect(JSON.parse(body.result!.content[0]!.text).body).toBe(upstream);
  });

  it("rejects a path outside the allowlist before touching rust or LINE WORKS", async () => {
    const env = allowedEnv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);
    const body = await callLineworksGet(env, { path: "/v1.0/bots/1/messages" });
    expect(body.error?.message).toContain("path not allowed");
    expect(rustUrls).toEqual([]);
    expect(tokenCalls).toEqual([]);
    expect(worksApiGetMock).not.toHaveBeenCalled();
  });

  it("reports when the tenant has no enabled LINE WORKS bot", async () => {
    const env = allowedEnv();
    routeFetch([]);
    const body = await callLineworksGet(env, { path: "/v1.0/boards" });
    expect(body.error?.message).toBe("no enabled LINE WORKS bot config for this tenant");
    expect(tokenCalls).toEqual([]);
    expect(worksApiGetMock).not.toHaveBeenCalled();
  });

  it("reports the token endpoint's status and code, not its message, when it fails", async () => {
    const env = allowedEnv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);
    tokenResponse = () =>
      jsonRes({ error: "upstream_error", message: "token: 400 (code invalid_scope)" }, 502);
    const body = await callLineworksGet(env, { path: "/v1.0/boards" });
    expect(body.error?.message).toContain("Failed to get LINE WORKS token: 502 upstream_error");
    expect(JSON.stringify(body)).not.toContain("invalid_scope");
    expect(worksApiGetMock).not.toHaveBeenCalled();
  });

  it("refuses a subject that is not on the dev-login allowlist", async () => {
    const { env } = envWithKv();
    routeFetch([{ id: "c-on", provider: "lineworks", enabled: true, name: "c" }]);
    const body = await callLineworksGet(env, { path: "/v1.0/boards" });
    expect(body.result?.isError).toBe(true);
    expect(body.result!.content[0]!.text).toContain("dev-login error");
    expect(rustUrls).toEqual([]);
  });
});

describe("POST /mcp/tools — verify_rls (Refs #605)", () => {
  const ALLOWLIST = JSON.stringify(["google:dev@example.com"]);
  /** 検査の口は alc-auth-worker (`ALC_AUTH`) に在る (W9、Refs ippoan/rust-alc-api#680) */
  const RLS_URL = "https://alc-auth/internal/rls-check";
  /** `ALC_AUTH` の binding を global の fetch (`routeFetch` の記録) に通す */
  const ALC_AUTH_VIA_FETCH = { fetch: (req: Request) => globalThis.fetch(req) } as unknown as Fetcher;
  const VEIN_URL = "https://alc-vein/internal/db-role";
  const VEIN_UNBOUND = { bound: false, current_user: null, is_runtime_role: null };
  const VEIN_RT = { bound: true, current_user: "rt_role", is_runtime_role: true };
  const origFetch = globalThis.fetch;
  let backendCalls: Array<{ url: string; init?: RequestInit }> = [];

  function rlsBody(): Record<string, unknown> {
    return {
      ok: true,
      migrations: {
        applied: 159,
        max_version: 160,
        binary_count: 159,
        binary_max_version: 160,
        matches_binary: true,
      },
      runtime_role: {
        current_user: "rt_role",
        is_runtime_role: true,
        rolsuper: false,
        rolbypassrls: false,
        rolinherit: false,
        member_of_table_owner: false,
      },
      connections: [{ usename: "rt_role", count: 3 }],
      owner_role_connected: false,
      invariants: {
        violation_count: 0,
        checks: [
          { check_no: 0, title: "t0", violations: 0 },
          { check_no: 1, title: "t1", violations: 0 },
        ],
        violations: [],
      },
      state: {
        tables: [{ count: 2, rls_enabled: true, rls_forced: false, names: ["a", "b"] }],
        table_count: 2,
        views: [],
      },
      verdicts: { invariants: true, runtime_role: true, migrations: true, drift: true },
      drift: { matches_expected: true, tables: [] },
    };
  }

  /** tool が返す形: backend の値に `verdicts.vein` と `workers.vein` を足したもの。 */
  function toolOut(
    body: Record<string, unknown> = rlsBody(),
    vein: { bound: boolean; current_user: string | null; is_runtime_role: boolean | null } = VEIN_UNBOUND,
    veinVerdict: boolean | null = null,
  ): Record<string, unknown> {
    return {
      ...body,
      verdicts: { ...(body.verdicts as Record<string, unknown>), vein: veinVerdict },
      workers: { vein },
    };
  }

  /** vein の Service Binding の mock (`alc-binding-route.test.ts` の makeBinding と同じ型)。 */
  function makeVein(body: unknown = { current_user: "rt_role", is_runtime_role: true }, status = 200) {
    return {
      fetch: vi.fn(
        async (_url: string, _init?: RequestInit) => new Response(JSON.stringify(body), { status }),
      ),
    };
  }

  /** backend への要求を全部記録する (どの path でも同じ応答を返す)。 */
  function routeFetch(body: unknown = rlsBody(), status = 200): void {
    backendCalls = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (input instanceof Request) {
        const body = input.body === null ? undefined : await input.text();
        backendCalls.push({ url: input.url, init: { method: input.method, headers: input.headers, body } });
      } else {
        backendCalls.push({ url: String(input), init });
      }
      return new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;
  }

  /** 許可リストだけ入れる。`google_sub:<email>` の cache は入れない。 */
  function allowedEnv(vein?: ReturnType<typeof makeVein>): Env {
    const { env, kv } = envWithKv({
      ALC_AUTH: ALC_AUTH_VIA_FETCH,
      ...(vein ? { ALC_VEIN: vein as unknown as Fetcher } : {}),
    });
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    return env;
  }

  type RpcBody = {
    result?: { isError: boolean; content: Array<{ text: string }> };
    error?: { code: number; message: string };
  };

  async function callVerifyRls(env: Env, args: unknown = {}, jwt?: string): Promise<RpcBody> {
    const res = await handleMcpTools(
      await authedReq(jwt ?? (await googleUserJwt()), {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "verify_rls", arguments: args },
      }),
      env,
    );
    return (await res.json()) as RpcBody;
  }

  afterEach(() => {
    globalThis.fetch = origFetch;
  });

  it("tools/list に出て、inputSchema は引数を 1 つも持たない", async () => {
    const { env } = envWithKv();
    const res = await handleMcpTools(
      await authedReq(await googleUserJwt(), { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const body = (await res.json()) as {
      result: { tools: Array<{ name: string; inputSchema: Record<string, unknown> }> };
    };
    const tool = body.result.tools.find((t) => t.name === "verify_rls");
    expect(tool).toBeDefined();
    expect(tool!.inputSchema).toEqual({ type: "object", properties: {}, additionalProperties: false });
  });

  it("mcp.read だけの token には tools/list に出ず、呼んでも insufficient scope", async () => {
    const env = allowedEnv();
    routeFetch();
    const jwt = await googleUserJwt({ scope: "mcp.read" });
    const list = await handleMcpTools(
      await authedReq(jwt, { jsonrpc: "2.0", id: 1, method: "tools/list" }),
      env,
    );
    const listed = (await list.json()) as { result: { tools: Array<{ name: string }> } };
    expect(listed.result.tools.map((t) => t.name)).not.toContain("verify_rls");

    const body = await callVerifyRls(env, {}, jwt);
    expect(body.error?.message).toBe("insufficient scope: mcp.write required");
    expect(backendCalls).toEqual([]);
  });

  it.each<[string, string | undefined, string]>([
    ["許可リスト未設定", undefined, "dev-login error 403: dev_login_not_configured"],
    ["壊れた JSON", "not-json{", "dev-login error 403: dev_login_not_configured"],
    ["空配列", "[]", "dev-login error 403: not_in_allowlist"],
    ["リスト外", JSON.stringify(["google:other@example.com"]), "dev-login error 403: not_in_allowlist"],
  ])("%s は拒否し、backend も vein も 1 度も呼ばない", async (_label, raw, message) => {
    const vein = makeVein();
    const { env, kv } = envWithKv({ ALC_AUTH: ALC_AUTH_VIA_FETCH, ALC_VEIN: vein as unknown as Fetcher });
    if (raw !== undefined) kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = raw;
    routeFetch();
    const body = await callVerifyRls(env);
    expect(body.result?.isError).toBe(true);
    expect(body.result!.content[0]!.text).toBe(message);
    expect(backendCalls).toEqual([]);
    expect(vein.fetch).not.toHaveBeenCalled();
  });

  it("リスト内は backend へ GET をちょうど 1 回だけ送り、契約の値を返す (google_sub の cache 不要・利用者登録なし)", async () => {
    const env = allowedEnv();
    routeFetch();
    const body = await callVerifyRls(env);

    expect(body.result?.isError).toBe(false);
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual(toolOut());

    expect(backendCalls).toHaveLength(1);
    const { url, init } = backendCalls[0]!;
    expect(url).toBe(RLS_URL);
    expect(init?.method).toBe("GET");
    expect(init?.body).toBeUndefined();
    expect((init?.headers as Headers).has("X-Tenant-ID")).toBe(false);
    expect(backendCalls.some((c) => c.url.includes("upsert-google"))).toBe(false);
  });

  it("結果に invariants.checks (検査の一覧) と state (観測した値) が出る", async () => {
    const env = allowedEnv();
    routeFetch();
    const body = await callVerifyRls(env);
    const parsed = JSON.parse(body.result!.content[0]!.text) as {
      invariants: { checks: unknown[] };
      state: unknown;
    };
    expect(parsed.invariants.checks).toEqual([
      { check_no: 0, title: "t0", violations: 0 },
      { check_no: 1, title: "t1", violations: 0 },
    ]);
    expect(parsed.state).toEqual(rlsBody().state);
  });

  it("backend が state を取れなかった (null) ときも、合否はそのまま返す", async () => {
    const env = allowedEnv();
    routeFetch({ ...rlsBody(), state: null });
    const body = await callVerifyRls(env);
    expect(body.result?.isError).toBe(false);
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual(toolOut({ ...rlsBody(), state: null }));
  });

  it("backend が契約に無い key を返しても tool の出力に出ない", async () => {
    const env = allowedEnv();
    routeFetch({ ...rlsBody(), tenants: ["leak-marker"], database_url: "leak-marker" });
    const body = await callVerifyRls(env);
    expect(body.result?.isError).toBe(false);
    expect(body.result!.content[0]!.text).not.toContain("leak-marker");
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual(toolOut());
  });

  it.each([401, 404, 500])(
    "backend 非 200 (%i) は 502 rls_check_unavailable で、vein は呼ばない",
    async (status) => {
      const vein = makeVein();
      const env = allowedEnv(vein);
      routeFetch({ error: "x" }, status);
      const body = await callVerifyRls(env);
      expect(body.result?.isError).toBe(true);
      expect(body.result!.content[0]!.text).toBe("dev-login error 502: rls_check_unavailable");
      expect(backendCalls).toHaveLength(1);
      expect(vein.fetch).not.toHaveBeenCalled();
    },
  );

  it("backend の応答が契約の形でなければ 502 rls_check_unavailable で、vein は呼ばない", async () => {
    const vein = makeVein();
    const env = allowedEnv(vein);
    routeFetch({ ok: true });
    const body = await callVerifyRls(env);
    expect(body.result!.content[0]!.text).toBe("dev-login error 502: rls_check_unavailable");
    expect(vein.fetch).not.toHaveBeenCalled();
  });

  it("backend の verdicts が欠け・型違いなら 502 rls_check_unavailable (内訳を読めないまま合否を返さない)", async () => {
    const env = allowedEnv();
    routeFetch({ ...rlsBody(), verdicts: { invariants: true, runtime_role: true, migrations: true } });
    const body = await callVerifyRls(env);
    expect(body.result!.content[0]!.text).toBe("dev-login error 502: rls_check_unavailable");
  });

  it("vein が bind されていれば backend へ GET 1 回・vein へ GET 1 回で、workers.vein と verdicts.vein が出る", async () => {
    const vein = makeVein();
    const env = allowedEnv(vein);
    routeFetch();
    const body = await callVerifyRls(env);

    expect(body.result?.isError).toBe(false);
    const parsed = JSON.parse(body.result!.content[0]!.text) as Record<string, unknown>;
    expect(parsed).toEqual(toolOut(rlsBody(), VEIN_RT, true));
    expect(parsed.ok).toBe(true);

    expect(backendCalls).toHaveLength(1);
    expect(backendCalls[0]!.url).toBe(RLS_URL);
    expect(backendCalls[0]!.init?.method).toBe("GET");
    expect(vein.fetch).toHaveBeenCalledTimes(1);
    const [veinUrl, veinInit] = vein.fetch.mock.calls[0]!;
    expect(veinUrl).toBe(VEIN_URL);
    expect(veinInit?.method).toBe("GET");
    expect(veinInit?.body).toBeUndefined();
    expect([...new Headers(veinInit?.headers).keys()]).toEqual([]);
  });

  it("vein が余分な key を返しても tool の出力に出ない", async () => {
    const env = allowedEnv(
      makeVein({ current_user: "rt_role", is_runtime_role: true, database_url: "leak-marker" }),
    );
    routeFetch();
    const body = await callVerifyRls(env);
    expect(body.result!.content[0]!.text).not.toContain("leak-marker");
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual(toolOut(rlsBody(), VEIN_RT, true));
  });

  it("vein が実行用ロールで繋いでいなければ ok: false で、原因は verdicts.vein で読める", async () => {
    const role = { current_user: "owner_role", is_runtime_role: false };
    const env = allowedEnv(makeVein(role));
    routeFetch();
    const body = await callVerifyRls(env);
    expect(body.result?.isError).toBe(false);
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual({
      ...toolOut(rlsBody(), { bound: true, ...role }, false),
      ok: false,
    });
  });

  it.each<[string, () => ReturnType<typeof makeVein>]>([
    ["非 200", () => makeVein({ error: "x" }, 500)],
    ["形が違う", () => makeVein({ current_user: "rt_role" })],
    [
      "例外",
      () => ({
        fetch: vi.fn(async (_url: string, _init?: RequestInit): Promise<Response> => {
          throw new Error("binding down");
        }),
      }),
    ],
  ])("vein が失敗 (%s) しても backend の値は返り、ok: false・verdicts.vein: false になる", async (_label, mk) => {
    const vein = mk();
    const env = allowedEnv(vein);
    routeFetch();
    const body = await callVerifyRls(env);
    expect(body.result?.isError).toBe(false);
    expect(JSON.parse(body.result!.content[0]!.text)).toEqual({
      ...toolOut(rlsBody(), { bound: true, current_user: null, is_runtime_role: null }, false),
      ok: false,
    });
    expect(backendCalls).toHaveLength(1);
    expect(vein.fetch).toHaveBeenCalledTimes(1);
  });

  it("backend の内訳のどれかが false なら ok: false で、drift と verdicts がそのまま出る", async () => {
    const env = allowedEnv(makeVein());
    const drift = { matches_expected: false, tables: [{ name: "table x", expected: {}, actual: {} }] };
    const backend = {
      ...rlsBody(),
      ok: false,
      verdicts: { invariants: true, runtime_role: true, migrations: true, drift: false },
      drift,
    };
    routeFetch(backend);
    const body = await callVerifyRls(env);
    const parsed = JSON.parse(body.result!.content[0]!.text) as Record<string, unknown>;
    expect(parsed).toEqual(toolOut(backend, VEIN_RT, true));
    expect(parsed.ok).toBe(false);
    expect(parsed.drift).toEqual(drift);
  });

  it.each([true, false])(
    "verdicts と drift を返さない古い backend (ok: %s) でも結果を返し、4 つは null・ok は backend の値",
    async (backendOk) => {
      const env = allowedEnv(makeVein());
      const { verdicts: _v, drift: _d, ...old } = rlsBody();
      routeFetch({ ...old, ok: backendOk });
      const body = await callVerifyRls(env);
      expect(body.result?.isError).toBe(false);
      expect(JSON.parse(body.result!.content[0]!.text)).toEqual({
        ...old,
        ok: backendOk,
        verdicts: { invariants: null, runtime_role: null, migrations: null, drift: null, vein: true },
        drift: null,
        workers: { vein: VEIN_RT },
      });
    },
  );

  it("backend の ok が false なら、内訳が全部 true でも tool の ok は false", async () => {
    const env = allowedEnv(makeVein());
    routeFetch({ ...rlsBody(), ok: false });
    const body = await callVerifyRls(env);
    expect((JSON.parse(body.result!.content[0]!.text) as { ok: boolean }).ok).toBe(false);
  });

  it("arguments に何を渡しても backend と vein への要求は変わらない", async () => {
    const vein = makeVein();
    const env = allowedEnv(vein);
    routeFetch();
    const body = await callVerifyRls(env, {
      sql: "select 1",
      table: "users",
      tenant_id: "tenant-uuid-1",
      path: "/api/other",
    });
    expect(body.result?.isError).toBe(false);
    expect(backendCalls).toHaveLength(1);
    const { url, init } = backendCalls[0]!;
    expect(url).toBe(RLS_URL);
    expect(init?.method).toBe("GET");
    expect(init?.body).toBeUndefined();
    const headers = init?.headers as Headers;
    expect(headers.has("X-Tenant-ID")).toBe(false);
    expect([...headers.keys()]).toEqual(["x-internal-shared-secret"]);

    expect(vein.fetch).toHaveBeenCalledTimes(1);
    const [veinUrl, veinInit] = vein.fetch.mock.calls[0]!;
    expect(veinUrl).toBe(VEIN_URL);
    expect(veinInit?.method).toBe("GET");
    expect(veinInit?.body).toBeUndefined();
    expect([...new Headers(veinInit?.headers).keys()]).toEqual([]);
  });
});

describe("POST /mcp/tools — dtako_restore (W9、Refs ippoan/rust-alc-api#680)", () => {
  const ALLOWLIST = JSON.stringify(["google:dev@example.com"]);
  const TENANT = "22222222-2222-2222-2222-222222222222";

  function makeDtako(body: unknown = { restored: 3 }, status = 200) {
    return {
      fetch: vi.fn(async (_url: string, _init?: RequestInit) =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), { status })),
    };
  }

  function allowedEnv(dtako?: ReturnType<typeof makeDtako>): Env {
    const { env, kv } = envWithKv(dtako ? { ALC_DTAKO: dtako as unknown as Fetcher } : {});
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = ALLOWLIST;
    return env;
  }

  type RpcBody = {
    result?: { isError: boolean; content: Array<{ text: string }> };
    error?: { code: number; message: string };
  };

  async function callRestore(env: Env, args: unknown, jwt?: string): Promise<RpcBody> {
    const res = await handleMcpTools(
      await authedReq(jwt ?? (await googleUserJwt()), {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "dtako_restore", arguments: args },
      }),
      env,
    );
    return (await res.json()) as RpcBody;
  }

  function out(body: RpcBody): Record<string, unknown> {
    expect(body.result?.isError).toBe(false);
    return JSON.parse(body.result!.content[0]!.text) as Record<string, unknown>;
  }

  it("tools/list に出て、引数は tenant_id と date の 2 つ (mcp.read には出ない)", async () => {
    const { env } = envWithKv();
    const list = async (scope?: string) => {
      const res = await handleMcpTools(
        await authedReq(await googleUserJwt(scope ? { scope } : {}), { jsonrpc: "2.0", id: 1, method: "tools/list" }),
        env,
      );
      return ((await res.json()) as { result: { tools: Array<{ name: string; inputSchema: { required: string[] } }> } })
        .result.tools;
    };
    const tool = (await list()).find((t) => t.name === "dtako_restore");
    expect(tool!.inputSchema.required).toEqual(["tenant_id", "date"]);
    expect((await list("mcp.read")).map((t) => t.name)).not.toContain("dtako_restore");
  });

  it("許可リストの人は、alc-dtako の内部口へ X-Tenant-ID と {date} を POST し、書き戻した行数を返す", async () => {
    const dtako = makeDtako();
    const body = await callRestore(allowedEnv(dtako), { tenant_id: TENANT, date: "2026-03-01" });
    expect(out(body)).toEqual({ tenant_id: TENANT, date: "2026-03-01", restored: 3 });
    expect(dtako.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = dtako.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-dtako/internal/archive/restore");
    expect(init?.method).toBe("POST");
    expect(init?.headers).toEqual({ "Content-Type": "application/json", "X-Tenant-ID": TENANT });
    expect(JSON.parse(init?.body as string)).toEqual({ date: "2026-03-01" });
  });

  it.each<[string, Record<string, unknown>, string]>([
    ["tenant_id が UUID でない", { tenant_id: "x", date: "2026-03-01" }, "dev-login error 400: tenant_id must be a UUID"],
    ["tenant_id 欠け", { date: "2026-03-01" }, "dev-login error 400: tenant_id must be a UUID"],
    ["date の形が違う", { tenant_id: TENANT, date: "2026-3-1" }, "dev-login error 400: date must be YYYY-MM-DD"],
    ["date 欠け", { tenant_id: TENANT }, "dev-login error 400: date must be YYYY-MM-DD"],
  ])("%s は呼ばずに拒否", async (_label, args, message) => {
    const dtako = makeDtako();
    const body = await callRestore(allowedEnv(dtako), args);
    expect(body.result?.isError).toBe(true);
    expect(body.result!.content[0]!.text).toBe(message);
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("許可リスト外は拒否し、alc-dtako を呼ばない", async () => {
    const dtako = makeDtako();
    const { env, kv } = envWithKv({ ALC_DTAKO: dtako as unknown as Fetcher });
    kv._data[DEV_LOGIN_ALLOWED_SUBJECTS_KV_KEY] = JSON.stringify(["google:other@example.com"]);
    const body = await callRestore(env, { tenant_id: TENANT, date: "2026-03-01" });
    expect(body.result!.content[0]!.text).toBe("dev-login error 403: not_in_allowlist");
    expect(dtako.fetch).not.toHaveBeenCalled();
  });

  it("binding が無ければ not_configured", async () => {
    const body = await callRestore(allowedEnv(), { tenant_id: TENANT, date: "2026-03-01" });
    expect(out(body)).toEqual({ tenant_id: TENANT, date: "2026-03-01", error: "not_configured" });
  });

  it.each<[string, unknown, number]>([
    ["404 (退避が無い)", { error: "not_found" }, 404],
    ["422 (別の会社の行)", { error: "tenant_mismatch" }, 422],
    ["200 だが JSON でない", "not json", 200],
    ["200 だが restored が無い", { ok: true }, 200],
  ])("%s は backend_error (status と本文の先頭)", async (_label, resBody, status) => {
    const dtako = makeDtako(resBody, status);
    const body = await callRestore(allowedEnv(dtako), { tenant_id: TENANT, date: "2026-03-01" });
    const text = typeof resBody === "string" ? resBody : JSON.stringify(resBody);
    expect(out(body)).toEqual({ tenant_id: TENANT, date: "2026-03-01", error: "backend_error", status, body: text });
  });
});
