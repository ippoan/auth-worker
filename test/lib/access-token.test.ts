import { describe, it, expect } from "vitest";
import { createAccessToken } from "../../src/lib/access-token";
import { verifyJwt } from "../../src/lib/jwt";
import { DEVELOPER_EMAILS, isDeveloperGoogleSession } from "../../src/lib/developer";

const SECRET = "access-token-test-secret";
const USER = { id: "user-1", email: "op@example.com", name: "Op", tenant_id: "tenant-a", role: "admin" };

describe("createAccessToken の idp claim (Refs ippoan/alc-app#387)", () => {
  it("第 5 引数なし: payload に idp の key が無い (既存 3 経路の token は変わらない)", async () => {
    const token = await createAccessToken(USER, SECRET, "org-a");
    const payload = await verifyJwt(token, SECRET, "prod");
    expect(payload).not.toBeNull();
    expect(payload).not.toHaveProperty("idp");
    expect(Object.keys(payload!).sort()).toEqual(
      ["email", "exp", "iat", "name", "org_slug", "role", "sub", "tenant_id"].sort(),
    );
  });

  it("\"google\" を渡すと idp: \"google\" が載る (ほかの claim は同じ)", async () => {
    const now = Math.floor(Date.now() / 1000);
    const plain = await verifyJwt(await createAccessToken(USER, SECRET, null, now), SECRET, "prod");
    const google = await verifyJwt(
      await createAccessToken(USER, SECRET, null, now, "google"),
      SECRET,
      "prod",
    );
    expect(google!.idp).toBe("google");
    expect(google).toEqual({ ...plain, idp: "google" });
  });

  it("\"lineworks\" を渡すと idp: \"lineworks\" が載る (ほかの claim は同じ。Refs ippoan/alc-app#1182)", async () => {
    const now = Math.floor(Date.now() / 1000);
    const plain = await verifyJwt(await createAccessToken(USER, SECRET, null, now), SECRET, "prod");
    const lw = await verifyJwt(await createAccessToken(USER, SECRET, null, now, "lineworks"), SECRET, "prod");
    expect(lw).toEqual({ ...plain, idp: "lineworks" });
  });

  it("★ 開発者のメールでも idp: \"lineworks\" の token は開発者と判定されない (判定は idp === \"google\" の厳密比較)", async () => {
    // 開発者のメールアドレスの値はテストに書かない (登録簿の先頭を借りる)。
    const dev = { ...USER, email: DEVELOPER_EMAILS[0]! };
    const session = async (provider?: "google" | "lineworks") => {
      const p = await verifyJwt(await createAccessToken(dev, SECRET, null, undefined, provider), SECRET, "prod");
      return { email: p!.email as string, tokenKind: "", idp: (p!.idp as string | undefined) || "" };
    };
    expect(isDeveloperGoogleSession(await session("lineworks"))).toBe(false);
    expect(isDeveloperGoogleSession(await session())).toBe(false);
    expect(isDeveloperGoogleSession(await session("google"))).toBe(true);
  });
});

describe("createAccessToken の perms claim (Refs ohishi-exp/rust-leave-worker#1)", () => {
  it("permissions が無い・空なら perms の key が無い", async () => {
    for (const user of [USER, { ...USER, permissions: [] }]) {
      const payload = await verifyJwt(await createAccessToken(user, SECRET, null), SECRET, "prod");
      expect(payload).not.toHaveProperty("perms");
    }
  });

  it("permissions があれば perms に載る (ほかの claim は同じ)", async () => {
    const now = Math.floor(Date.now() / 1000);
    const plain = await verifyJwt(await createAccessToken(USER, SECRET, "org-a", now), SECRET, "prod");
    const withPerms = await verifyJwt(
      await createAccessToken({ ...USER, permissions: ["leave.use"] }, SECRET, "org-a", now),
      SECRET,
      "prod",
    );
    expect(withPerms).toEqual({ ...plain, perms: ["leave.use"] });
  });
});
