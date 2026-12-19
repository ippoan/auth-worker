import { describe, it, expect, vi } from "vitest";
import { createMockEnv } from "./helpers/mock-env";
import { FAKE_ALC_AUTH_SECRET, createFakeAlcAuth } from "./helpers/fake-alc-auth";
import type { Env } from "../src/index";
import { VehicleDocumentEntrypoint } from "../src/vehicle-document-entrypoint";
import { MachineCredentialEntrypoint } from "../src/machine-credential-entrypoint";
import { createMachineCredential } from "../src/lib/machine-credential";
import { sha256Hex } from "../src/lib/device";

/** テスト固有のダミー UUID (本番の値ではない)。 */
const TENANT = "77777777-7777-7777-7777-777777777777";
const DTAKO = "https://dtako.ippoan.org";
const ctx = {} as unknown as ExecutionContext;
const pdfOf = (text: string) => new TextEncoder().encode(text).buffer as ArrayBuffer;
const PDF = pdfOf("%PDF-1.5 doc");

/** 用途 `purpose` の資格情報で `PDF` のチケットを取る。 */
async function setup(purpose = "etc-scan") {
  const carins = {
    fetch: vi.fn(async (_url: string, _init?: RequestInit) => new Response('{"id":"d"}', { status: 201, headers: { "Content-Type": "application/json" } })),
  };
  const env: Env = createMockEnv({
    ALC_AUTH: createFakeAlcAuth().fetcher,
    INTERNAL_SHARED_SECRET: FAKE_ALC_AUTH_SECRET,
    MACHINE_CRED_ENV: "staging",
    ALC_CARINS: carins as unknown as Fetcher,
  });
  const c = (await createMachineCredential(env, TENANT, purpose, "複合機"))!;
  const auth = `Basic ${btoa(`${c.username}:${c.password}`)}`;
  const issued = await new MachineCredentialEntrypoint(ctx, env).issueTicket(auth, purpose, await sha256Hex(PDF));
  return { env, carins, ticket: issued!.ticket };
}
const send = (env: Env, ticket: string, pdf: ArrayBuffer = PDF) =>
  new VehicleDocumentEntrypoint(ctx, env).importVehicleDocument(ticket, "書類.pdf", pdf);

describe("VehicleDocumentEntrypoint (ippoan/nuxt-vehicle-maintenance#16)", () => {
  it("RPC で呼べるメソッドは importVehicleDocument だけ", () => {
    expect(Object.getOwnPropertyNames(VehicleDocumentEntrypoint.prototype)).toEqual(["constructor", "importVehicleDocument"]);
  });

  it("チケットの tenant で alc-carins に multipart で渡し、応答をそのまま返す", async () => {
    const { env, carins, ticket } = await setup();
    expect(await send(env, ticket)).toEqual({ status: 201, body: '{"id":"d"}', contentType: "application/json" });
    const [url, init] = carins.fetch.mock.calls[0]!;
    expect(url).toBe("https://alc-carins/api/maintenance/new-vehicle-documents");
    expect(init!.method).toBe("POST");
    // Content-Type は付けない (boundary は fetch が付ける)
    expect(init!.headers).toEqual({ "X-Tenant-ID": TENANT });
    const file = (init!.body as FormData).get("file") as File;
    expect([file.name, file.type, await file.text()]).toEqual(["書類.pdf", "application/pdf", "%PDF-1.5 doc"]);
  });

  it("★ 別の PDF・別の用途・でたらめのチケットは 401 で、alc-carins を呼ばない", async () => {
    const { env, carins, ticket } = await setup();
    const leave = await setup("leave-scan");
    const denied = { status: 401, body: '{"error":"ticket_rejected"}', contentType: "application/json" };
    expect(await send(env, ticket, pdfOf("%PDF-1.5 other"))).toEqual(denied);
    expect(await send(env, "x.y.z")).toEqual(denied);
    expect(await send(leave.env, leave.ticket)).toEqual(denied);
    // 発行の後に dtako の許可から外された tenant
    const removed = { ...env, APP_TENANT_ACL: JSON.stringify({ apps: { [DTAKO]: [] } }) } as Env;
    expect(await send(removed, ticket)).toEqual(denied);
    expect(carins.fetch).not.toHaveBeenCalled();
    expect(leave.carins.fetch).not.toHaveBeenCalled();
  });

  it("引数の形が違えば 400、資格情報を確かめられない・binding が無いは 503、届かないは 502", async () => {
    const { env, carins, ticket } = await setup();
    expect((await send(env, ticket, "%PDF-" as unknown as ArrayBuffer)).status).toBe(400);
    const down = { ...env, ALC_AUTH: { fetch: async () => new Response("x", { status: 500 }) } as unknown as Fetcher } as Env;
    expect((await send(down, ticket)).body).toBe('{"error":"ticket_unavailable"}');
    expect((await send({ ...env, ALC_CARINS: undefined } as Env, ticket)).body).toBe('{"error":"import_unconfigured"}');
    carins.fetch.mockRejectedValue(new Error("down"));
    expect((await send(env, ticket)).body).toBe('{"error":"upstream_unreachable"}');
  });
});
