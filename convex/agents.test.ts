// @vitest-environment node
/// <reference types="vite/client" />
import {
  generateKeyPairSync,
  randomBytes,
  createHash,
  sign,
} from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { encodeCBOR, type CBORType } from "@levischuck/tiny-cbor";
import { convexTest } from "convex-test";
import type { FunctionArgs } from "convex/server";
import { expect, test, vi, afterEach } from "vitest";
import { api, internal } from "./_generated/api";
import schema from "./schema";
import { AgentRuntime, exportPublic } from "../agent/runtime";
import {
  approvalBytes,
  encode64,
  sealField,
  signatureAlgorithm,
  signingAlgorithm,
  type Delivery,
} from "../src/lib/agentProtocol";
import type { Id } from "./_generated/dataModel";

const modules = import.meta.glob("./**/*.ts");
const origin = "https://vault.example.test";
const hash = (data: string | Buffer) =>
  createHash("sha256").update(data).digest();
const base64url = (data: Uint8Array) => Buffer.from(data).toString("base64url");
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

// Minimal software authenticator: real ES256 signatures and CBOR "none" attestation.
// The deployed verifier, challenge lookup and counter checks all run unmocked.
function authenticator() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = publicKey.export({ format: "jwk" });
  const credential = randomBytes(32);
  const id = base64url(credential);
  const rp = hash(new URL(origin).hostname);
  const client = (challenge: string, type: string) =>
    Buffer.from(
      JSON.stringify({ type, origin, challenge, crossOrigin: false }),
    );
  const cose = encodeCBOR(
    new Map<number, CBORType>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(jwk.x!, "base64url")],
      [-3, Buffer.from(jwk.y!, "base64url")],
    ]),
  );
  return {
    enroll(challenge: string) {
      const authData = Buffer.concat([
        rp,
        Buffer.from([0x45, 0, 0, 0, 0]),
        Buffer.alloc(16),
        Buffer.from([0, 32]),
        credential,
        cose,
      ]);
      const attestation = encodeCBOR(
        new Map<string, CBORType>([
          ["fmt", "none"],
          ["attStmt", new Map()],
          ["authData", authData],
        ]),
      );
      return JSON.stringify({
        id,
        rawId: id,
        type: "public-key",
        clientExtensionResults: {},
        response: {
          attestationObject: base64url(attestation),
          clientDataJSON: base64url(client(challenge, "webauthn.create")),
        },
      });
    },
    assert(challenge: string, uv = true) {
      const data = client(challenge, "webauthn.get");
      const authData = Buffer.concat([
        rp,
        Buffer.from([uv ? 5 : 1, 0, 0, 0, 1]),
      ]);
      const signature = sign(
        "sha256",
        Buffer.concat([authData, hash(data)]),
        privateKey,
      );
      return JSON.stringify({
        id,
        rawId: id,
        type: "public-key",
        clientExtensionResults: {},
        response: {
          authenticatorData: base64url(authData),
          clientDataJSON: base64url(data),
          signature: base64url(signature),
        },
      });
    },
  };
}
async function fixture(jiraSite?: string) {
  vi.stubEnv("NEBULA_ORIGIN", origin);
  const t = convexTest(schema, modules);
  const issuer = "https://api.workos.com/user_management/test";
  const identity = {
    issuer,
    subject: "owner",
    tokenIdentifier: issuer + "|owner",
  };
  const owner = t.withIdentity(identity);
  const device = await crypto.subtle.generateKey(signingAlgorithm, false, [
    "sign",
    "verify",
  ]);
  const userId = await owner.mutation(
    internal.bootstrap.initializeVerifiedWorkos,
    {
      issuer,
      tokenIdentifier: identity.tokenIdentifier,
      providerUserId: identity.subject,
      emailVerified: true,
      email: "owner@example.test",
      displayName: "Owner",
      publicKeyJwk: "public",
      publicSigningKeyJwk: JSON.stringify(
        await crypto.subtle.exportKey("jwk", device.publicKey),
      ),
      keyEnvelopes: (
        ["local", "development", "uat", "production"] as const
      ).map((environment) => ({ environment, wrappedKey: "wrapped" })),
    },
  );
  const deviceId = (
    await owner.query(api.devices.listMine, { now: Date.now() })
  )[0]._id;
  const projectId = (await owner.query(api.projects.list, {}))[0]._id;
  const save = (name: string, environment: "development" | "local") =>
    owner.mutation(api.secrets.save, {
      projectId,
      environment,
      cryptoId: name,
      name,
      type: "apiKey",
      payload: {
        ciphertext: "hidden",
        iv: "iv",
        wrappedKey: "wrapped",
        algorithm: "AES-256-GCM+AES-KW",
        aadVersion: 1,
      },
    });
  const { secretId, valueId } = await save("Jira", "development");
  await save("Private", "local");
  await save("Other", "development");
  const keys = await crypto.subtle.generateKey(signingAlgorithm, false, [
    "sign",
    "verify",
  ]);
  const agentId = await owner.mutation(api.agents.register, {
    label: "Codex",
    machine: "test",
    environment: "development",
    projectId,
    secretIds: [secretId],
    signingKey: await exportPublic(keys.publicKey),
    jiraSite,
  });
  const exchange = vi.fn((args: FunctionArgs<typeof api.agents.exchange>) =>
    t.mutation(api.agents.exchange, args),
  );
  const runtime = new AgentRuntime(
    agentId,
    keys.privateKey,
    exchange,
    "owner@example.test",
  );
  const passkey = authenticator();
  async function begin(requestId?: Id<"agentRequests">) {
    const options = JSON.parse(
      await owner.action(api.agentPasskeys.begin, { deviceId, requestId }),
    ) as { challenge: string };
    return options.challenge;
  }
  async function finish(
    challenge: string,
    response: string,
    requestId?: Id<"agentRequests">,
    delivery?: Delivery,
  ) {
    const signature = encode64(
      await crypto.subtle.sign(
        signatureAlgorithm,
        device.privateKey,
        approvalBytes(deviceId, challenge, response, delivery),
      ),
    );
    return owner.action(api.agentPasskeys.finish, {
      deviceId,
      requestId,
      signature,
      response,
      delivery,
    });
  }
  async function approve(requestId: Id<"agentRequests">, negative = false) {
    const enrollment = await begin();
    await finish(enrollment, passkey.enroll(enrollment));
    const challenge = await begin(requestId);
    const [request] = await owner.query(api.agents.pending, {});
    const delivery = await sealField(
      requestId,
      request.recipient,
      "synthetic-token",
    );
    if (negative) {
      await expect(
        finish(
          challenge,
          passkey.assert(challenge, false),
          requestId,
          delivery,
        ),
      ).rejects.toThrow();
      await expect(
        finish(challenge, passkey.assert(enrollment), requestId, delivery),
      ).rejects.toThrow();
    }
    const assertion = passkey.assert(challenge);
    await finish(challenge, assertion, requestId, delivery);
    await expect(
      finish(challenge, assertion, requestId, delivery),
    ).rejects.toThrow();
  }
  return {
    owner,
    t,
    agentId,
    runtime,
    secretId,
    valueId,
    approve,
    exchange,
    userId,
    deviceId,
  };
}
test("metadata only, signed requests, passkey verification, atomic redemption and private delivery", async () => {
  const { runtime, secretId, approve, exchange, t, owner } = await fixture();
  try {
    const list = await runtime.list();
    expect(list).toEqual([
      {
        secretId,
        project: "General",
        environment: "development",
        field: "apiKey",
        name: "Jira",
        version: 1,
      },
    ]);
    const signed = exchange.mock.calls[0][0];
    await expect(
      t.mutation(api.agents.exchange, { ...signed, at: signed.at + 1 }),
    ).rejects.toThrow("signature");
    const { requestId } = await runtime.request(secretId, "Read the ticket");
    const request = exchange.mock.calls.at(-1)![0];
    await expect(t.mutation(api.agents.exchange, request)).rejects.toThrow(
      "already used",
    );
    expect(await runtime.update("redeem", requestId)).toMatchObject({
      state: "pending",
    });
    await approve(requestId, true);
    expect(await runtime.update("status", requestId)).toMatchObject({
      state: "approved",
    });
    const history = await owner.query(api.agents.history, {
      paginationOpts: { numItems: 10, cursor: null },
    });
    expect(history.page[0]).not.toHaveProperty("delivery");
    const results = await Promise.all([
      runtime.update("redeem", requestId),
      runtime.update("redeem", requestId),
    ]);
    const files = results.flatMap((item) =>
      "path" in item && item.path ? [item.path] : [],
    );
    expect(files).toHaveLength(1);
    const path = files[0];
    expect(await readFile(path, "utf8")).toBe("synthetic-token");
    if (process.platform !== "win32")
      expect((await stat(path)).mode & 0o077).toBe(0);
    const stored = await t.run((ctx) => ctx.db.get("agentRequests", requestId));
    expect(stored?.state).toBe("redeemed");
    expect(stored).not.toHaveProperty("delivery");
    await runtime.dispose();
    await expect(stat(path)).rejects.toThrow();
  } finally {
    await runtime.dispose();
  }
}, 20000);

test("a different vault member cannot approve, revoke or inspect another member's queue", async () => {
  const { owner, t, agentId, deviceId, runtime, secretId } = await fixture();
  const { requestId } = await runtime.request(
    secretId,
    "Check member isolation",
  );
  const other = t.withIdentity({ subject: "other", tokenIdentifier: "other" });
  await t.run((ctx) =>
    ctx.db.insert("users", {
      displayName: "Other",
      email: "other@example.test",
      tokenIdentifier: "other",
      role: "systemAdministrator",
      status: "active",
      createdAt: Date.now(),
      updatedAt: Date.now(),
    }),
  );
  expect(await other.query(api.agents.pending, {})).toEqual([]);
  await expect(
    other.action(api.agentPasskeys.begin, { deviceId, requestId }),
  ).rejects.toThrow();
  await expect(
    other.mutation(api.agents.deny, { id: requestId }),
  ).rejects.toThrow();
  await expect(
    other.mutation(api.agents.revoke, { id: agentId }),
  ).rejects.toThrow();
  expect(await owner.query(api.agents.pending, {})).toHaveLength(1);
  await runtime.update("cancel", requestId);
}, 20000);

test("revoking an approved grant clears the delivery without overwriting the approval time", async () => {
  const { owner, t, runtime, secretId, approve } = await fixture();
  const { requestId } = await runtime.request(
    secretId,
    "Test grant revocation",
  );
  await approve(requestId);
  const before = await t.run((ctx) => ctx.db.get("agentRequests", requestId));
  await owner.mutation(api.agents.deny, { id: requestId });
  const after = await t.run((ctx) => ctx.db.get("agentRequests", requestId));
  expect(after?.decidedAt).toBe(before?.decidedAt);
  expect(after?.delivery).toBeUndefined();
  expect(await runtime.update("redeem", requestId)).toMatchObject({
    state: "revoked",
  });
}, 20000);

test.each(["deny", "cancel", "expire", "revoke", "rotate", "device", "grant"])(
  "blocks delivery after %s",
  async (mode) => {
    const {
      runtime,
      secretId,
      approve,
      t,
      agentId,
      owner,
      valueId,
      deviceId,
      userId,
    } = await fixture();
    const { requestId } = await runtime.request(secretId, "Check access");
    if (mode === "deny")
      await owner.mutation(api.agents.deny, { id: requestId });
    else if (mode === "cancel") {
      expect(await runtime.update("cancel", requestId)).toMatchObject({
        state: "cancelled",
      });
      return;
    } else {
      await approve(requestId);
      if (mode === "expire")
        await t.run((ctx) =>
          ctx.db.patch("agentRequests", requestId, {
            expiresAt: Date.now() - 1,
          }),
        );
      if (mode === "revoke")
        await owner.mutation(api.agents.revoke, { id: agentId });
      if (mode === "rotate")
        await t.run((ctx) =>
          ctx.db.patch("secretValues", valueId, { version: 2 }),
        );
      if (mode === "device")
        await t.run((ctx) =>
          ctx.db.patch("devices", deviceId, { status: "revoked" }),
        );
      if (mode === "grant")
        await t.run(async (ctx) => {
          const grant = await ctx.db
            .query("environmentGrants")
            .withIndex("by_userId_and_environment", (q) =>
              q.eq("userId", userId).eq("environment", "development"),
            )
            .unique();
          await ctx.db.patch("environmentGrants", grant!._id, {
            status: "revoked",
          });
        });
    }
    if (mode === "deny" || mode === "expire")
      expect(await runtime.update("redeem", requestId)).toMatchObject({
        state: mode === "deny" ? "denied" : "expired",
      });
    else await expect(runtime.update("redeem", requestId)).rejects.toThrow();
  },
  20000,
);

test("Jira runtime only returns the approved issue and disables redirects", async () => {
  const { runtime, secretId, approve } = await fixture("demo.atlassian.net");
  await expect(runtime.request(secretId, "Read", "../other")).rejects.toThrow();
  const { requestId } = await runtime.request(secretId, "Read issue", "DEMO-7");
  await approve(requestId);
  const fetch = vi.fn(() =>
    Response.json({
      fields: {
        summary: "Sample",
        status: { name: "Open" },
        description: null,
      },
    }),
  );
  vi.stubGlobal("fetch", fetch);
  const result = await runtime.update("redeem", requestId);
  expect(result).toEqual({
    issue: "DEMO-7",
    summary: "Sample",
    status: "Open",
    description: null,
  });
  expect(fetch).toHaveBeenCalledWith(
    "https://demo.atlassian.net/rest/api/3/issue/DEMO-7?fields=summary,status,description",
    expect.objectContaining({ redirect: "error" }),
  );
}, 20000);
