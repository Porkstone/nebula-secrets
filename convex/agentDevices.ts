import { v } from "convex/values";
import {
  query,
  internalQuery,
  mutation,
  internalMutation,
  type QueryCtx,
} from "./_generated/server";
import type { Id } from "./_generated/dataModel";
import { requireActor, appendAudit } from "./lib/access";
import { optionalEnv } from "./lib/optionalEnv";
import { credential, delivery, subscription } from "./agentModel";
import { currentValue } from "./agents";
import { encryptedPayloadValidator, secretTypeValidator } from "./validators";

const target = {
  deviceId: v.id("devices"),
  requestId: v.optional(v.id("agentRequests")),
};
async function context(ctx: QueryCtx, deviceId: Id<"devices">) {
  const actor = await requireActor(ctx);
  const device = await ctx.db.get("devices", deviceId);
  if (
    !device ||
    device.userId !== actor._id ||
    device.status !== "active" ||
    !device.publicSigningKeyJwk
  )
    throw Error("Active signing device required.");
  const record = await ctx.db
    .query("agentDevices")
    .withIndex("by_deviceId", (q) => q.eq("deviceId", deviceId))
    .unique();
  return { actor, signingKey: device.publicSigningKeyJwk, record };
}
async function pending(
  ctx: QueryCtx,
  id: Id<"agentRequests">,
  owner: Id<"users">,
) {
  const request = await ctx.db.get("agentRequests", id);
  if (!request || request.owner !== owner || request.state !== "pending")
    throw Error("Request unavailable.");
  const row = await currentValue(ctx, request);
  return { request, row };
}
export const payload = query({
  args: { deviceId: v.id("devices"), requestId: v.id("agentRequests") },
  returns: v.object({
    cryptoId: v.string(),
    type: secretTypeValidator,
    payload: encryptedPayloadValidator,
  }),
  handler: async (ctx, { deviceId, requestId }) => {
    const { actor } = await context(ctx, deviceId);
    const { row } = await pending(ctx, requestId, actor._id);
    return {
      cryptoId: row.definition.cryptoId,
      type: row.definition.type,
      payload: row.value.payload,
    };
  },
});
export const settings = query({
  args: { deviceId: v.id("devices") },
  returns: v.object({
    enrolled: v.boolean(),
    notifications: v.boolean(),
    pushKey: v.union(v.string(), v.null()),
    origin: v.union(v.string(), v.null()),
  }),
  handler: async (ctx, { deviceId }) => {
    const { record } = await context(ctx, deviceId);
    return {
      enrolled: !!record?.credential,
      notifications: !!record?.subscription,
      pushKey:
        (optionalEnv("VAPID_PRIVATE_KEY") &&
          optionalEnv("VAPID_SUBJECT") &&
          optionalEnv("VAPID_PUBLIC_KEY")) ||
        null,
      origin: optionalEnv("NEBULA_ORIGIN") ?? null,
    };
  },
});
export const start = internalMutation({
  args: { ...target, challenge: v.string() },
  returns: v.object({
    userName: v.string(),
    credentialId: v.optional(v.string()),
  }),
  handler: async (ctx, { deviceId, requestId, challenge }) => {
    const { actor, record } = await context(ctx, deviceId);
    let challengeExpires = Date.now() + 90000;
    if (requestId) {
      if (!record?.credential) throw Error("Register a passkey first.");
      const { request } = await pending(ctx, requestId, actor._id);
      if (request.expiresAt <= Date.now()) throw Error("Expired request.");
      challengeExpires = request.expiresAt;
    } else if (record?.credential) throw Error("Passkey already registered.");
    const fields = {
      challenge,
      requestId,
      challengeExpires,
    };
    if (record) await ctx.db.patch("agentDevices", record._id, fields);
    else
      await ctx.db.insert("agentDevices", {
        ...fields,
        deviceId,
        owner: actor._id,
      });
    return { userName: actor.email, credentialId: record?.credential?.id };
  },
});
export const verification = internalQuery({
  args: target,
  returns: v.object({
    challenge: v.string(),
    signingKey: v.string(),
    credential: v.optional(credential),
  }),
  handler: async (ctx, { deviceId, requestId }) => {
    const { record, signingKey } = await context(ctx, deviceId);
    if (!record?.challenge || record.requestId !== requestId)
      throw Error("Start verification again.");
    return {
      challenge: record.challenge,
      signingKey,
      credential: record.credential,
    };
  },
});
export const commit = internalMutation({
  args: {
    ...target,
    challenge: v.string(),
    credential,
    delivery: v.optional(delivery),
  },
  returns: v.null(),
  handler: async (ctx, args) => {
    const { actor, record } = await context(ctx, args.deviceId);
    if (
      !record ||
      record.challenge !== args.challenge ||
      record.requestId !== args.requestId ||
      !record.challengeExpires ||
      record.challengeExpires <= Date.now()
    )
      throw Error("Expired or consumed challenge.");
    if (args.requestId) {
      const { request } = await pending(ctx, args.requestId, actor._id);
      if (
        !args.delivery ||
        request.expiresAt <= Date.now() ||
        record.credential?.id !== args.credential.id
      )
        throw Error("Invalid approval.");
      await ctx.db.patch("agentRequests", request._id, {
        delivery: args.delivery,
        state: "approved",
        deviceId: args.deviceId,
        decidedAt: Date.now(),
      });
    } else if (record.credential || args.delivery)
      throw Error("Invalid passkey registration.");
    await ctx.db.patch("agentDevices", record._id, {
      credential: args.credential,
      challenge: undefined,
      challengeExpires: undefined,
      requestId: undefined,
    });
    await appendAudit(ctx, {
      actorUserId: actor._id,
      action: args.requestId ? "agent.approve" : "agent.passkey.register",
      targetType: args.requestId ? "agentRequest" : "device",
      targetId: args.requestId ?? args.deviceId,
    });
    return null;
  },
});

export const notifications = mutation({
  args: {
    deviceId: v.id("devices"),
    subscription: v.union(subscription, v.null()),
  },
  returns: v.null(),
  handler: async (ctx, { deviceId, subscription }) => {
    const { record } = await context(ctx, deviceId);
    if (!record?.credential) throw Error("Enroll this device first.");
    if (subscription) {
      const { endpoint, auth, p256dh } = subscription;
      const url = new URL(endpoint);
      if (
        url.protocol !== "https:" ||
        url.port ||
        url.username ||
        url.password ||
        endpoint.length > 2048 ||
        !/^(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|web\.push\.apple\.com|[a-z0-9-]+\.notify\.windows\.com)$/.test(
          url.hostname,
        ) ||
        auth.length > 100 ||
        p256dh.length > 200
      )
        throw Error("Unsupported push subscription.");
    }
    await ctx.db.patch("agentDevices", record._id, {
      subscription: subscription ?? undefined,
    });
    return null;
  },
});
export const recipients = internalQuery({
  args: { requestId: v.id("agentRequests") },
  returns: v.array(v.object({ id: v.id("agentDevices"), subscription })),
  handler: async (ctx, { requestId }) => {
    const request = await ctx.db.get("agentRequests", requestId);
    if (request?.state !== "pending") return [];
    const entries = await ctx.db
      .query("agentDevices")
      .withIndex("by_owner", (q) => q.eq("owner", request.owner))
      // Existing owners may have enrolled one device beyond the 50-device limit.
      .take(51);
    const result = [];
    for (const entry of entries) {
      if (
        entry.subscription &&
        (await ctx.db.get("devices", entry.deviceId))?.status === "active"
      )
        result.push({ id: entry._id, subscription: entry.subscription });
    }
    return result;
  },
});

export const clearRejectedSubscription = internalMutation({
  args: { id: v.id("agentDevices"), subscription },
  returns: v.null(),
  handler: async (ctx, { id, subscription: failed }) => {
    const current = (await ctx.db.get("agentDevices", id))?.subscription;
    if (
      current?.endpoint === failed.endpoint &&
      current.auth === failed.auth &&
      current.p256dh === failed.p256dh
    )
      await ctx.db.patch("agentDevices", id, { subscription: undefined });
    return null;
  },
});
