import { v } from "convex/values";
import { sharedEnvironmentValidator } from "./validators";

export const state = v.union(
  v.literal("pending"),
  v.literal("approved"),
  v.literal("denied"),
  v.literal("cancelled"),
  v.literal("expired"),
  v.literal("redeemed"),
  v.literal("revoked"),
);
export const delivery = v.object({
  ciphertext: v.string(),
  iv: v.string(),
  wrappedKey: v.string(),
});
export const credential = v.object({
  id: v.string(),
  publicKey: v.string(),
  counter: v.number(),
});
export const agentFields = {
  owner: v.id("users"),
  label: v.string(),
  machine: v.string(),
  signingKey: v.string(),
  projectId: v.id("projects"),
  environment: sharedEnvironmentValidator,
  secretIds: v.array(v.id("secretDefinitions")),
  jiraSite: v.optional(v.string()),
  revokedAt: v.optional(v.number()),
  lastRequestAt: v.optional(v.number()),
};
export const requestFields = {
  owner: v.id("users"),
  agentId: v.id("agents"),
  label: v.string(),
  machine: v.string(),
  environment: sharedEnvironmentValidator,
  project: v.string(),
  secretId: v.id("secretDefinitions"),
  name: v.string(),
  version: v.number(),
  field: v.string(),
  reason: v.string(),
  jiraSite: v.optional(v.string()),
  issue: v.optional(v.string()),
  sessionKey: v.string(),
  recipient: v.string(),
  state,
  expiresAt: v.number(),
  decidedAt: v.optional(v.number()),
  deviceId: v.optional(v.id("devices")),
  redeemedAt: v.optional(v.number()),
  closedAt: v.optional(v.number()),
};
export const subscription = v.object({
  endpoint: v.string(),
  auth: v.string(),
  p256dh: v.string(),
});
export const command = v.union(
  v.object({ op: v.literal("list"), cursor: v.union(v.string(), v.null()) }),
  v.object({
    op: v.literal("request"),
    secretId: v.id("secretDefinitions"),
    reason: v.string(),
    sessionKey: v.string(),
    recipient: v.string(),
    issue: v.optional(v.string()),
  }),
  v.object({
    op: v.union(v.literal("status"), v.literal("redeem"), v.literal("cancel")),
    requestId: v.id("agentRequests"),
  }),
);
export const item = v.object({
  secretId: v.id("secretDefinitions"),
  name: v.string(),
  field: v.string(),
  version: v.number(),
  project: v.string(),
  environment: sharedEnvironmentValidator,
  jiraSite: v.optional(v.string()),
});
export const reply = v.union(
  v.object({ items: v.array(item), cursor: v.union(v.string(), v.null()) }),
  v.object({
    requestId: v.id("agentRequests"),
    state,
    expiresAt: v.number(),
    delivery: v.optional(delivery),
  }),
);
