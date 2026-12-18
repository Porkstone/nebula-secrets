import { v, type Infer } from "convex/values";
import {
  paginationOptsValidator,
  paginationResultValidator,
} from "convex/server";
import { internal } from "./_generated/api";
import {
  query,
  mutation,
  internalMutation,
  type MutationCtx,
  type QueryCtx,
} from "./_generated/server";
import type { Doc, Id } from "./_generated/dataModel";
import { agentFields, requestFields, command, reply } from "./agentModel";
import {
  appendAudit,
  requireActor,
  requireEnvironmentAccess,
  getActiveGrant,
} from "./lib/access";
import { secretTypeValidator, sharedEnvironmentValidator } from "./validators";
import {
  commandBytes,
  decode64,
  importSigner,
  signatureAlgorithm,
} from "../src/lib/agentProtocol";

type ReadCtx = QueryCtx | MutationCtx;
const fields = {
  login: "password",
  apiKey: "apiKey",
  introducerApiKey: "apiKey",
  licenseKey: "licenseKey",
  webhookSubscription: "webhookSecret",
  webConfig: null,
};
function checkedText(value: string, limit: number) {
  if (!value.trim() || value.length > limit || /[\p{Cc}\p{Cf}]/u.test(value))
    throw Error("Invalid text.");
  return value.trim();
}

async function activeAgent(ctx: ReadCtx, id: Id<"agents">) {
  const agent = await ctx.db.get("agents", id);
  if (!agent || agent.revokedAt) throw Error("Agent unavailable.");
  const owner = await ctx.db.get("users", agent.owner);
  const project = await ctx.db.get("projects", agent.projectId);
  const grant = await getActiveGrant(ctx, agent.owner, agent.environment);
  if (owner?.status !== "active" || project?.status !== "active" || !grant)
    throw Error("Agent unavailable.");
  return { agent, project };
}

async function getItem(
  ctx: ReadCtx,
  agent: Doc<"agents">,
  definition: Doc<"secretDefinitions"> | null,
) {
  if (
    !definition ||
    definition.status !== "active" ||
    definition.projectId !== agent.projectId ||
    (agent.secretIds.length && !agent.secretIds.includes(definition._id))
  )
    return null;
  const field = fields[definition.type];
  if (!field || (agent.jiraSite && field !== "apiKey")) return null;
  const value = await sharedValue(ctx, definition._id, agent.environment);
  if (!value) return null;
  return { definition, value, field };
}

function sharedValue(
  ctx: ReadCtx,
  secretId: Id<"secretDefinitions">,
  environment: Doc<"agents">["environment"],
) {
  return ctx.db
    .query("secretValues")
    .withIndex("by_secretId_and_environment_and_ownerUserId", (q) =>
      q
        .eq("secretId", secretId)
        .eq("environment", environment)
        .eq("ownerUserId", null),
    )
    .unique();
}

export async function currentValue(
  ctx: ReadCtx,
  request: Doc<"agentRequests">,
) {
  const { agent, project } = await activeAgent(ctx, request.agentId);
  const row = await getItem(
    ctx,
    agent,
    await ctx.db.get("secretDefinitions", request.secretId),
  );
  if (
    !row ||
    row.value.version !== request.version ||
    row.definition.name !== request.name ||
    project.name !== request.project ||
    row.field !== request.field
  )
    throw Error("The secret changed. Request access again.");
  return row;
}
export const selectable = query({
  args: {
    projectId: v.id("projects"),
    environment: sharedEnvironmentValidator,
    jira: v.boolean(),
    paginationOpts: paginationOptsValidator,
  },
  returns: paginationResultValidator(
    v.object({
      _id: v.id("secretDefinitions"),
      name: v.string(),
      type: secretTypeValidator,
    }),
  ),
  handler: async (ctx, { projectId, environment, jira, paginationOpts }) => {
    await requireEnvironmentAccess(ctx, environment);
    const definitions = await ctx.db
      .query("secretDefinitions")
      .withIndex("by_projectId_and_status", (q) =>
        q.eq("projectId", projectId).eq("status", "active"),
      )
      .paginate(paginationOpts);
    const page = [];
    for (const definition of definitions.page) {
      const field = fields[definition.type];
      if (!field || (jira && field !== "apiKey")) continue;
      const value = await sharedValue(ctx, definition._id, environment);
      if (value)
        page.push({
          _id: definition._id,
          name: definition.name,
          type: definition.type,
        });
    }
    return { ...definitions, page };
  },
});

export const register = mutation({
  args: {
    label: v.string(),
    machine: v.string(),
    signingKey: v.string(),
    projectId: v.id("projects"),
    environment: sharedEnvironmentValidator,
    secretIds: v.array(v.id("secretDefinitions")),
    jiraSite: v.optional(v.string()),
  },
  returns: v.id("agents"),
  handler: async (ctx, args) => {
    const owner = await requireEnvironmentAccess(ctx, args.environment);
    const project = await ctx.db.get("projects", args.projectId);
    if (project?.status !== "active" || args.secretIds.length > 200)
      throw Error("Invalid project or selection.");
    for (const id of args.secretIds) {
      const def = await ctx.db.get("secretDefinitions", id);
      if (
        def?.projectId !== project._id ||
        def.status !== "active" ||
        !fields[def.type] ||
        (args.jiraSite && fields[def.type] !== "apiKey")
      )
        throw Error("Invalid secret selection.");
    }
    if (
      args.jiraSite !== undefined &&
      !/^[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$/.test(args.jiraSite)
    )
      throw Error("Enter a Jira Cloud hostname.");
    if (args.signingKey.length > 200) throw Error("Invalid public key.");
    await importSigner(args.signingKey);
    const id = await ctx.db.insert("agents", {
      ...args,
      owner: owner._id,
      label: checkedText(args.label, 60),
      machine: checkedText(args.machine, 80),
    });
    await appendAudit(ctx, {
      actorUserId: owner._id,
      action: "agent.register",
      targetType: "agent",
      targetId: id,
      environment: args.environment,
    });
    return id;
  },
});
export const mine = query({
  args: { paginationOpts: paginationOptsValidator },
  returns: paginationResultValidator(
    v.object({
      ...agentFields,
      _id: v.id("agents"),
      _creationTime: v.number(),
    }),
  ),
  handler: async (ctx, args) => {
    const owner = await requireActor(ctx);
    return ctx.db
      .query("agents")
      .withIndex("by_owner", (q) => q.eq("owner", owner._id))
      .order("desc")
      .paginate(args.paginationOpts);
  },
});
const summary = v.object({
  ...requestFields,
  _id: v.id("agentRequests"),
  _creationTime: v.number(),
});
function summarize({ delivery: _delivery, ...request }: Doc<"agentRequests">) {
  return request;
}
export const history = query({
  args: { paginationOpts: paginationOptsValidator },
  returns: paginationResultValidator(summary),
  handler: async (ctx, args) => {
    const owner = await requireActor(ctx);
    const page = await ctx.db
      .query("agentRequests")
      .withIndex("by_owner", (q) => q.eq("owner", owner._id))
      .order("desc")
      .paginate(args.paginationOpts);
    return { ...page, page: page.page.map(summarize) };
  },
});
export const pending = query({
  args: { paginationOpts: paginationOptsValidator },
  returns: paginationResultValidator(summary),
  handler: async (ctx, args) => {
    const owner = await requireActor(ctx);
    const page = await ctx.db
      .query("agentRequests")
      .withIndex("by_owner_and_state", (q) =>
        q.eq("owner", owner._id).eq("state", "pending"),
      )
      .order("asc")
      .paginate(args.paginationOpts);
    return { ...page, page: page.page.map(summarize) };
  },
});

function open(request: Doc<"agentRequests">) {
  return request.state === "pending" || request.state === "approved";
}
async function close(
  ctx: MutationCtx,
  request: Doc<"agentRequests">,
  state: "cancelled" | "denied" | "revoked" | "expired" | "redeemed",
) {
  await ctx.db.patch("agentRequests", request._id, {
    state,
    delivery: undefined,
    ...(state === "redeemed"
      ? { redeemedAt: Date.now() }
      : { closedAt: Date.now() }),
  });
}
export const expire = internalMutation({
  args: { id: v.id("agentRequests") },
  returns: v.null(),
  handler: async (ctx, { id }) => {
    const request = await ctx.db.get("agentRequests", id);
    if (request && open(request) && request.expiresAt <= Date.now())
      await close(ctx, request, "expired");
    return null;
  },
});
export const revoke = mutation({
  args: { id: v.id("agents") },
  returns: v.null(),
  handler: async (ctx, { id }) => {
    const owner = await requireActor(ctx);
    const agent = await ctx.db.get("agents", id);
    if (!agent || agent.owner !== owner._id) throw Error("Agent unavailable.");
    await ctx.db.patch("agents", id, { revokedAt: Date.now() });
    const last = await latest(ctx, id);
    if (last && open(last)) await close(ctx, last, "revoked");
    await appendAudit(ctx, {
      actorUserId: owner._id,
      action: "agent.revoke",
      targetType: "agent",
      targetId: id,
    });
    return null;
  },
});
export const deny = mutation({
  args: { id: v.id("agentRequests") },
  returns: v.null(),
  handler: async (ctx, { id }) => {
    const owner = await requireActor(ctx);
    const request = await ctx.db.get("agentRequests", id);
    if (!request || request.owner !== owner._id || !open(request))
      throw Error("Request unavailable.");
    await close(
      ctx,
      request,
      request.expiresAt <= Date.now()
        ? "expired"
        : request.state === "approved"
          ? "revoked"
          : "denied",
    );
    if (request.state === "pending" && request.expiresAt > Date.now()) {
      await ctx.db.patch("agentRequests", id, { decidedAt: Date.now() });
    }
    return null;
  },
});
function latest(ctx: ReadCtx, agentId: Id<"agents">) {
  return ctx.db
    .query("agentRequests")
    .withIndex("by_agentId", (q) => q.eq("agentId", agentId))
    .order("desc")
    .first();
}

async function verify(
  key: string,
  signature: string,
  bytes: Uint8Array<ArrayBuffer>,
) {
  if (
    signature.length > 100 ||
    !(await crypto.subtle.verify(
      signatureAlgorithm,
      await importSigner(key),
      decode64(signature),
      bytes,
    ))
  )
    throw Error("Invalid signature.");
}

// Each message is signed with either the paired key or the run key it authorized.
// Issuance and consumption run in transactions so only one caller gets a delivery.
export const exchange = mutation({
  args: {
    agentId: v.id("agents"),
    at: v.number(),
    message: command,
    signature: v.string(),
  },
  returns: reply,
  handler: async (
    ctx,
    { agentId, at, message, signature },
  ): Promise<Infer<typeof reply>> => {
    const now = Date.now();
    if (!Number.isSafeInteger(at) || Math.abs(now - at) > 30000)
      throw Error("Check the agent clock.");
    const { agent, project } = await activeAgent(ctx, agentId);
    const bytes = commandBytes(agentId, at, message);
    if (message.op === "list" || message.op === "request") {
      await verify(agent.signingKey, signature, bytes);
      if (message.op === "list") {
        const page = await ctx.db
          .query("secretDefinitions")
          .withIndex("by_projectId_and_status", (q) =>
            q.eq("projectId", project._id).eq("status", "active"),
          )
          .paginate({ numItems: 10, cursor: message.cursor });
        const items = [];
        for (const definition of page.page) {
          const row = await getItem(ctx, agent, definition);
          if (row)
            items.push({
              secretId: definition._id,
              name: definition.name,
              field: row.field,
              version: row.value.version,
              project: project.name,
              environment: agent.environment,
              jiraSite: agent.jiraSite,
            });
        }
        return { items, cursor: page.isDone ? null : page.continueCursor };
      }
      if (
        message.sessionKey.length > 200 ||
        !/^[a-zA-Z0-9+/]{563}=$/.test(message.recipient)
      )
        throw Error("Invalid recipient.");
      await importSigner(message.sessionKey);
      if (
        agent.jiraSite
          ? !/^[A-Z][A-Z0-9_]{0,49}-[1-9]\d{0,12}$/.test(message.issue ?? "")
          : message.issue !== undefined
      )
        throw Error("Invalid issue scope.");
      const existing = await ctx.db
        .query("agentRequests")
        .withIndex("by_agentId_and_sessionKey", (q) =>
          q.eq("agentId", agentId).eq("sessionKey", message.sessionKey),
        )
        .first();
      if (existing) throw Error("Session already used.");
      const last = await latest(ctx, agentId);
      if (last && open(last)) {
        if (last.expiresAt > now)
          throw Error("An access request is already open.");
        await close(ctx, last, "expired");
      }
      if (agent.lastRequestAt && now - agent.lastRequestAt < 10000)
        throw Error("Wait before requesting again.");
      const row = await getItem(
        ctx,
        agent,
        await ctx.db.get("secretDefinitions", message.secretId),
      );
      if (!row) throw Error("Secret unavailable.");
      const expiresAt = now + 120000;
      const requestId = await ctx.db.insert("agentRequests", {
        owner: agent.owner,
        agentId,
        label: agent.label,
        machine: agent.machine,
        project: project.name,
        environment: agent.environment,
        secretId: row.definition._id,
        name: row.definition.name,
        field: row.field,
        version: row.value.version,
        reason: checkedText(message.reason, 300),
        sessionKey: message.sessionKey,
        recipient: message.recipient,
        jiraSite: agent.jiraSite,
        issue: message.issue,
        state: "pending",
        expiresAt,
      });
      await ctx.db.patch("agents", agentId, { lastRequestAt: now });
      await ctx.scheduler.runAt(expiresAt, internal.agents.expire, {
        id: requestId,
      });
      await ctx.scheduler.runAfter(0, internal.agentPush.notify, { requestId });
      return { requestId, state: "pending", expiresAt };
    }
    const request = await ctx.db.get("agentRequests", message.requestId);
    if (!request || request.agentId !== agentId)
      throw Error("Request unavailable.");
    await verify(request.sessionKey, signature, bytes);
    const status = {
      requestId: request._id,
      expiresAt: request.expiresAt,
      state: request.state,
    };
    if (!open(request)) return status;
    if (request.expiresAt <= now) {
      await close(ctx, request, "expired");
      return { ...status, state: "expired" };
    }
    if (message.op === "cancel") {
      await close(ctx, request, "cancelled");
      return { ...status, state: "cancelled" };
    }
    if (message.op === "status" || request.state !== "approved") return status;
    const device =
      request.deviceId && (await ctx.db.get("devices", request.deviceId));
    if (
      !device ||
      device.status !== "active" ||
      device.userId !== agent.owner ||
      !request.delivery
    )
      throw Error("Approval unavailable.");
    await currentValue(ctx, request);
    await close(ctx, request, "redeemed");
    return { ...status, state: "redeemed", delivery: request.delivery };
  },
});
