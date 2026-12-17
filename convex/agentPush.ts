"use node";
import { v } from "convex/values";
import { sendNotification } from "web-push";
import { internalAction, env } from "./_generated/server";
import { internal } from "./_generated/api";

export const notify = internalAction({
  args: { requestId: v.id("agentRequests") },
  returns: v.null(),
  handler: async (ctx, args) => {
    const {
      VAPID_SUBJECT: subject,
      VAPID_PRIVATE_KEY: privateKey,
      VAPID_PUBLIC_KEY: publicKey,
    } = env;
    if (!subject || !privateKey || !publicKey) return null;
    const subscriptions = await ctx.runQuery(
      internal.agentDevices.recipients,
      args,
    );
    // Notifications carry no vault metadata or approval capability.
    const results = await Promise.allSettled(
      subscriptions.map(({ endpoint, ...keys }) =>
        sendNotification({ endpoint, keys }, "request", {
          vapidDetails: { subject, privateKey, publicKey },
          TTL: 90,
          timeout: 5000,
        }),
      ),
    );
    if (results.some((r) => r.status === "rejected"))
      console.warn("Some agent notifications failed.");
    return null;
  },
});
