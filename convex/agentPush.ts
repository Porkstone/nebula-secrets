"use node";
import { v } from "convex/values";
import { sendNotification } from "web-push";
import { internalAction } from "./_generated/server";
import { optionalEnv } from "./lib/optionalEnv";
import { internal } from "./_generated/api";

export const notify = internalAction({
  args: { requestId: v.id("agentRequests") },
  returns: v.null(),
  handler: async (ctx, args) => {
    const subject = optionalEnv("VAPID_SUBJECT");
    const privateKey = optionalEnv("VAPID_PRIVATE_KEY");
    const publicKey = optionalEnv("VAPID_PUBLIC_KEY");
    if (!subject || !privateKey || !publicKey) return null;
    const subscriptions = await ctx.runQuery(
      internal.agentDevices.recipients,
      args,
    );
    // Notifications carry no vault metadata or approval capability.
    const results = await Promise.allSettled(
      subscriptions.map(async (recipient) => {
        const { endpoint, ...keys } = recipient.subscription;
        try {
          await sendNotification({ endpoint, keys }, "request", {
            vapidDetails: { subject, privateKey, publicKey },
            TTL: 90,
            timeout: 5000,
          });
        } catch (error) {
          const status = (error as { statusCode?: number } | null)?.statusCode;
          if (status !== 404 && status !== 410) throw error;
          await ctx.runMutation(
            internal.agentDevices.clearRejectedSubscription,
            recipient,
          );
        }
      }),
    );
    if (results.some((r) => r.status === "rejected"))
      console.warn("Some agent notifications failed.");
    return null;
  },
});
