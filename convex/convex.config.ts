import { defineApp } from "convex/server";
import { v } from "convex/values";

export default defineApp({
  env: {
    NEBULA_ORIGIN: v.optional(v.string()),
    VAPID_PUBLIC_KEY: v.optional(v.string()),
    VAPID_PRIVATE_KEY: v.optional(v.string()),
    VAPID_SUBJECT: v.optional(v.string()),
    WORKOS_CLIENT_ID: v.optional(v.string()),
    WORKOS_API_KEY: v.optional(v.string()),
    NEBULA_BOOTSTRAP_ADMIN_EMAIL: v.optional(v.string()),
  },
});
