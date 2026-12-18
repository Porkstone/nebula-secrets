import { env } from "../_generated/server";

// Nestra-Provision discovers backend settings from literal optionalEnv calls.
export function optionalEnv(name: keyof typeof env) {
  return env[name]?.trim() || undefined;
}
