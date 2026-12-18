import { encode64 } from "./agentProtocol";

export async function subscribeForPush(
  manager: PushManager,
  publicKey: string,
) {
  const existing = await manager.getSubscription();
  if (existing) {
    const key = existing.options.applicationServerKey;
    const expected = publicKey
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .replace(/=+$/, "");
    if (key && encode64(key).replace(/=+$/, "") === expected) return existing;
    await existing.unsubscribe();
  }
  return manager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: publicKey,
  });
}
