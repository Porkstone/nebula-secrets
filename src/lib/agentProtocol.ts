// Signed commands are flat. Sort fields so Convex's object ordering is immaterial.
const encoder = new TextEncoder();
export function commandBytes(agentId: string, at: number, command: object) {
  return encoder.encode(
    JSON.stringify([
      "nebula-agent-v1",
      agentId,
      at,
      JSON.stringify(command, Object.keys(command).sort()),
    ]),
  );
}

export type Delivery = { ciphertext: string; iv: string; wrappedKey: string };
export function approvalBytes(
  deviceId: string,
  challenge: string,
  response: string,
  delivery?: Delivery,
) {
  return encoder.encode(
    JSON.stringify([
      "nebula-agent-approval-v1",
      deviceId,
      challenge,
      response,
      delivery?.ciphertext,
      delivery?.iv,
      delivery?.wrappedKey,
    ]),
  );
}
export function encode64(data: ArrayBuffer | Uint8Array) {
  const bytes = new Uint8Array(data);
  let result = "";
  for (let i = 0; i < bytes.length; i += 8192)
    result += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(result);
}
export function decode64(text: string) {
  return Uint8Array.from(atob(text), (ch) => ch.charCodeAt(0));
}
export const signingAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
export const signatureAlgorithm = { name: "ECDSA", hash: "SHA-256" };
export const recipientAlgorithm = { name: "RSA-OAEP", hash: "SHA-256" };
export async function importSigner(key: string) {
  return crypto.subtle.importKey(
    "spki",
    decode64(key),
    signingAlgorithm,
    false,
    ["verify"],
  );
}
export async function importRecipient(key: string) {
  const publicKey = await crypto.subtle.importKey(
    "spki",
    decode64(key),
    recipientAlgorithm,
    false,
    ["wrapKey"],
  );
  if ((publicKey.algorithm as RsaKeyAlgorithm).modulusLength !== 3072)
    throw Error("Expected a 3072-bit recipient.");
  return publicKey;
}
export async function sealField(
  requestId: string,
  recipient: string,
  value: string,
): Promise<Delivery> {
  const data = encoder.encode(value);
  if (!data.length || data.length > 32768)
    throw Error("Expected a nonempty field up to 32 KiB.");
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(requestId) },
    key,
    data,
  );
  const wrappedKey = await crypto.subtle.wrapKey(
    "raw",
    key,
    await importRecipient(recipient),
    "RSA-OAEP",
  );
  return {
    iv: encode64(iv),
    ciphertext: encode64(ciphertext),
    wrappedKey: encode64(wrappedKey),
  };
}
export async function openField(
  requestId: string,
  privateKey: CryptoKey,
  delivery: Delivery,
) {
  const key = await crypto.subtle.unwrapKey(
    "raw",
    decode64(delivery.wrappedKey),
    privateKey,
    "RSA-OAEP",
    "AES-GCM",
    false,
    ["decrypt"],
  );
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: decode64(delivery.iv),
        additionalData: encoder.encode(requestId),
      },
      key,
      decode64(delivery.ciphertext),
    ),
  );
}
