"use node";
import { randomBytes } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { v } from "convex/values";
import { action } from "./_generated/server";
import { optionalEnv } from "./lib/optionalEnv";
import { internal } from "./_generated/api";
import { delivery } from "./agentModel";
import {
  approvalBytes,
  decode64,
  signatureAlgorithm,
  signingAlgorithm,
} from "../src/lib/agentProtocol";

function relyingParty() {
  const origin = optionalEnv("NEBULA_ORIGIN");
  if (!origin) throw Error("Configure NEBULA_ORIGIN.");
  const url = new URL(origin);
  if (
    url.origin !== origin ||
    (url.protocol !== "https:" &&
      !(url.protocol === "http:" && url.hostname === "localhost"))
  )
    throw Error("Invalid Nebula origin.");
  return {
    expectedOrigin: origin,
    expectedRPID: url.hostname,
    requireUserVerification: true,
  };
}
const target = {
  deviceId: v.id("devices"),
  requestId: v.optional(v.id("agentRequests")),
};
export const begin = action({
  args: target,
  returns: v.string(),
  handler: async (ctx, args): Promise<string> => {
    const { expectedRPID: rpID } = relyingParty();
    const challenge = randomBytes(32);
    // A random challenge maps to exactly one immutable request and trusted device.
    const info = await ctx.runMutation(internal.agentDevices.start, {
      ...args,
      challenge: challenge.toString("base64url"),
    });
    if (info.credentialId) {
      return JSON.stringify(
        await generateAuthenticationOptions({
          rpID,
          challenge,
          userVerification: "required",
          allowCredentials: [{ id: info.credentialId }],
        }),
      );
    }
    return JSON.stringify(
      await generateRegistrationOptions({
        rpID,
        challenge,
        rpName: "Nebula Secrets",
        userName: info.userName,
        userID: new TextEncoder().encode(args.deviceId),
        authenticatorSelection: {
          userVerification: "required",
          residentKey: "preferred",
        },
        supportedAlgorithmIDs: [-7, -257],
      }),
    );
  },
});
export const finish = action({
  args: {
    ...target,
    response: v.string(),
    signature: v.string(),
    delivery: v.optional(delivery),
  },
  returns: v.null(),
  handler: async (
    ctx,
    { response, signature, delivery, ...args },
  ): Promise<null> => {
    if (
      response.length > 65536 ||
      signature.length > 100 ||
      !!delivery !== !!args.requestId ||
      (delivery &&
        (delivery.ciphertext.length > 44000 ||
          delivery.iv.length !== 16 ||
          delivery.wrappedKey.length !== 512))
    )
      throw Error("Invalid delivery.");
    const info = await ctx.runQuery(internal.agentDevices.verification, args);
    const deviceKey = await crypto.subtle.importKey(
      "jwk",
      JSON.parse(info.signingKey),
      signingAlgorithm,
      false,
      ["verify"],
    );
    if (
      !(await crypto.subtle.verify(
        signatureAlgorithm,
        deviceKey,
        decode64(signature),
        approvalBytes(args.deviceId, info.challenge, response, delivery),
      ))
    )
      throw Error("Invalid device signature.");
    const expected = { ...relyingParty(), expectedChallenge: info.challenge };
    let credential;
    if (args.requestId) {
      const assertion = JSON.parse(response) as AuthenticationResponseJSON;
      const stored = info.credential;
      if (!stored || stored.id !== assertion.id)
        throw Error("Unknown passkey.");
      const result = await verifyAuthenticationResponse({
        ...expected,
        response: assertion,
        credential: { ...stored, publicKey: decode64(stored.publicKey) },
      });
      if (!result.verified) throw Error("Passkey verification failed.");
      credential = { ...stored, counter: result.authenticationInfo.newCounter };
    } else {
      const result = await verifyRegistrationResponse({
        ...expected,
        response: JSON.parse(response) as RegistrationResponseJSON,
        supportedAlgorithmIDs: [-7, -257],
      });
      if (!result.verified) throw Error("Passkey registration failed.");
      const { id, counter, publicKey } = result.registrationInfo.credential;
      credential = {
        id,
        counter,
        publicKey: Buffer.from(publicKey).toString("base64"),
      };
    }
    return ctx.runMutation(internal.agentDevices.commit, {
      ...args,
      challenge: info.challenge,
      credential,
      delivery,
    });
  },
});
