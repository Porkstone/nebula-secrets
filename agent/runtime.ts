import type { FunctionArgs, FunctionReturnType } from "convex/server";
import type { api } from "../convex/_generated/api";
import type { Id } from "../convex/_generated/dataModel";
import {
  commandBytes,
  encode64,
  openField,
  recipientAlgorithm,
  signatureAlgorithm,
  signingAlgorithm,
} from "../src/lib/agentProtocol";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

type Args = FunctionArgs<typeof api.agents.exchange>;
type Response = FunctionReturnType<typeof api.agents.exchange>;
type Item = Extract<Response, { items: unknown }>["items"][number];
type Session = {
  signer: CryptoKey;
  recipient: CryptoKey;
  site?: string;
  issue?: string;
};
export async function exportPublic(key: CryptoKey) {
  return encode64(await crypto.subtle.exportKey("spki", key));
}

export class AgentRuntime {
  private sessions = new Map<string, Session>();
  private files = new Set<string>();
  private writes = new Set<Promise<unknown>>();
  private stopping = false;
  private checkRunning() {
    if (this.stopping) throw Error("Agent is shutting down.");
  }
  constructor(
    private agentId: Id<"agents">,
    private identity: CryptoKey,
    private exchange: (args: Args) => Promise<Response>,
    private jiraEmail?: string,
  ) {}
  private async send(message: Args["message"], signer = this.identity) {
    this.checkRunning();
    const at = Date.now();
    const signature = encode64(
      await crypto.subtle.sign(
        signatureAlgorithm,
        signer,
        commandBytes(this.agentId, at, message),
      ),
    );
    this.checkRunning();
    const result = await this.exchange({
      agentId: this.agentId,
      at,
      message,
      signature,
    });
    this.checkRunning();
    return result;
  }
  async list() {
    let cursor: string | null = null;
    const items: Item[] = [];
    do {
      const page: Response = await this.send({ op: "list", cursor });
      if (!("items" in page)) throw Error("Unexpected response.");
      items.push(...page.items);
      cursor = page.cursor;
    } while (cursor);
    return items;
  }
  async describe(id: string) {
    const item = (await this.list()).find((entry) => entry.secretId === id);
    if (!item) throw Error("Secret unavailable.");
    return item;
  }
  async request(secretId: string, reason: string, issue?: string) {
    const item = await this.describe(secretId);
    if (
      item.jiraSite &&
      (!this.jiraEmail ||
        !issue ||
        !/^[A-Z][A-Z0-9_]{0,49}-[1-9]\d{0,12}$/.test(issue))
    )
      throw Error("Jira email and issue key required.");
    if (!item.jiraSite && issue !== undefined)
      throw Error("Issue access requires a Jira agent.");
    const signer = await crypto.subtle.generateKey(signingAlgorithm, false, [
      "sign",
      "verify",
    ]);
    const recipient = await crypto.subtle.generateKey(
      {
        ...recipientAlgorithm,
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
      },
      false,
      ["wrapKey", "unwrapKey"],
    );
    const result = await this.send({
      op: "request",
      secretId: item.secretId,
      reason,
      issue,
      sessionKey: await exportPublic(signer.publicKey),
      recipient: await exportPublic(recipient.publicKey),
    });
    if (!("requestId" in result)) throw Error("Unexpected response.");
    const { requestId, expiresAt, state } = result;
    this.checkRunning();
    this.sessions.set(requestId, {
      signer: signer.privateKey,
      recipient: recipient.privateKey,
      site: item.jiraSite,
      issue,
    });
    setTimeout(() => this.sessions.delete(requestId), 150000).unref();
    return { requestId, expiresAt, state };
  }
  async update(op: "status" | "cancel" | "redeem", id: string) {
    const session = this.sessions.get(id);
    if (!session) throw Error("Unknown or expired session.");
    const result = await this.send(
      { op, requestId: id as Id<"agentRequests"> },
      session.signer,
    );
    if (!("requestId" in result)) throw Error("Unexpected response.");
    const { requestId, state, expiresAt, delivery } = result;
    if (state !== "pending" && state !== "approved") this.sessions.delete(id);
    if (!delivery || op !== "redeem") return { requestId, state, expiresAt };
    const bytes = await openField(requestId, session.recipient, delivery);
    try {
      this.checkRunning();
      if (session.site)
        return await this.readIssue(session.site, session.issue!, bytes);
      const write = this.writeCredential(bytes, state);
      this.writes.add(write);
      try {
        return await write;
      } finally {
        this.writes.delete(write);
      }
    } finally {
      bytes.fill(0);
    }
  }
  private async writeCredential(bytes: Uint8Array, state: string) {
    const directory = await mkdtemp(join(tmpdir(), "nebula-"));
    this.files.add(directory);
    try {
      this.checkRunning();
      const path = join(directory, "credential");
      await writeFile(path, bytes, { mode: 0o600, flag: "wx" });
      this.checkRunning();
      setTimeout(() => {
        void this.remove(directory).catch(() =>
          console.error("Credential cleanup failed."),
        );
      }, 60000).unref();
      return { state, path, cleanupAt: Date.now() + 60000 };
    } catch (error) {
      await this.remove(directory);
      throw error;
    }
  }
  private async readIssue(site: string, issue: string, value: Uint8Array) {
    if (!/^[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$/.test(site))
      throw Error("Invalid site.");
    const authorization = Buffer.concat([
      Buffer.from(this.jiraEmail + ":"),
      value,
    ]);
    try {
      const response = await fetch(
        "https://" +
          site +
          "/rest/api/3/issue/" +
          issue +
          "?fields=summary,status,description",
        {
          redirect: "error",
          signal: AbortSignal.timeout(15000),
          headers: {
            Authorization: "Basic " + authorization.toString("base64"),
            Accept: "application/json",
          },
        },
      );
      if (!response.ok) throw Error("Jira read failed.");
      const { fields } = (await response.json()) as {
        fields: {
          summary: string;
          status: { name: string };
          description: unknown;
        };
      };
      return {
        issue,
        summary: fields.summary,
        status: fields.status.name,
        description: fields.description,
      };
    } finally {
      authorization.fill(0);
    }
  }
  private async remove(directory: string) {
    await rm(directory, { recursive: true, force: true });
    this.files.delete(directory);
  }
  async dispose() {
    this.stopping = true;
    this.sessions.clear();
    await Promise.allSettled(this.writes);
    const results = await Promise.allSettled(
      [...this.files].map((directory) => this.remove(directory)),
    );
    if (results.some((result) => result.status === "rejected"))
      throw Error("Credential cleanup failed.");
  }
}
