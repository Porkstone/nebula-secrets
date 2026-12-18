// @vitest-environment node
import { createServer, type IncomingMessage } from "node:http";
import { once } from "node:events";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { test, expect } from "vitest";
import { sealField, signingAlgorithm } from "../src/lib/agentProtocol";

test("closing MCP stdin removes the delivered file before the timer fires", async () => {
  const root = await mkdtemp(join(tmpdir(), "nebula-test-"));
  const keyFile = join(root, "identity");
  const key = await crypto.subtle.generateKey(signingAlgorithm, true, [
    "sign",
    "verify",
  ]);
  await writeFile(
    keyFile,
    new Uint8Array(await crypto.subtle.exportKey("pkcs8", key.privateKey)),
    { mode: 0o600 },
  );
  // Mock only the Convex transport. Run the actual stdio server and file writer.
  let recipient = "";
  async function exchange(req: IncomingMessage) {
    let body = "";
    for await (const chunk of req) body += String(chunk);
    const { op, recipient: publicKey } = JSON.parse(body).args[0].message;
    const requestId = "test-request";
    let value;
    if (op === "list") value = { items: [{ secretId: "demo" }], cursor: null };
    else if (op === "request") {
      recipient = publicKey;
      value = { requestId, state: "pending", expiresAt: Date.now() + 120000 };
    } else if (op === "redeem") {
      value = {
        requestId,
        state: "redeemed",
        delivery: await sealField(requestId, recipient, "synthetic"),
      };
    }
    return JSON.stringify({ status: "success", value });
  }
  const server = createServer((req, res) => {
    void exchange(req).then(
      (body) => res.end(body),
      () => res.writeHead(500).end(),
    );
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string")
    throw Error("Missing server address");
  const client = new Client({ name: "test", version: "1.0" });
  try {
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: ["--import", "tsx", "agent/server.ts"],
        env: {
          NEBULA_KEY_FILE: keyFile,
          NEBULA_AGENT_ID: "agent",
          NEBULA_CONVEX_URL: "http://127.0.0.1:" + address.port,
          TEMP: root,
          TMP: root,
          TMPDIR: root,
        },
      }),
    );
    const request = await client.callTool({
      name: "request_secret_access",
      arguments: { secretId: "demo", reason: "Test cleanup" },
    });
    expect(request.isError).toBeFalsy();
    const result = await client.callTool({
      name: "redeem_secret",
      arguments: { requestId: "test-request" },
    });
    expect(result.isError).toBeFalsy();
    const content = result.content as { text: string }[];
    const { path } = JSON.parse(content[0].text) as { path: string };
    expect(await readFile(path, "utf8")).toBe("synthetic");
    await client.close();
    await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    await client.close();
    server.close();
    await rm(root, { recursive: true, force: true });
  }
}, 20000);
