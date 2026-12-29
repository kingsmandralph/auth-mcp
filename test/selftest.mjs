// End-to-end selftest: mock OAuth app + auth-mcp over stdio MCP.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { startMockApp } from "./mock-oauth-app.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SERVER = path.join(HERE, "..", "server.mjs");
const home = fs.mkdtempSync(path.join(os.tmpdir(), "auth-mcp-selftest-"));
fs.writeFileSync(path.join(home, "slots.json"), JSON.stringify({
  proxy: "",
  headless: true,
  idleCloseSeconds: 60,
  slots: [
    { id: "slot-1", label: "Account A", email: "account-a@example.com", profile: "profiles/slot-1" },
    { id: "slot-2", label: "Account B", email: "account-b@example.com", profile: "profiles/slot-2" },
  ],
}, null, 2));

const app = await startMockApp();
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [SERVER],
  env: { ...process.env, AUTH_MCP_HOME: home, AUTH_MCP_PROXY: "", AUTH_MCP_HEADLESS: "true" },
});
const client = new Client({ name: "auth-mcp-selftest", version: "0.1.0" }, { capabilities: {} });
await client.connect(transport);

async function call(name, args = {}) {
  const res = await client.callTool({ name, arguments: args });
  const text = res.content?.[0]?.text || "";
  if (res.isError) throw new Error(`${name} failed: ${text}`);
  return JSON.parse(text);
}

try {
  const tools = await client.listTools();
  for (const required of ["auth_status", "auth_login", "auth_open", "auth_http", "auth_close"]) {
    assert.ok(tools.tools.some((t) => t.name === required), `missing tool ${required}`);
  }

  const status = await call("auth_status");
  assert.equal(status.slots.length, 2);
  assert.equal(status.slots[0].email, "account-a@example.com");

  const login1 = await call("auth_login", { slot: "slot-1", url: `${app.url}/login` });
  assert.equal(login1.needsManual, false);
  assert.ok(login1.steps.includes("clicked-google:Sign in with Google"));
  assert.match(login1.snapshot.text, /Logged in as account-a@example\.com/);

  const me1 = await call("auth_http", { slot: "slot-1", method: "GET", url: `${app.url}/api/me` });
  assert.equal(me1.status, 200);
  assert.match(me1.body, /account-a@example\.com/);

  const login2 = await call("auth_login", { slot: "slot-2", url: `${app.url}/login` });
  assert.equal(login2.needsManual, false);
  assert.match(login2.snapshot.text, /Logged in as account-b@example\.com/);

  const me2 = await call("auth_http", { slot: "slot-2", method: "GET", url: `${app.url}/api/me` });
  assert.equal(me2.status, 200);
  assert.match(me2.body, /account-b@example\.com/);

  await call("auth_close", { slot: "slot-1" });
  const reopened = await call("auth_open", { slot: "slot-1", url: `${app.url}/app` });
  assert.match(reopened.text, /Logged in as account-a@example\.com/);

  const me1b = await call("auth_http", { slot: "slot-1", method: "GET", url: `${app.url}/api/me` });
  assert.equal(me1b.status, 200);

  await call("auth_open", { slot: "slot-2", url: `${app.url}/login` });
  const filled = await call("auth_fill", { slot: "slot-2", target: "Email", value: "account-b+alias@example.com" });
  assert.ok(filled.interactive.some((el) => el.value === "account-b+alias@example.com"));

  await call("auth_close", { slot: "slot-1" });
  await call("auth_close", { slot: "slot-2" });
  console.log("auth-mcp selftest OK");
} finally {
  await client.close().catch(() => {});
  await app.close().catch(() => {});
  fs.rmSync(home, { recursive: true, force: true });
}
