// A stand-in MCP client for mcpapprove.tape: it starts the published
// `agentsafe mcp --demo --scenario coding` exactly as an MCP client such as
// Claude Code would, and turns each SQL statement it is sent on loopback into
// an `execute_sql` tool call. What it prints is the text the model reads,
// verbatim. It writes the last hold id to `hold.id` so the recording can pass
// it to `agentsafe approve`. Nothing here decides anything.
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createServer } from "node:http";

const server = spawn(
  "npx",
  ["-y", "@decionis/agentsafe@1", "mcp", "--demo", "--scenario", "coding"],
  {
    stdio: ["pipe", "pipe", "ignore"],
  },
);
let buffer = "";
const waiting = new Map();
server.stdout.on("data", (chunk) => {
  buffer += chunk;
  for (let end = buffer.indexOf("\n"); end >= 0; end = buffer.indexOf("\n")) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    waiting.get(message.id)?.(message);
  }
});
let id = 0;
const rpc = (method, params) =>
  new Promise((resolve) => {
    id += 1;
    waiting.set(id, resolve);
    server.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });

await rpc("initialize", {
  protocolVersion: "2025-06-18",
  capabilities: {},
  clientInfo: { name: "mcpapprove-recording", version: "1" },
});

createServer((request, response) => {
  let sql = "";
  request.on("data", (chunk) => (sql += chunk));
  request.on("end", async () => {
    const answer = await rpc("tools/call", { name: "execute_sql", arguments: { sql } });
    const holdId = answer.result.structuredContent?.hold?.holdId;
    if (holdId !== undefined) writeFileSync("hold.id", holdId);
    response.end(`${answer.result.content[0].text}\n`);
  });
}).listen(4200, "127.0.0.1");
