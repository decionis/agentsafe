import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

/**
 * AgentSafe decides without Decionis. The built command line writes and signs
 * a policy, and enforces it, in a process that can reach loopback and nothing
 * else: every name lookup and every connection elsewhere is refused and
 * written down. A Decionis key is set the whole time, so what keeps the
 * gateway off Decionis is `kind: policy`, not an empty environment.
 */
const cli = fileURLToPath(new URL("../../packages/agentsafe/dist/Cli.js", import.meta.url));
const TIMEOUT_MS = 20_000;

const GUARD = `
import dns from "node:dns";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
const local = new Set(["127.0.0.1", "::1", "localhost"]);
const refuse = (what) => {
  appendFileSync(process.env.EGRESS_LOG, what + "\\n");
  throw new Error("EGRESS_REFUSED_BY_TEST " + what);
};
const { connect } = net.Socket.prototype;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const options = typeof first === "object" ? first : { port: first, host: args[1] };
  const host = options.host ?? "localhost";
  if (options.path === undefined && !local.has(host)) refuse("connect " + host);
  return connect.apply(this, args);
};
for (const name of ["lookup", "resolve", "resolve4", "resolve6"]) {
  for (const target of [dns, dns.promises]) {
    const original = target[name];
    target[name] = function (host, ...rest) {
      if (!local.has(host)) refuse("lookup " + host);
      return original.call(this, host, ...rest);
    };
  }
}
syncBuiltinESMExports();
`;

describe("the gateway with no route to Decionis", { skip: !existsSync(cli) && "not built" }, () => {
  const directory = mkdtempSync(join(tmpdir(), "without-decionis-"));
  const at = (name) => join(directory, name);
  const received = [];
  const upstream = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => (body += chunk));
    request.on("end", () => {
      received.push(JSON.parse(body).amount_minor);
      response.writeHead(201, { "content-type": "application/json" }).end("{}");
    });
  });
  const env = {
    PATH: process.env.PATH,
    HOME: directory,
    AGENTSAFE_HOME: at("home"),
    EGRESS_LOG: at("egress.log"),
    DECIONIS_API_KEY: "a-key-that-must-not-be-used",
    DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000001",
  };
  const guarded = ["--import", at("guard.mjs"), cli];
  // Never spawnSync once the gateway runs: this process is its upstream.
  const run = (...args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [...guarded, ...args], {
        cwd: directory,
        env,
        timeout: TIMEOUT_MS,
      });
      const result = { status: null, stdout: "", stderr: "" };
      for (const name of ["stdout", "stderr"]) {
        child[name].setEncoding("utf8").on("data", (text) => (result[name] += text));
      }
      child.once("close", (status) => resolve({ ...result, status }));
    });
  let gateway;
  let output = "";
  let base;

  const pay = async (amount) => {
    const response = await fetch(`${base}/payments`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_minor: amount, currency: "USD" }),
    });
    return { status: response.status, body: await response.json() };
  };

  before(async () => {
    writeFileSync(at("guard.mjs"), GUARD);
    writeFileSync(at("egress.log"), "");
    await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    for (const command of [
      ["policy", "init"],
      ["policy", "sign", "--org", env.DECIONIS_TENANT_ID],
    ]) {
      const result = await run(...command);
      assert.equal(result.status, 0, result.stderr);
    }
    // A port that was free a moment ago: the configuration takes no 0.
    const probe = createServer();
    await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const { port } = probe.address();
    await new Promise((resolve) => probe.close(resolve));
    writeFileSync(
      at("agentsafe.yaml"),
      `version: 2
gateway:
  listen: "127.0.0.1:${port}"
  upstream: "http://127.0.0.1:${upstream.address().port}"
authority:
  kind: policy
  policyBundle: ${JSON.stringify(at("policy.jws"))}
  trustJwks: ${JSON.stringify(at("policy.jwks.json"))}
  mode: enforcement
identity:
  required: false
`,
    );
    gateway = spawn(
      process.execPath,
      [...guarded, "proxy", "--config", at("agentsafe.yaml"), "--json"],
      {
        cwd: directory,
        env,
      },
    );
    for (const stream of [gateway.stdout, gateway.stderr]) {
      stream.setEncoding("utf8").on("data", (text) => (output += text));
    }
    const deadline = Date.now() + TIMEOUT_MS;
    while (base === undefined) {
      base = /"event":"GATEWAY_STARTED"[^\n]*"gateway":"([^"]+)"/.exec(output)?.[1];
      assert.ok(gateway.exitCode === null && Date.now() < deadline, `did not start: ${output}`);
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  });

  after(async () => {
    if (gateway !== undefined && gateway.exitCode === null) {
      const exited = new Promise((resolve) => gateway.once("exit", resolve));
      gateway.kill("SIGTERM");
      await exited;
    }
    await new Promise((resolve) => upstream.close(resolve));
    rmSync(directory, { recursive: true, force: true });
  });

  it("allows, refuses, holds and runs once on approval, and its record verifies", async () => {
    const allowed = await pay(500);
    assert.equal(allowed.status, 201);
    const refused = await pay(500_000);
    assert.equal(refused.status, 403);
    const held = await pay(50_000);
    assert.equal(held.status, 202);
    assert.deepEqual(received, [500]);

    const port = new URL(base).port;
    const approved = await run("approve", held.body.hold_id, "--as", "operator", "--port", port);
    assert.equal(approved.status, 0, approved.stderr);
    assert.deepEqual(received, [500, 50_000]);
    const again = await run("approve", held.body.hold_id, "--as", "operator", "--port", port);
    assert.notEqual(again.status, 0);
    assert.deepEqual(received, [500, 50_000]);

    writeFileSync(at("gateway.log"), output);
    const verified = await run("verify", "chain", at("gateway.log"));
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  });

  it("asked for nothing outside the machine, and warned of nothing deprecated", () => {
    assert.equal(readFileSync(at("egress.log"), "utf8"), "");
    assert.doesNotMatch(output, /"event":"DEPRECATED"/);
  });

  it("would have been caught: the guard refuses and records an outside connection", () => {
    const probe = spawnSync(
      process.execPath,
      [
        "--import",
        at("guard.mjs"),
        "-e",
        'fetch("https://api.decionis.com").catch(() => process.exit(7))',
      ],
      { env: { ...env, EGRESS_LOG: at("probe.log") }, encoding: "utf8", timeout: TIMEOUT_MS },
    );
    assert.equal(probe.status, 7, probe.stderr);
    assert.match(readFileSync(at("probe.log"), "utf8"), /api\.decionis\.com/);
  });
});
