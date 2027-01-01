#!/usr/bin/env node
// Tries the built gateway against a real Microsoft Entra test tenant. Run by hand:
//
//   pnpm build && node scripts/EntraLiveCheck.mjs /absolute/path/outside/the/repository/entra.json
//
// The settings name files that hold secrets and never the secrets. Tokens stay in memory: what is
// printed is which claims each one has, never a token, an id or a secret. Nothing leaves this machine
// except requests to login.microsoftonline.com. docs/gateway/entra.md says how to set the tenant up.
import { spawn } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const HOST = "127.0.0.1";
const fail = (text) => {
  console.error(text);
  process.exit(2);
};

const [settingsPath] = process.argv.slice(2);
if (settingsPath === undefined) fail("Usage: node scripts/EntraLiveCheck.mjs <settings.json>");
if (!isAbsolute(settingsPath)) fail("The settings path must be absolute.");
const outside = (path) => relative(realpathSync(ROOT), realpathSync(path)).startsWith("..");
if (!outside(settingsPath)) fail("Keep the settings outside the repository.");
const settings = JSON.parse(readFileSync(settingsPath, "utf8"));
for (const [section, names] of Object.entries({
  gateway: ["clientId", "keyFile", "certificateFile"],
  agent: ["clientId", "secretFile"],
})) {
  for (const name of names) {
    if (typeof settings[section]?.[name] !== "string") fail(`Missing: ${section}.${name}`);
  }
}
for (const section of ["gateway", "agent", "agentIdentity"]) {
  for (const name of ["keyFile", "certificateFile", "secretFile"]) {
    const path = settings[section]?.[name];
    if (path !== undefined && !(isAbsolute(path) && outside(path))) {
      fail(`${section}.${name}: an absolute path outside the repository`);
    }
  }
}
if (!/^[0-9a-f-]{36}$/.test(settings.tenantId ?? "")) fail("Missing: tenantId, in lower case");

const authority = `https://login.microsoftonline.com/${settings.tenantId}`;
const secret = (file) => readFileSync(file, "utf8").trim();
const claimsOf = (token) => JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());

/** Entra's code for a refusal. Its description can name applications and tenants, so it is not printed. */
function reasonOf(body) {
  const code = /^AADSTS\d+/.exec(String(body.error_description ?? ""))?.[0] ?? "";
  return `${String(body.error ?? "no token")} ${code}`.trim();
}
async function ask(path, form) {
  const response = await fetch(`${authority}/oauth2/v2.0/${path}`, {
    method: "POST",
    body: new URLSearchParams(form),
  });
  return await response.json();
}
async function tokenFor(form) {
  const body = await ask("token", form);
  if (typeof body.access_token === "string") return body.access_token;
  throw new Error(reasonOf(body));
}

const gatewayScope = `${settings.gateway.appIdUri ?? `api://${settings.gateway.clientId}`}/.default`;
const ownToken = async () =>
  await tokenFor({
    grant_type: "client_credentials",
    client_id: settings.agent.clientId,
    client_secret: secret(settings.agent.secretFile),
    scope: gatewayScope,
  });
/** An Entra agent identity: its blueprint asks for a first token, which then proves the agent. */
async function agentIdentityToken() {
  const { blueprintClientId, secretFile, clientId } = settings.agentIdentity;
  const first = await tokenFor({
    grant_type: "client_credentials",
    client_id: blueprintClientId,
    client_secret: secret(secretFile),
    scope: "api://AzureADTokenExchange/.default",
    fmi_path: clientId,
  });
  return await tokenFor({
    grant_type: "client_credentials",
    client_id: clientId,
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: first,
    scope: gatewayScope,
  });
}
/** A person signs in through an application, in their own browser. */
async function personToken() {
  const { clientId } = settings.signIn;
  const started = await ask("devicecode", { client_id: clientId, scope: gatewayScope });
  if (started.device_code === undefined) {
    throw new Error(reasonOf(started));
  }
  console.log(`\nSign in as the test user: ${started.message}\n`);
  const until = Date.now() + started.expires_in * 1_000;
  while (Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, started.interval * 1_000));
    const body = await ask("token", {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      client_id: clientId,
      device_code: started.device_code,
    });
    if (typeof body.access_token === "string") return body.access_token;
    if (!["authorization_pending", "slow_down"].includes(body.error)) {
      throw new Error(reasonOf(body));
    }
  }
  throw new Error("nobody signed in");
}

const results = [];
function record(name, passed, detail = "") {
  results.push(passed);
  console.log(`${passed ? "PASS" : "FAIL"}  ${name}${detail === "" ? "" : `: ${detail}`}`);
}
async function obtain(name, get) {
  try {
    const token = await get();
    const claims = claimsOf(token);
    const minutes = Math.round((claims.exp - claims.iat) / 60);
    console.log(
      `\n${name}: version ${claims.ver}, idtyp ${claims.idtyp ?? "ABSENT"}, lives ${minutes} minutes`,
    );
    console.log(`  claims: ${Object.keys(claims).sort().join(" ")}`);
    return token;
  } catch (error) {
    record(name, false, `no token. ${error.message}`);
    return null;
  }
}

const directory = mkdtempSync(join(tmpdir(), "entra-live-"));
const agentsFile = join(directory, "agents.json");
const issuer = `${authority}/v2.0`;
function writeAgents(status) {
  const names = [
    { subject: settings.agent.clientId },
    ...(settings.agentIdentity ? [{ subject: settings.agentIdentity.clientId }] : []),
    ...(settings.signIn ? [{ actor: settings.signIn.clientId }] : []),
  ];
  writeFileSync(
    agentsFile,
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: names.map((name, index) => ({
        id: `live-${index}`,
        owner: "live-check",
        tokens: [{ issuer, ...name }],
        allowed_actions: ["*"],
        status,
      })),
    }),
  );
}

const seen = [];
const upstream = createServer((request, response) => {
  request.resume();
  request.on("end", () => {
    seen.push(request.headers.authorization ?? null);
    response.writeHead(201, { "content-type": "application/json" }).end('{"ok":true}');
  });
});
await new Promise((resolve) => upstream.listen(0, HOST, resolve));

const thumbprint = createHash("sha256")
  .update(new X509Certificate(readFileSync(settings.gateway.certificateFile)).raw)
  .digest("base64url");
async function withGateway(grant, use) {
  const config = join(directory, `${grant ?? "none"}.json`);
  writeFileSync(
    config,
    JSON.stringify({
      version: 2,
      gateway: {
        upstream: `http://${HOST}:${upstream.address().port}`,
        ...(grant === null
          ? {}
          : {
              upstreamToken: {
                tokenUrl: `${authority}/oauth2/v2.0/token`,
                grant,
                clientId: settings.gateway.clientId,
                clientAuth: "private_key_jwt",
                algorithm: "PS256",
                certificateThumbprint: thumbprint,
                keyFile: settings.gateway.keyFile,
                scope: settings.upstreamScope,
              },
            }),
      },
      authority: { kind: "demo", mode: "enforcement" },
      identity: {
        required: true,
        issuers: [{ issuer, audience: settings.gateway.clientId, provider: "entra" }],
        agents: agentsFile,
      },
      interception: {
        routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
      },
    }),
  );
  const port = await new Promise((resolve) => {
    const probe = createServer().listen(0, HOST, () => {
      const { port: free } = probe.address();
      probe.close(() => resolve(free));
    });
  });
  const child = spawn(
    process.execPath,
    [join(ROOT, "packages/agentsafe/dist/Cli.js"), "proxy", "--config", config, "--port", port],
    { env: { PATH: process.env.PATH, HOME: directory }, stdio: ["ignore", "pipe", "pipe"] },
  );
  let said = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (text) => (said += text));
  const send = async (token) => {
    const before = seen.length;
    const response = await fetch(`http://${HOST}:${port}/payments`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(token === null ? {} : { "agentsafe-agent-token": token }),
      },
      body: JSON.stringify({ amount_minor: 500, currency: "USD" }),
    });
    const body = await response.json();
    return {
      status: response.status,
      codes: (body.reason_codes ?? []).join(" "),
      sent: seen.slice(before),
    };
  };
  try {
    for (let attempt = 0; ; attempt += 1) {
      try {
        await send(null);
        break;
      } catch {
        if (child.exitCode !== null || attempt === 50) throw new Error(said.trim().slice(-400));
        await new Promise((resolve) => setTimeout(resolve, 200));
      }
    }
    await use(send);
  } catch (error) {
    record(`gateway with ${grant ?? "no upstream token"}`, false, error.message);
  } finally {
    child.kill("SIGTERM");
    if (child.exitCode === null) await new Promise((resolve) => child.once("exit", resolve));
  }
}
const admitted = ({ status, sent }) => status === 201 && sent.length === 1;
const why = ({ status, codes }) => `${status} ${codes}`.trim();

try {
  writeAgents("active");
  const own = await obtain("The agent's own token", ownToken);
  const agentIdentity = settings.agentIdentity
    ? await obtain("The Entra agent identity's token", agentIdentityToken)
    : null;
  const person = settings.signIn ? await obtain("A person's token", personToken) : null;
  console.log("");

  await withGateway(null, async (send) => {
    const nobody = await send(null);
    record("no token is refused", nobody.status === 401 && nobody.sent.length === 0, why(nobody));
    for (const [name, token] of Object.entries({
      "the agent is admitted": own,
      "the Entra agent identity is admitted": agentIdentity,
      "the application acting for a person is admitted": person,
    })) {
      if (token === null) continue;
      const answer = await send(token);
      record(name, admitted(answer), why(answer));
    }
    if (own !== null) {
      writeAgents("suspended");
      const answer = await send(own);
      record("a suspended agent is refused", answer.codes === "AGENT_SUSPENDED", why(answer));
      writeAgents("active");
    }
  });
  if (settings.upstreamScope !== undefined) {
    for (const [grant, token] of [
      ["client_credentials", own],
      ["on_behalf_of", person],
    ]) {
      if (token === null) continue;
      await withGateway(grant, async (send) => {
        const answer = await send(token);
        const bearer = answer.sent[0]?.startsWith("Bearer ") ? answer.sent[0].slice(7) : null;
        const fresh = bearer !== null && bearer !== token;
        record(`the upstream gets a token of its own (${grant})`, fresh, why(answer));
        if (fresh && grant === "on_behalf_of") {
          const same = claimsOf(bearer).oid === claimsOf(token).oid;
          record("that token names the same person", same);
        }
      });
    }
  }
  const skipped = ["agentIdentity", "signIn", "upstreamScope"].filter((name) => !settings[name]);
  if (skipped.length > 0) console.log(`\nNot checked, for want of settings: ${skipped.join(", ")}`);
} finally {
  upstream.close();
  upstream.closeAllConnections();
  rmSync(directory, { recursive: true, force: true });
}
process.exit(results.length > 0 && results.every(Boolean) ? 0 : 1);
