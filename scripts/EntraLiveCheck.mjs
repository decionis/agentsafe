#!/usr/bin/env node
// Tries the built gateway against a real Microsoft Entra test tenant. Run by hand:
//
//   pnpm build && node scripts/EntraLiveCheck.mjs /absolute/path/outside/the/repository/entra.json
//
// The settings name files that hold secrets and never the secrets. Tokens stay in memory: what is
// printed is which claims each one has, never a token, an id or a secret. Nothing leaves this machine
// except requests to login.microsoftonline.com. docs/gateway/entra.md says how to set the tenant up.
import { X509Certificate, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  admitted,
  afterSignIn,
  claimsOf,
  fail,
  LiveGateway,
  readSettings,
  secret,
  why,
} from "./livecheck/LiveGateway.mjs";

const settings = readSettings(
  process.argv[2],
  "Usage: node scripts/EntraLiveCheck.mjs <settings.json>",
);
for (const [section, names] of Object.entries({
  gateway: ["clientId", "keyFile", "certificateFile"],
  agent: ["clientId", "secretFile"],
})) {
  for (const name of names) {
    if (typeof settings[section]?.[name] !== "string") fail(`Missing: ${section}.${name}`);
  }
}
if (!/^[0-9a-f-]{36}$/.test(settings.tenantId ?? "")) fail("Missing: tenantId, in lower case");

const authority = `https://login.microsoftonline.com/${settings.tenantId}`;

/** Entra's code for a refusal. Its description can name applications and tenants, so it is not printed. */
function reasonOf(body) {
  const code = /^AADSTS\d+/.exec(String(body.error_description ?? ""))?.[0] ?? "";
  return `${String(body.error ?? "no token")} ${code}`.trim();
}
async function ask(path, form) {
  const response = await fetch(`${authority}/oauth2/v2.0/${path}`, {
    method: "POST",
    body: new URLSearchParams(form),
    redirect: "error",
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
  return await afterSignIn(started, () =>
    ask("token", {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      client_id: clientId,
      device_code: started.device_code,
    }),
  );
}

const live = new LiveGateway();
await live.start();
const issuer = `${authority}/v2.0`;
const writeAgents = (status) =>
  live.writeAgents(
    issuer,
    [
      { id: "agent", names: [{ subject: settings.agent.clientId }] },
      ...(settings.agentIdentity
        ? [{ id: "agent-identity", names: [{ subject: settings.agentIdentity.clientId }] }]
        : []),
      ...(settings.signIn ? [{ id: "sign-in", names: [{ actor: settings.signIn.clientId }] }] : []),
    ].map((agent) => ({ ...agent, status })),
  );
const describe = (claims) => `version ${claims.ver}, idtyp ${claims.idtyp ?? "ABSENT"}, `;

const thumbprint = createHash("sha256")
  .update(new X509Certificate(readFileSync(settings.gateway.certificateFile)).raw)
  .digest("base64url");
const withGateway = (grant, use) =>
  live.run(
    `gateway with ${grant ?? "no upstream token"}`,
    {
      issuer: { issuer, audience: settings.gateway.clientId, provider: "entra" },
      gateway:
        grant === null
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
            },
    },
    use,
  );

try {
  writeAgents("active");
  const own = await live.obtain("The agent's own token", ownToken, describe);
  const agentIdentity = settings.agentIdentity
    ? await live.obtain("The Entra agent identity's token", agentIdentityToken, describe)
    : null;
  const person = settings.signIn
    ? await live.obtain("A person's token", personToken, describe)
    : null;
  console.log("");

  await withGateway(null, async (send) => {
    const nobody = await send(null);
    live.record(
      "no token is refused",
      nobody.status === 401 && nobody.sent.length === 0,
      why(nobody),
    );
    for (const [name, token] of Object.entries({
      "the agent is admitted": own,
      "the Entra agent identity is admitted": agentIdentity,
      "the application acting for a person is admitted": person,
    })) {
      if (token === null) continue;
      const answer = await send(token);
      live.record(name, admitted(answer), why(answer));
    }
    if (own !== null) {
      writeAgents("suspended");
      const answer = await send(own);
      live.record("a suspended agent is refused", answer.codes === "AGENT_SUSPENDED", why(answer));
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
        live.record(`the upstream gets a token of its own (${grant})`, fresh, why(answer));
        if (fresh && grant === "on_behalf_of") {
          const same = claimsOf(bearer).oid === claimsOf(token).oid;
          live.record("that token names the same person", same);
        }
      });
    }
  }
  const skipped = ["agentIdentity", "signIn", "upstreamScope"].filter((name) => !settings[name]);
  if (skipped.length > 0) console.log(`\nNot checked, for want of settings: ${skipped.join(", ")}`);
} finally {
  process.exitCode = live.finish();
}
