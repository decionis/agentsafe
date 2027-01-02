#!/usr/bin/env node
// Tries the built gateway against a real Okta, Auth0 or Keycloak test account. Run by hand:
//
//   pnpm build && node scripts/IdentityLiveCheck.mjs /absolute/path/outside/the/repository/okta.json
//
// The settings name files that hold secrets and never the secrets. Tokens stay in memory: what is printed is
// which claims each one has, never a token, an id or a secret. Nothing leaves this machine except requests to
// the issuer the settings name. docs/gateway/okta.md, auth0.md and keycloak.md say what to set up.
import {
  admitted,
  afterSignIn,
  fail,
  isPersonForGateway,
  LiveGateway,
  readSettings,
  secret,
  why,
} from "./livecheck/LiveGateway.mjs";
import { providerRules } from "../packages/agentsafe/dist/identity/providers/IdentityProviders.js";

const settings = readSettings(
  process.argv[2],
  "Usage: node scripts/IdentityLiveCheck.mjs <settings.json>",
);
const PROVIDERS = {
  okta: { token: "/v1/token", device: "/v1/device/authorize", basic: true },
  auth0: { token: "oauth/token", device: "oauth/device/code", basic: false },
  // Its exchange writes no chain, so what it issues has to be refused: see keycloak.md.
  keycloak: {
    token: "/protocol/openid-connect/token",
    device: "/protocol/openid-connect/auth/device",
    basic: false,
    chainless: true,
  },
};
const provider = PROVIDERS[settings.provider];
if (provider === undefined) fail("provider: okta, auth0 or keycloak");
for (const name of ["issuer", "audience"]) {
  if (typeof settings[name] !== "string") fail(`Missing: ${name}`);
}
if (typeof settings.agent?.clientId !== "string") fail("Missing: agent.clientId");
// Before a secret is sent there: the issuer is one the gateway would take.
const rules = providerRules(settings.provider);
if (rules.keysUrl(settings.issuer) === null) fail(`issuer: ${rules.issuerForm}`);

const ask = async (path, form, app) => {
  const headers = {};
  if (app !== undefined && provider.basic) {
    const pair = [app.clientId, secret(app.secretFile)].map(encodeURIComponent).join(":");
    headers.authorization = `Basic ${Buffer.from(pair).toString("base64")}`;
  } else if (app !== undefined) {
    Object.assign(form, { client_id: app.clientId, client_secret: secret(app.secretFile) });
  }
  const url = `${settings.issuer}${provider[path]}`;
  const response = await fetch(url, {
    method: "POST",
    headers,
    body: new URLSearchParams(form),
    redirect: "error",
  });
  return await response.json();
};
const tokenFor = async (form, app) => {
  const body = await ask("token", form, app);
  if (typeof body.access_token === "string") return body.access_token;
  // A description can name applications, so only the code is printed.
  throw new Error(String(body.error ?? body.errorCode ?? "refused"));
};
const asked = (section) => ({
  // Keycloak's `audience` narrows a token to one of its clients; its mappers decide the rest.
  ...(provider.chainless ? {} : { audience: section.audience ?? settings.audience }),
  ...(section.scope === undefined ? {} : { scope: section.scope }),
});
const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
/** An application's token for the person it is now acting for, from the token it was given. */
const exchange = (app, token) =>
  tokenFor(
    {
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: token,
      subject_token_type: ACCESS_TOKEN,
      requested_token_type: ACCESS_TOKEN,
      ...asked(app),
    },
    app,
  );
async function personToken() {
  const { clientId } = settings.signIn;
  const started = await ask("device", { client_id: clientId, ...asked(settings.signIn) });
  if (started.device_code === undefined)
    throw new Error(String(started.error ?? started.errorCode ?? "refused"));
  const where = started.verification_uri_complete ?? started.verification_uri;
  console.log(`\nSign in as the test user: open ${where} (code ${started.user_code})\n`);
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
const agents = (changes = {}) =>
  live.writeAgents(
    settings.issuer,
    ["agent", "planner", "signIn"]
      .filter((id) => settings[id] !== undefined)
      .map((id) => ({
        id,
        names: [{ subject: settings[id].clientId }, { actor: settings[id].clientId }],
        ...changes[id],
      })),
  );
try {
  agents();
  const own = await live.obtain("The agent's own token", () =>
    tokenFor({ grant_type: "client_credentials", ...asked(settings.agent) }, settings.agent),
  );
  const person = settings.signIn ? await live.obtain("A person's token", personToken) : null;
  const handed =
    person !== null && settings.planner && !provider.chainless
      ? await live.obtain("The agent's token, its work handed on by the planner", async () =>
          exchange(settings.agent, await exchange(settings.planner, person)),
        )
      : null;
  const handedOwn =
    provider.chainless && settings.planner
      ? await live.obtain("The agent's token, from the planner's own", async () =>
          exchange(
            settings.agent,
            await tokenFor(
              { grant_type: "client_credentials", ...asked(settings.planner) },
              settings.planner,
            ),
          ),
        )
      : null;
  const handedPerson =
    provider.chainless && settings.planner && person !== null
      ? await live.obtain("The planner's token, exchanged from a person's", async () =>
          exchange(settings.planner, person),
        )
      : null;
  console.log("");
  const issuer = {
    issuer: settings.issuer,
    audience: settings.audience,
    provider: settings.provider,
  };
  await live.run("the gateway", { issuer }, async (send) => {
    const nobody = await send(null);
    live.record("no token is refused", nobody.status === 401, why(nobody));
    for (const [name, token] of [
      ["the agent is admitted", own],
      // One made for another audience is not for the gateway.
      [
        "the application acting for a person is admitted",
        isPersonForGateway(settings) ? person : null,
      ],
      ["work handed from the planner to the agent is admitted", handed],
    ]) {
      if (token === null) continue;
      const answer = await send(token);
      live.record(name, admitted(answer), why(answer));
    }
    for (const [name, token] of [
      ["the planner's account is not taken for a person", handedOwn],
      ["a person's token that hides who handed it on is refused", handedPerson],
    ]) {
      if (token === null) continue;
      const answer = await send(token);
      live.record(name, answer.codes === "AGENT_TOKEN_INVALID", why(answer));
    }
    if (own !== null) {
      agents({ agent: { status: "suspended" } });
      const answer = await send(own);
      live.record("a suspended agent is refused", answer.codes === "AGENT_SUSPENDED", why(answer));
    }
    if (handed !== null) {
      agents({ planner: { actions: ["notes.*"] } });
      const answer = await send(handed);
      live.record(
        "the agent may not do for the planner what the planner may not",
        answer.codes === "AGENT_DELEGATOR_ACTION_FORBIDDEN",
        why(answer),
      );
    }
  });
  const skipped = ["signIn", "planner"].filter((name) => settings[name] === undefined);
  if (person !== null && !isPersonForGateway(settings)) {
    skipped.push("the person's own token, which signIn.audience asks for another API");
  }
  if (skipped.length > 0)
    console.log(`\nNot checked, as the settings have it: ${skipped.join(", ")}`);
} finally {
  process.exitCode = live.finish();
}
