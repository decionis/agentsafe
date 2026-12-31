#!/usr/bin/env node
// Keycard says who is acting and for whom; your policy decides the exact action; only the
// exception waits for a person.
//
// A local issuer stands in for a Keycard Zone: it mints RS256 access tokens in the shape Keycard
// documents (the person in `sub`, the agent application in `act`), so the demo needs no account.
// With a real Zone, point the gateway's `subject` section at it instead (README.md).
//
// The demo writes the `coding` preset, adds an identity rule, signs the policy with a key made
// for this run, and starts `agentsafe proxy` in enforcement in front of a stand-in SQL endpoint on
// 127.0.0.1. Then it makes six calls, five with a token in `AgentSafe-Subject-Token`: policy
// decides five, one waits for a person, and `agentsafe approve` answers it. Nothing leaves this
// machine.
//
//   node examples/keycard/src/Demo.mjs
//
// AGENTSAFE_CLI names the CLI to run (default: this repository's packages/agentsafe/dist/Cli.js).

import { spawn, spawnSync } from "node:child_process";
import { createSign, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const cli = process.env.AGENTSAFE_CLI ?? resolve(here, "../../../packages/agentsafe/dist/Cli.js");
const work = mkdtempSync(join(tmpdir(), "agentsafe-keycard-"));
const env = { ...process.env, AGENTSAFE_HOME: join(work, "home"), NO_COLOR: "1" };

// With KEYCARD_ISSUER, KEYCARD_AUDIENCE and KEYCARD_TOKEN (an access token your Zone issued for
// that Resource), the gateway checks a real Zone's token against the Zone's published keys
// instead. The token's claims are read here only to name its agent in the policy and the output;
// the gateway verifies it.
const REAL = process.env.KEYCARD_TOKEN?.trim() || null;
const claimsOf = (jwt) => JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString());
const real = REAL === null ? null : claimsOf(REAL);
if (REAL !== null && (!process.env.KEYCARD_ISSUER || !process.env.KEYCARD_AUDIENCE)) {
  throw new Error("KEYCARD_TOKEN needs KEYCARD_ISSUER and KEYCARD_AUDIENCE");
}
// The Zone. This demo plays one unless a real one is named: https://<zone-id>.keycard.cloud.
const ISSUER = process.env.KEYCARD_ISSUER ?? "https://demo-zone.keycard.example";
// The gateway, registered in the Zone as a Resource: the tokens' audience.
const AUDIENCE = process.env.KEYCARD_AUDIENCE ?? "https://agentsafe-gateway.example";
// The Keycard Application the agent runs as, and the person it acts for.
const AGENT = process.env.KEYCARD_AGENT ?? real?.act?.sub ?? "release-assistant";
const PERSON = real?.sub ?? "jordan@company.example";

const run = (...args) => {
  const done = spawnSync(process.execPath, [cli, ...args], { cwd: work, env, encoding: "utf8" });
  if (done.status !== 0) throw new Error(`agentsafe ${args[0]} failed:\n${done.stderr}`);
  return done.stdout;
};
/** The same, without blocking: the stand-in database answers from this process meanwhile. */
const runAsync = (...args) =>
  new Promise((done, failed) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd: work, env });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk) => (out += chunk));
    child.stderr.on("data", (chunk) => (err += chunk));
    child.on("close", (code) =>
      code === 0 ? done(out) : failed(new Error(`agentsafe ${args[0]} failed:\n${out}${err}`)),
    );
  });
const b64url = (value) => Buffer.from(value).toString("base64url");

// --- the stand-in Zone: an RS256 key and its JWKS ---------------------------------------------
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const kid = "demo-zone-1";
writeFileSync(
  join(work, "zone.jwks.json"),
  JSON.stringify({
    keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" }],
  }),
);
/** An access token as a Keycard Zone issues one for an agent acting for a person. */
function token({ person = PERSON, agent = AGENT } = {}) {
  if (REAL !== null && person === PERSON && agent === AGENT) return REAL;
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "at+jwt", kid }));
  const payload = b64url(
    JSON.stringify({
      iss: ISSUER,
      sub: person,
      sub_profile: "user",
      keycard_app_id: agent,
      client_id: `${agent}-credential`,
      aud: AUDIENCE,
      scope: "sql",
      sid: "demo-session",
      act: { sub: agent, sub_profile: "app" },
      iat: now,
      exp: now + 600,
      jti: randomUUID(),
    }),
  );
  const signature = createSign("RSA-SHA256").update(`${header}.${payload}`).sign(privateKey);
  return `${header}.${payload}.${b64url(signature)}`;
}

// --- the policy: the coding preset, with identity rules on top --------------------------------
run("policy", "init", "--preset", "coding");
const preset = readFileSync(join(work, "policy.yaml"), "utf8");
const identityRules = `rules:
  # Identity first: the agent acting, as the identity provider signed it. A call whose token
  # names another agent, names none, or that carries no verified token at all is refused: a
  # field that is absent is not in the list.
  - rule_id: identity-refuse-unknown-agent
    name: 'Refuse any call not made by an agent application this policy names'
    when: { field: context.session.actor, operator: NOT_IN, values: ['${AGENT}'] }
    then: { action: AUTO_REJECT }
    priority: 990
`;
writeFileSync(join(work, "policy.yaml"), preset.replace(/^rules:\n/m, identityRules));
run("policy", "sign", "policy.yaml");
writeFileSync(
  join(work, "gateway.yaml"),
  `version: 2
identity:
  required: false
subject:
  issuer: ${ISSUER}
  audience: ${AUDIENCE}
  ${REAL === null ? `jwksFile: ${join(work, "zone.jwks.json")}` : `jwksUrl: ${ISSUER}/openidconnect/jwks`}
  claim: sub
`,
);

// --- the stand-in SQL endpoint and the gateway ------------------------------------------------
const reached = []; // every statement the stand-in database ran
const database = createServer((request, response) => {
  let body = "";
  request.on("data", (chunk) => (body += chunk));
  request.on("end", () => {
    const sql = JSON.parse(body || "{}").sql ?? null;
    reached.push(sql);
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ ran: sql }));
  });
});
await new Promise((ready) => database.listen(0, "127.0.0.1", ready));
const upstream = `http://127.0.0.1:${database.address().port}`;
const port = 18_000 + Math.floor(Math.random() * 2_000);
const gateway = spawn(
  process.execPath,
  [
    cli,
    "proxy",
    "--config",
    "gateway.yaml",
    "--upstream",
    upstream,
    "--port",
    String(port),
    "--mode",
    "enforcement",
    "--policy-bundle",
    "policy.jws",
    "--trust-jwks",
    "policy.jwks.json",
  ],
  { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
gateway.stdout.on("data", (chunk) => (log += chunk));
gateway.stderr.on("data", (chunk) => (log += chunk));
const stop = () => {
  gateway.kill("SIGTERM");
  database.close();
};
for (let tries = 0; ; tries += 1) {
  try {
    await fetch(`http://127.0.0.1:${port}/_agentsafe/healthz`);
    break;
  } catch {
    if (tries > 100 || gateway.exitCode !== null) {
      stop();
      throw new Error(`the gateway did not start:\n${log}`);
    }
    await new Promise((wait) => setTimeout(wait, 100));
  }
}

// --- six calls -------------------------------------------------------------------------------
const unexpected = [];
async function call(label, sql, bearer, expected) {
  const answer = await fetch(`http://127.0.0.1:${port}/sql`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(bearer === null ? {} : { "agentsafe-subject-token": bearer }),
    },
    body: JSON.stringify({ sql }),
  });
  const text = await answer.text();
  let body = {};
  try {
    body = JSON.parse(text);
  } catch {
    // Not JSON: the status line says enough.
  }
  const state = answer.headers.get("agentsafe-state") ?? answer.headers.get("agentsafe-decision");
  const outcome =
    answer.status === 200
      ? `ran: ${body.ran}`
      : answer.status === 202
        ? `held for a person (hold ${body.hold_id})`
        : `refused (${(body.reason_codes ?? [body.reason ?? answer.status]).join(", ")})`;
  console.log(
    `${label.padEnd(26)} ${String(answer.status).padEnd(4)} ${String(state ?? "").padEnd(9)} ${outcome}`,
  );
  if (answer.status !== expected) unexpected.push(`${label}: ${answer.status}, not ${expected}`);
  return body;
}

console.log(
  `Keycard Zone ${REAL === null ? "(stand-in) " : ""}${ISSUER}\nEach call is ${AGENT} acting for ${PERSON}, unless it says otherwise.\n`,
);
const DELETE = "DELETE FROM users WHERE last_login < '2024-01-01'";
try {
  await call("SELECT", "SELECT count(*) FROM users", token(), 200);
  await call("no token: SELECT", "SELECT count(*) FROM users", null, 403);
  await call("DROP TABLE", "DROP TABLE users", token(), 403);
  // Signed by this demo's key: a real Zone's gateway refuses it before policy.
  await call(
    "unknown-agent: SELECT",
    "SELECT count(*) FROM users",
    token({ agent: "unknown-agent" }),
    REAL === null ? 403 : 401,
  );
  await call(
    "forged signature: SELECT",
    "SELECT count(*) FROM users",
    `${token().split(".").slice(0, 2).join(".")}.${b64url("forged")}`,
    401,
  );
  const held = await call("scoped DELETE", DELETE, token(), 202);

  if (typeof held.hold_id === "string") {
    console.log("\nA person answers the one hold, on this machine:");
    console.log((await runAsync("approve", held.hold_id, "--as", "reviewer")).trim());
  }

  const ran = JSON.stringify(reached);
  if (ran === JSON.stringify(["SELECT count(*) FROM users", DELETE])) {
    console.log("\nThe database ran 2 statements: the SELECT, and the DELETE once.");
  } else {
    unexpected.push(`the database ran ${ran}`);
  }
} finally {
  stop();
  rmSync(work, { recursive: true, force: true });
}
if (unexpected.length > 0) {
  console.error(`\nNot as expected:\n- ${unexpected.join("\n- ")}`);
  process.exitCode = 1;
}
