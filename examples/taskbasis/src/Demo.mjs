#!/usr/bin/env node
// A fresh token does not make an old task new.
//
// A refund must come from a task a person took part in creating, a short time ago. The issuer
// states that in the claims of draft-cadena-oauth-task-basis-02: `task_basis`, `txn` and
// `task_iat`. The agent exchanges its token for a new one later in the same task: `iat` is new,
// `txn` and `task_iat` are not. A policy that reads the task's age refuses the second refund; a
// check on `iat` would let it through.
//
// The issuer here is a stand-in with an ES256 key made for the run. The policy is signed with
// another, and `agentsafe proxy` enforces it in front of a stand-in refund service on 127.0.0.1.
// The limit is 5 seconds instead of minutes, so the task really does age while the demo runs.
// Nothing leaves this machine.
//
//   node examples/taskbasis/src/Demo.mjs
//
// AGENTSAFE_CLI names the CLI to run (default: this repository's packages/agentsafe/dist/Cli.js).

import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const cli = process.env.AGENTSAFE_CLI ?? resolve(here, "../../../packages/agentsafe/dist/Cli.js");
const work = mkdtempSync(join(tmpdir(), "agentsafe-taskbasis-"));
const env = { ...process.env, AGENTSAFE_HOME: join(work, "home"), NO_COLOR: "1" };

const ISSUER = "https://issuer.example";
const AUDIENCE = "https://agentsafe-gateway.example";
const LIMIT_SECONDS = 5;

const seconds = () => Math.floor(Date.now() / 1000);
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const b64url = (value) => Buffer.from(value).toString("base64url");

// --- the stand-in issuer -----------------------------------------------------------------------
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const kid = "demo-issuer-1";
writeFileSync(
  join(work, "issuer.jwks.json"),
  JSON.stringify({
    keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" }],
  }),
);
/** A task as the issuer records it, once: every token of the task carries these values. */
const createTask = (basis) => ({ task_basis: basis, txn: randomUUID(), task_iat: seconds() });
/** One token of a task, issued now; `null` issues one that says nothing of a task. */
function issue(task) {
  const iat = seconds();
  const claims = {
    iss: ISSUER,
    sub: "maria@company.example",
    act: { sub: "refund-agent" },
    aud: AUDIENCE,
    iat,
    exp: iat + 600,
    jti: randomUUID(),
    ...task,
  };
  const signed = [{ alg: "ES256", typ: "at+jwt", kid }, claims]
    .map((part) => b64url(JSON.stringify(part)))
    .join(".");
  const signature = sign("sha256", Buffer.from(signed), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return { claims, jwt: `${signed}.${b64url(signature)}` };
}

// --- the policy and the gateway's settings -----------------------------------------------------
writeFileSync(
  join(work, "policy.yaml"),
  `version: refunds-1
rules:
  # NOT_IN matches an absent field too: a token that does not say is refused like one that says agent.
  - rule_id: refund-needs-a-person-in-the-task
    name: Refuse unless a person took part in creating the task
    when: { field: context.session.task_basis, operator: NOT_IN, values: [human] }
    then: { action: AUTO_REJECT }
    priority: 400
  - rule_id: refund-task-too-old
    name: Refuse a task older than the limit, however new its token is
    when: { field: context.session.task_age_seconds, operator: GT, value: ${LIMIT_SECONDS} }
    then: { action: AUTO_REJECT }
    priority: 300
  # The task only ever restricts. A large refund still needs its own approval.
  - rule_id: refund-over-limit-needs-approval
    name: A person approves a refund over 10000
    when: { field: context.agent_safe.action.parameters.body.amount_minor, operator: GT, value: 10000 }
    then: { action: ESCALATE }
    priority: 200
  - rule_id: allow-the-rest
    name: Allow a small refund in a recent task
    when: { all: [] }
    then: { action: AUTO_APPROVE }
    priority: 100
`,
);
writeFileSync(
  join(work, "gateway.yaml"),
  `version: 2
identity:
  required: false
subject:
  issuer: ${ISSUER}
  audience: ${AUDIENCE}
  jwksFile: ${join(work, "issuer.jwks.json")}
  taskClaims: true
`,
);
const signedPolicy = spawnSync(process.execPath, [cli, "policy", "sign", "policy.yaml"], {
  cwd: work,
  env,
  encoding: "utf8",
});
if (signedPolicy.status !== 0) {
  rmSync(work, { recursive: true, force: true });
  throw new Error(`agentsafe policy sign failed:\n${signedPolicy.stderr}`);
}

// --- the stand-in refund service and the gateway ------------------------------------------------
const refunded = []; // every refund the service made
const service = createServer((request, response) => {
  let body = "";
  request.on("data", (chunk) => (body += chunk));
  request.on("end", () => {
    refunded.push(JSON.parse(body).order);
    response.writeHead(201, { "content-type": "application/json" });
    response.end(JSON.stringify({ refunded: true }));
  });
});
await new Promise((ready) => service.listen(0, "127.0.0.1", ready));
const port = 18_000 + Math.floor(Math.random() * 2_000);
const gateway = spawn(
  process.execPath,
  [
    cli,
    "proxy",
    "--config",
    "gateway.yaml",
    "--upstream",
    `http://127.0.0.1:${service.address().port}`,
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

const unexpected = [];
async function refund(label, token, order, amountMinor, expected) {
  const { iat, task_iat: created } = token.claims;
  const now = seconds();
  const answer = await fetch(`http://127.0.0.1:${port}/refunds`, {
    method: "POST",
    headers: { "content-type": "application/json", "agentsafe-subject-token": token.jwt },
    body: JSON.stringify({ order, amount_minor: amountMinor }),
  });
  await answer.text();
  const verdict = { 201: "ALLOW", 202: "ESCALATE", 403: "BLOCK" }[answer.status] ?? "ERROR";
  const age = created === undefined ? "none" : `${now - created}s`;
  console.log(
    `${label.padEnd(40)} token ${`${now - iat}s`.padEnd(4)} task ${age.padEnd(5)} ${answer.status}  ${verdict}`,
  );
  if (answer.status !== expected) unexpected.push(`${label}: ${answer.status}, not ${expected}`);
}

try {
  for (let tries = 0; ; tries += 1) {
    try {
      await fetch(`http://127.0.0.1:${port}/_agentsafe/healthz`);
      break;
    } catch {
      if (tries > 100 || gateway.exitCode !== null) {
        throw new Error(`the gateway did not start:\n${log}`);
      }
      await wait(100);
    }
  }

  console.log(
    `A refund needs a task a person helped create, at most ${LIMIT_SECONDS} seconds ago.\n`,
  );
  const task = createTask("human");
  await refund("first token of the task", issue(task), "A-1", 4_000, 201);
  await wait((LIMIT_SECONDS + 1) * 1_000);
  await refund("same task, token exchanged just now", issue(task), "A-2", 4_000, 403);
  await refund(
    "new task, the person took part again",
    issue(createTask("human")),
    "A-2",
    4_000,
    201,
  );
  await refund("new task, started by the agent", issue(createTask("agent")), "A-3", 4_000, 403);
  await refund("token that names no task", issue(null), "A-4", 4_000, 403);
  await refund("recent task, a large refund", issue(createTask("human")), "A-5", 25_000, 202);

  if (JSON.stringify(refunded) === JSON.stringify(["A-1", "A-2"])) {
    console.log("\nThe service made 2 refunds: A-1, and A-2 once the person took part again.");
  } else {
    unexpected.push(`the service refunded ${JSON.stringify(refunded)}`);
  }
} finally {
  gateway.kill("SIGTERM");
  service.close();
  rmSync(work, { recursive: true, force: true });
}
if (unexpected.length > 0) {
  console.error(`\nNot as expected:\n- ${unexpected.join("\n- ")}`);
  process.exitCode = 1;
}
