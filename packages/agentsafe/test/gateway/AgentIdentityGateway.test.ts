import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LOCAL_AUTHORITY_API_KEY, LocalAuthority } from "@decionis/agent-safe-pipeline/testing";
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWTPayload } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { statedDelegators } from "../../src/identity/AgentIdentity.js";
import { Gateway, type GatewayDependencies } from "../../src/gateway/Gateway.js";
import type { ExposureLedger } from "../../src/exposure/ExposureLedger.js";
import { GatewayConfigError, LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
} from "../support/GatewayHarness.js";

/**
 * Which agent is asking, end to end (ADR 0017): two identity providers, an
 * agents file on disk, your own signed policy deciding, and a listener in
 * front, so a refusal here is one an agent would meet.
 */
const CORP = "https://login.corp.example";
const PLATFORM = "https://agents.platform.example/zone";
const AUDIENCE = "agentsafe-gateway";
const APPROVAL = "synthetic-local-approval";

interface Issuer {
  readonly key: CryptoKey;
  readonly file: string;
}

const directory = mkdtempSync(join(tmpdir(), "agent-identity-"));
const at = (name: string) => join(directory, name);
const agentsFile = at("agents.yaml");
const upstream = new UpstreamDouble();
const operator = policySigningKey(newPolicyKeyPem());
let corp: Issuer;
let platform: Issuer;

async function issuer(name: string): Promise<Issuer> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const file = at(`${name}.jwks.json`);
  // Both providers name their key the same: a key id says nothing across issuers.
  writeFileSync(file, JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "k1" }] }));
  return { key: privateKey, file };
}

async function token(
  key: CryptoKey,
  claims: JWTPayload,
  options: { iss?: string; aud?: string; expires?: string | number; issued?: number } = {},
): Promise<string> {
  const jwt = new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", kid: "k1" })
    .setIssuer(options.iss ?? CORP)
    .setAudience(options.aud ?? AUDIENCE)
    .setExpirationTime(options.expires ?? "5m");
  return await (
    options.issued === undefined ? jwt.setIssuedAt() : jwt.setIssuedAt(options.issued)
  ).sign(key);
}

interface AgentOverride {
  readonly status?: string;
  readonly actions?: readonly string[];
}
function writeAgents(overrides: Record<string, AgentOverride> = {}): void {
  const agent = (id: string, tokens: unknown) => ({
    id,
    owner: `${id}-team`,
    tokens,
    allowed_actions: overrides[id]?.actions ?? ["*"],
    status: overrides[id]?.status ?? "active",
  });
  writeFileSync(
    agentsFile,
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: [
        agent("billing", [{ issuer: CORP, subject: "app-billing" }]),
        agent("release", [{ issuer: PLATFORM, actor: "release-assistant" }]),
        agent("helper", [{ issuer: PLATFORM, subject: "app-helper" }]),
        agent("planner", [
          { issuer: PLATFORM, actor: "planner" },
          { issuer: PLATFORM, subject: "app-planner" },
        ]),
      ],
    }),
  );
}

const billing = () => token(corp.key, { sub: "app-billing" });
const release = () =>
  token(
    platform.key,
    { sub: "jordan@company.example", act: { sub: "release-assistant" } },
    { iss: PLATFORM },
  );

/** The release agent's token, its work handed to it by these agents, the nearest first. */
const through = (before: readonly unknown[], sub = "jordan@company.example") =>
  token(
    platform.key,
    {
      sub,
      act: {
        sub: "release-assistant",
        ...(before.reduceRight<object | undefined>(
          (act, name) => ({
            act: {
              ...(typeof name === "string" ? { sub: name } : (name as object)),
              ...act,
            },
          }),
          undefined,
        ) ?? {}),
      },
    },
    { iss: PLATFORM },
  );

describe("agent identity at the gateway", () => {
  const closers: (() => Promise<void>)[] = [];

  async function start(
    options: {
      required?: boolean;
      mode?: string;
      file?: Record<string, unknown>;
      env?: Record<string, string>;
      deps?: Partial<GatewayDependencies>;
    } = {},
  ): Promise<{ url: string; gateway: Gateway; io: CollectedIo }> {
    const io = collectedIo();
    const env = options.env ?? {};
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: {
          version: 2,
          authority: {
            kind: "policy",
            policyBundle: at("policy.jws"),
            trustJwks: at("policy.jwks.json"),
            mode: options.mode ?? "enforcement",
          },
          identity: {
            required: options.required ?? true,
            issuers: [
              { issuer: CORP, audience: AUDIENCE, jwksFile: corp.file },
              { issuer: PLATFORM, audience: AUDIENCE, jwksFile: platform.file },
            ],
            agents: agentsFile,
          },
          interception: {
            routes: [
              { path: "/payments", action: "payment.create", methods: ["POST"] },
              { path: "/notes", action: "notes.create", methods: ["POST"] },
            ],
          },
          ...options.file,
        },
      }),
      { env, io, version: "0.0.0-test", ...options.deps },
    );
    if (gateway.config.authority.ownPolicy) gateway.allowLocalApproval(APPROVAL);
    const server = new GatewayHttpServer(gateway);
    const { port } = await server.listen(0, "127.0.0.1");
    closers.push(async () => {
      await server.close(50);
      await gateway.close();
    });
    return { url: `${LOOPBACK_ORIGIN}:${String(port)}`, gateway, io };
  }

  async function send(
    url: string,
    init: { token?: string; amount?: number; path?: string; method?: string; key?: string } = {},
  ) {
    const before = upstream.seen.length;
    const method = init.method ?? "POST";
    const response = await fetch(`${url}${init.path ?? "/payments"}`, {
      method,
      headers: {
        "content-type": "application/json",
        ...(init.token === undefined ? {} : { "agentsafe-agent-token": init.token }),
        ...(init.key === undefined ? {} : { "idempotency-key": init.key }),
      },
      ...(method === "GET"
        ? {}
        : { body: JSON.stringify({ amount_minor: init.amount ?? 500, currency: "USD" }) }),
    });
    const text = await response.text();
    const body = (text === "" ? {} : JSON.parse(text)) as Record<string, unknown>;
    return {
      status: response.status,
      challenge: response.headers.get("www-authenticate"),
      codes: body["reason_codes"] as string[] | undefined,
      body,
      sent: upstream.seen.length - before,
    };
  }

  const approve = async (url: string, hold: unknown) => {
    const before = upstream.seen.length;
    const response = await fetch(`${url}/_agentsafe/v1/escalations/${String(hold)}/approve`, {
      method: "POST",
      headers: { authorization: `Bearer ${APPROVAL}` },
      body: JSON.stringify({ approver: "operator" }),
    });
    const body = (await response.json()) as Record<string, unknown>;
    return {
      status: response.status,
      codes: body["reason_codes"] as string[] | undefined,
      sent: upstream.seen.length - before,
    };
  };

  const reports = (io: CollectedIo, event: string) =>
    [...io.out, ...io.err]
      .filter((line) => line.includes(`"event":"${event}"`))
      .map((line) => JSON.parse(line) as Record<string, unknown>);

  beforeAll(async () => {
    corp = await issuer("corp");
    platform = await issuer("platform");
    const signed = signPolicy({
      policy: readPolicyFile(starterPolicy()),
      key: operator,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    });
    writeFileSync(at("policy.jws"), `${signed.token}\n`);
    writeFileSync(at("policy.jwks.json"), JSON.stringify(policyJwks(operator)));
    await upstream.start();
  });
  beforeEach(() => writeAgents());
  afterAll(async () => {
    for (const close of closers) await close();
    await upstream.stop();
    rmSync(directory, { recursive: true, force: true });
  });

  it("admits an agent from each of two issuers, and names it in the intent and the report", async () => {
    const { url, io } = await start();
    expect(await send(url, { token: await billing() })).toMatchObject({ status: 201, sent: 1 });
    expect(await send(url, { token: await release() })).toMatchObject({ status: 201, sent: 1 });
    expect(reports(io, "INTERCEPTED").map((line) => line["agent"])).toEqual(["billing", "release"]);
  });

  /** A gateway asking a local double of the hosted authority, which allows everything. */
  async function hosted(
    options: {
      required?: boolean;
      mode?: string;
      down?: boolean;
      file?: Record<string, unknown>;
      deps?: Partial<GatewayDependencies>;
    } = {},
  ) {
    const authority = new LocalAuthority({ policy: () => "ALLOW" });
    await authority.start();
    closers.push(async () => await authority.stop());
    return await start({
      ...options,
      env: {
        DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
        DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000009",
        DECIONIS_API_URL: options.down === true ? "http://127.0.0.1:9" : authority.baseUrl,
        DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      },
      file: {
        authority: {
          kind: "decionis",
          mode: options.mode ?? "enforcement",
          ...(options.down === true ? { failurePolicy: "failOpen" } : {}),
        },
        ...options.file,
      },
    });
  }

  it("never sends the token on, on any path, nor writes it in a report", async () => {
    const paths = {
      enforcement: await start(),
      shadow: await start({ mode: "shadow" }),
      "fail-open": await hosted({ down: true }),
    };
    for (const [name, { url, io }] of Object.entries(paths)) {
      for (const method of ["GET", "HEAD", "OPTIONS", "POST", "DELETE"]) {
        const presented = await billing();
        const before = upstream.seen.length;
        const response = await fetch(`${url}/payments`, {
          method,
          headers: { "content-type": "application/json", "agentsafe-agent-token": presented },
          ...(method === "POST" || method === "DELETE"
            ? { body: JSON.stringify({ amount_minor: 500, currency: "USD" }) }
            : {}),
        });
        await response.arrayBuffer();
        const sent = upstream.seen.slice(before);
        expect(sent.length, `${name} ${method}`).toBeLessThanOrEqual(1);
        expect(JSON.stringify(sent), `${name} ${method}`).not.toContain(presented);
        expect([...io.out, ...io.err].join("\n"), `${name} ${method}`).not.toContain(presented);
        if (method !== "DELETE") expect(sent, `${name} ${method}`).toHaveLength(1);
      }
    }
  });

  it("refuses writes and reads with no token, before policy, in shadow as well", async () => {
    for (const mode of ["enforcement", "shadow"]) {
      const { url } = await start({ mode });
      for (const method of ["POST", "GET"]) {
        expect(await send(url, { method })).toMatchObject({
          status: 401,
          challenge: "AgentSafe-Agent-Token",
          codes: ["AGENT_TOKEN_REQUIRED"],
          body: { state: "REFUSED", verdict: null },
          sent: 0,
        });
      }
      expect(await send(url, { method: "GET", token: await billing() })).toMatchObject({ sent: 1 });
    }
  });

  it("refuses a token that does not stand", async () => {
    const { url } = await start();
    const now = Math.floor(Date.now() / 1_000);
    const sub = "app-billing";
    const bad = {
      garbage: "not-a-token",
      "another issuer's key": await token(platform.key, { sub }),
      "an issuer not configured": await token(corp.key, { sub }, { iss: "https://evil.example" }),
      "another audience": await token(corp.key, { sub }, { aud: "elsewhere" }),
      expired: await token(corp.key, { sub }, { issued: now - 600, expires: now - 1 }),
      "too old": await token(corp.key, { sub }, { issued: now - 7_200, expires: now + 600 }),
      "no subject": await token(corp.key, {}),
      "an act that names no one": await token(corp.key, { sub, act: {} }),
      "an act that is a string": await token(corp.key, { sub, act: "billing" }),
    };
    for (const [why, presented] of Object.entries(bad)) {
      expect(await send(url, { token: presented }), why).toMatchObject({
        status: 401,
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
    }
  });

  it("refuses an unsigned token", async () => {
    const { url } = await start();
    const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const now = Math.floor(Date.now() / 1_000);
    const claims = { iss: CORP, aud: AUDIENCE, sub: "app-billing", iat: now, exp: now + 300 };
    const unsigned = `${part({ alg: "none" })}.${part(claims)}.`;
    expect(await send(url, { token: unsigned })).toMatchObject({ status: 401, sent: 0 });
  });

  it("keeps an agent's own token and a delegated one apart", async () => {
    const { url } = await start();
    const unknown = { status: 403, codes: ["AGENT_UNKNOWN"], sent: 0 };
    // A person whose name is an agent's, acting through some other app.
    const person = await token(corp.key, { sub: "app-billing", act: { sub: "some-app" } });
    expect(await send(url, { token: person })).toMatchObject(unknown);
    // The delegated agent's name in a token that delegates nothing.
    const plain = await token(platform.key, { sub: "release-assistant" }, { iss: PLATFORM });
    expect(await send(url, { token: plain })).toMatchObject(unknown);
    // The right subject, from the other issuer.
    const crossed = await token(platform.key, { sub: "app-billing" }, { iss: PLATFORM });
    expect(await send(url, { token: crossed })).toMatchObject(unknown);
    // Named only as an earlier actor in the chain: not the one acting now.
    const nested = await token(
      platform.key,
      { sub: "jordan", act: { sub: "other", act: { sub: "release-assistant" } } },
      { iss: PLATFORM },
    );
    expect(await send(url, { token: nested })).toMatchObject(unknown);
  });

  it("refuses an action outside the agent's list, and allows its prefix", async () => {
    writeAgents({ billing: { actions: ["payment.*"] } });
    const { url, io } = await start();
    expect(await send(url, { token: await billing() })).toMatchObject({ status: 201 });
    expect(await send(url, { token: await billing(), path: "/notes" })).toMatchObject({
      status: 403,
      codes: ["AGENT_ACTION_FORBIDDEN"],
      sent: 0,
    });
    expect(reports(io, "AGENT_REFUSED").at(-1)).toMatchObject({
      agent: "billing",
      reason_codes: ["AGENT_ACTION_FORBIDDEN"],
    });
  });

  it("refuses a suspended agent on its next request, whatever its token says", async () => {
    const { url } = await start();
    const presented = await billing();
    expect(await send(url, { token: presented })).toMatchObject({ status: 201 });
    writeAgents({ billing: { status: "suspended" } });
    for (const method of ["POST", "GET"]) {
      expect(await send(url, { token: presented, method })).toMatchObject({
        status: 403,
        codes: ["AGENT_SUSPENDED"],
        sent: 0,
      });
    }
    expect(await send(url, { token: await release() })).toMatchObject({ status: 201 });
    writeAgents();
    expect(await send(url, { token: presented })).toMatchObject({ status: 201 });
  });

  it("does not run a held request once its agent is suspended or loses the action", async () => {
    const { url } = await start();
    const hold = async () => {
      const held = await send(url, { token: await billing(), amount: 50_000 });
      expect(held).toMatchObject({ status: 202, sent: 0 });
      return held.body["hold_id"];
    };
    const suspended = await hold();
    writeAgents({ billing: { status: "suspended" } });
    expect(await approve(url, suspended)).toMatchObject({
      status: 403,
      codes: ["AGENT_SUSPENDED"],
      sent: 0,
    });
    writeAgents();
    // The hold was spent by the answer: reinstating the agent does not bring it back.
    expect(await approve(url, suspended)).toMatchObject({ status: 409, sent: 0 });
    const narrowed = await hold();
    writeAgents({ billing: { actions: ["notes.*"] } });
    expect(await approve(url, narrowed)).toMatchObject({
      codes: ["AGENT_ACTION_FORBIDDEN"],
      sent: 0,
    });
    writeAgents();
    expect(await approve(url, await hold())).toMatchObject({ status: 201, sent: 1 });
  });

  it("refuses every agent while the file cannot be used, rather than trust an older copy", async () => {
    const { url } = await start();
    const presented = await billing();
    expect(await send(url, { token: presented })).toMatchObject({ status: 201 });
    for (const text of ["", "agents: [", JSON.stringify({ version: "agent-safe.agents/2" })]) {
      writeFileSync(agentsFile, text);
      expect(await send(url, { token: presented })).toMatchObject({
        status: 503,
        codes: ["AGENTS_FILE_UNAVAILABLE"],
        sent: 0,
      });
    }
    rmSync(agentsFile);
    expect(await send(url, { token: presented })).toMatchObject({ status: 503, sent: 0 });
  });

  it("does not require a token when told not to, and still refuses a bad one", async () => {
    const { url, gateway, io } = await start({ required: false });
    expect(await send(url)).toMatchObject({ status: 201, sent: 1 });
    expect(reports(io, "INTERCEPTED").at(-1)?.["agent"]).toBeUndefined();
    expect(gateway.metricsText()).toContain(
      'agentsafe_requests_total{kind="agent_unidentified"} 1',
    );
    expect(await send(url, { token: "bad" })).toMatchObject({ status: 401, sent: 0 });
    writeAgents({ billing: { status: "suspended" } });
    expect(await send(url, { token: await billing() })).toMatchObject({ status: 403, sent: 0 });
  });

  it("does not take a claimed principal for the agent, nor a second token", async () => {
    const { url, io } = await start({
      file: {
        interception: {
          principalHeader: "x-agent",
          routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
        },
      },
    });
    const presented = await billing();
    const headers = (value: string) => ({
      "content-type": "application/json",
      "x-agent": "release",
      "agentsafe-agent-token": value,
    });
    const body = JSON.stringify({ amount_minor: 500, currency: "USD" });
    const one = await fetch(`${url}/payments`, {
      method: "POST",
      headers: headers(presented),
      body,
    });
    expect(one.status).toBe(201);
    expect(reports(io, "INTERCEPTED").at(-1)).toMatchObject({ agent: "billing" });
    const two = await fetch(`${url}/payments`, {
      method: "POST",
      headers: headers(`${presented}, ${await release()}`),
      body,
    });
    expect(two.status).toBe(401);
  });

  it("keeps a held request's token out of the hold on disk", async () => {
    const holds = at("holds");
    mkdirSync(holds);
    writeFileSync(at("hold.key"), Buffer.alloc(32, 7).toString("hex"));
    const { gateway } = await start({ file: { holds: { dir: holds, keyFile: at("hold.key") } } });
    const presented = await billing();
    const answer = await gateway.govern(
      {
        method: "POST",
        path: "/payments",
        search: "",
        headers: { "content-type": "application/json", "agentsafe-agent-token": presented },
        body: Buffer.from(JSON.stringify({ amount_minor: 50_000, currency: "USD" })),
        remoteAddress: null,
        encrypted: false,
      },
      "payment.create",
    );
    expect(answer.status).toBe(202);
    const files = readdirSync(holds).filter((name) => name.endsWith(".hold"));
    expect(files).toHaveLength(1);
    expect(readFileSync(join(holds, files[0] ?? ""), "utf8")).not.toContain(presented);
    // Sealed, so read back as the gateway does: the header is not in the held request at all.
    const kept = (
      gateway as unknown as {
        services: { holds: { store: { get(id: string): { request: { headers: object } } } } };
      }
    ).services.holds.store.get(
      String((JSON.parse(answer.body.toString()) as { intent_id: string }).intent_id),
    );
    expect(Object.keys(kept.request.headers)).not.toContain("agentsafe-agent-token");
  });

  it("ends a delegated agent's hold when its delegation ends, and not an agent's own", async () => {
    const { url } = await start();
    const soon = Math.floor(Date.now() / 1_000) + 60;
    const delegated = await token(
      platform.key,
      { sub: "jordan", act: { sub: "release-assistant" } },
      { iss: PLATFORM, expires: soon },
    );
    const own = await token(corp.key, { sub: "app-billing" }, { expires: soon });
    const until = async (presented: string) =>
      Date.parse(
        String((await send(url, { token: presented, amount: 50_000 })).body["expires_at"]),
      ) / 1_000;
    expect(await until(delegated)).toBe(soon);
    expect(await until(own)).toBeGreaterThan(soon + 10);
  });

  it("keeps each agent's idempotency keys its own", async () => {
    const { url, gateway } = await start();
    const inside = (
      gateway as unknown as {
        services: {
          retries: {
            attemptKey(key: string, caller: string | null): string;
            attempts: { record(key: string, attempt: unknown): boolean };
          };
        };
      }
    ).services.retries;
    const billings = inside.attemptKey("order-1", JSON.stringify(["billing", CORP, null]));
    inside.attempts.record(billings, {
      requestDigest: "another request",
      intentId: "i",
      decisionId: null,
      dossierId: null,
      recordedAt: new Date().toISOString(),
      expiresAt: Date.now() + 60_000,
    });
    expect(await send(url, { token: await billing(), key: "order-1" })).toMatchObject({
      status: 409,
      codes: ["IDEMPOTENCY_KEY_REUSED"],
    });
    expect(await send(url, { token: await release(), key: "order-1" })).toMatchObject({
      status: 201,
    });
  });

  it("lets a policy decide on the agent, its owner and the person it acts for", async () => {
    const rule = (id: string, when: string, priority: number) =>
      `  - rule_id: ${id}\n    name: "${id}"\n    when: ${when}\n    then: { action: AUTO_REJECT }\n    priority: ${String(priority)}\n`;
    const policy = starterPolicy().replace(
      /^rules:\n/m,
      `rules:\n${rule("other-agent", '{ all: [{ field: context.agent_safe.action.type, operator: EQ, value: notes.create }, { field: context.agent.id, operator: NOT_IN, values: ["billing"] }] }', 990)}${rule("not-jordan", '{ field: context.agent.on_behalf_of, operator: EQ, value: "sam@company.example" }', 980)}${rule("owner", '{ field: context.agent.owner, operator: EQ, value: "helper-team" }', 970)}`,
    );
    const signed = signPolicy({
      policy: readPolicyFile(policy),
      key: operator,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    });
    writeFileSync(at("agents.policy.jws"), `${signed.token}\n`);
    const { url } = await start({
      file: {
        authority: {
          kind: "policy",
          policyBundle: at("agents.policy.jws"),
          trustJwks: at("policy.jwks.json"),
          mode: "enforcement",
        },
      },
    });
    const block = { status: 403, body: { state: "BLOCK" }, sent: 0 };
    expect(await send(url, { token: await billing(), path: "/notes" })).toMatchObject({
      status: 201,
    });
    expect(await send(url, { token: await release(), path: "/notes" })).toMatchObject(block);
    expect(await send(url, { token: await release() })).toMatchObject({ status: 201 });
    const sam = await token(
      platform.key,
      { sub: "sam@company.example", act: { sub: "release-assistant" } },
      { iss: PLATFORM },
    );
    expect(await send(url, { token: sam })).toMatchObject(block);
    const helper = await token(platform.key, { sub: "app-helper" }, { iss: PLATFORM });
    expect(await send(url, { token: helper })).toMatchObject(block);
  });

  describe("when one agent hands its work to another", () => {
    const person = ["planner"];

    it("gives the next agent no more than the one before it may do, in enforcement and in shadow", async () => {
      for (const mode of ["enforcement", "shadow"]) {
        const { url } = await start({ mode });
        // Begun for a person, and begun by the planner as itself.
        for (const handed of [await through(person), await through([], "app-planner")]) {
          writeAgents();
          expect(await send(url, { token: handed })).toMatchObject({ status: 201, sent: 1 });
          writeAgents({ planner: { actions: ["notes.*"] } });
          expect(await send(url, { token: handed })).toMatchObject({
            status: 403,
            codes: ["AGENT_DELEGATOR_ACTION_FORBIDDEN"],
            sent: 0,
          });
          expect(await send(url, { token: handed, path: "/notes" })).toMatchObject({ sent: 1 });
          // Nor does handing it on give the planner's own limits away.
          writeAgents({ release: { actions: ["notes.*"] } });
          expect(await send(url, { token: handed })).toMatchObject({
            codes: ["AGENT_ACTION_FORBIDDEN"],
            sent: 0,
          });
        }
      }
      writeAgents();
    });

    it("knows the agent a chain began with by either of its names in the file", async () => {
      const { url } = await start();
      // `planner` is listed as an actor alone under this name.
      const handed = await through([], "planner");
      expect(await send(url, { token: handed })).toMatchObject({ status: 201 });
      writeAgents({ planner: { status: "suspended" } });
      expect(await send(url, { token: handed })).toMatchObject({
        codes: ["AGENT_DELEGATOR_SUSPENDED"],
        sent: 0,
      });
      // One name that two agents have says nothing about which of them it was.
      const both = JSON.parse(readFileSync(agentsFile, "utf8")) as {
        agents: { id: string; status: string; tokens: unknown[] }[];
      };
      for (const entry of both.agents) entry.status = "active";
      both.agents
        .find(({ id }) => id === "helper")
        ?.tokens.push({
          issuer: PLATFORM,
          subject: "planner",
        });
      writeFileSync(agentsFile, JSON.stringify(both));
      expect(await send(url, { token: handed })).toMatchObject({
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
      writeAgents();
    });

    it("reads the start of a chain by sub, where an issuer names its agents in another claim", async () => {
      writeFileSync(
        agentsFile,
        JSON.stringify({
          version: "agent-safe.agents/1",
          agents: [
            { id: "worker", tokens: [{ issuer: CORP, actor: "worker" }], status: "active" },
            {
              id: "planner",
              tokens: [
                { issuer: CORP, subject: "planner-client" },
                { issuer: CORP, actor: "planner-sub" },
              ],
              status: "suspended",
            },
          ].map((agent) => ({ ...agent, owner: "o", allowed_actions: ["*"] })),
        }),
      );
      const { url } = await start({
        file: {
          identity: {
            required: true,
            agents: agentsFile,
            issuers: [
              {
                issuer: CORP,
                audience: AUDIENCE,
                jwksFile: corp.file,
                agentClaim: "azp",
                agentToken: { claim: "idtyp", value: "app" },
              },
            ],
          },
        },
      });
      const from = async (sub: string) =>
        await send(url, { token: await token(corp.key, { sub, act: { sub: "worker" } }) });
      expect(await from("planner-sub")).toMatchObject({
        codes: ["AGENT_DELEGATOR_SUSPENDED"],
        sent: 0,
      });
      // A client id is not a `sub` here: whoever has it as one is not that agent.
      expect(await from("planner-client")).toMatchObject({ status: 201 });
      writeAgents();
    });

    it("does not send a hold for a person the file has since come to know as an agent", async () => {
      const { url } = await start();
      const handed = await through([], "late-planner");
      const held = await send(url, { token: handed, amount: 50_000 });
      expect(held.status).toBe(202);
      const file = JSON.parse(readFileSync(agentsFile, "utf8")) as {
        agents: { id: string; tokens: unknown[] }[];
      };
      file.agents
        .find(({ id }) => id === "planner")
        ?.tokens.push({
          issuer: PLATFORM,
          actor: "late-planner",
        });
      writeFileSync(agentsFile, JSON.stringify(file));
      expect(await approve(url, held.body["hold_id"])).toMatchObject({
        codes: ["AGENT_DELEGATOR_UNKNOWN"],
        sent: 0,
      });
      writeAgents();
    });

    it("does not send a delegated hold made before the chain was stated", () => {
      const agent = { id: "release", credential: "c" };
      expect(statedDelegators({ ...agent, on_behalf_of: "jordan" })).toEqual([
        { id: "", owner: "", credential: "" },
      ]);
      expect(statedDelegators({ ...agent, delegators: "planner", chain: [] })).toEqual([
        { id: "", owner: "", credential: "" },
      ]);
      // An agent's own work, and a delegation that says no agent was before this one.
      expect(statedDelegators(agent)).toEqual([]);
      expect(statedDelegators({ ...agent, on_behalf_of: "jordan", chain: ["release"] })).toEqual(
        [],
      );
    });

    it("refuses work that came through a suspended agent, reads included", async () => {
      const { url, io } = await start();
      writeAgents({ planner: { status: "suspended" } });
      for (const method of ["POST", "GET"]) {
        for (const handed of [
          await through(person),
          await through(["helper-actor", "planner"]),
          await through([], "app-planner"),
        ]) {
          const answer = await send(url, { token: handed, method });
          expect(answer).toMatchObject({ status: 403, sent: 0 });
        }
      }
      expect(reports(io, "AGENT_REFUSED")).toContainEqual(
        expect.objectContaining({ agent: "planner", reason_codes: ["AGENT_DELEGATOR_SUSPENDED"] }),
      );
      writeAgents();
    });

    it("refuses a chain with an agent it does not know, or that it cannot read whole", async () => {
      const { url } = await start();
      for (const [before, code, sub] of [
        [["nobody"], "AGENT_DELEGATOR_UNKNOWN"],
        [["planner", "nobody"], "AGENT_DELEGATOR_UNKNOWN"],
        // `app-helper` names an agent by its own token, and is no actor.
        [["app-helper"], "AGENT_DELEGATOR_UNKNOWN"],
        [["planner", "planner", "planner", "planner"], "AGENT_TOKEN_INVALID"],
        // Four actors, and the agent the chain began with makes five.
        [["planner", "planner", "planner"], "AGENT_TOKEN_INVALID", "app-planner"],
        [[{ sub: "" }], "AGENT_TOKEN_INVALID"],
        [[{ sub: ["planner"] }], "AGENT_TOKEN_INVALID"],
        [[{}], "AGENT_TOKEN_INVALID"],
        [[{ sub: "planner", iss: CORP }], "AGENT_TOKEN_INVALID"],
        [[{ sub: "planner", act: null }], "AGENT_TOKEN_INVALID"],
      ] as const) {
        const handed = await through(before, sub);
        expect(await send(url, { token: handed }), JSON.stringify(before)).toMatchObject({
          codes: [code],
          sent: 0,
        });
      }
      const named = await through([{ sub: "planner", iss: PLATFORM }]);
      expect(await send(url, { token: named })).toMatchObject({ status: 201 });
      const four = await through(["planner", "planner", "planner"]);
      expect(await send(url, { token: four })).toMatchObject({ status: 201 });
    });

    it("does not send what is held once an agent it came through is suspended or loses the action", async () => {
      const { url } = await start();
      for (const change of [
        { status: "suspended" },
        { actions: ["notes.*"] },
      ] satisfies AgentOverride[]) {
        for (const handed of [await through(person), await through([], "app-planner")]) {
          writeAgents();
          const held = await send(url, { token: handed, amount: 50_000 });
          expect(held.status).toBe(202);
          writeAgents({ planner: change });
          expect(await approve(url, held.body["hold_id"])).toMatchObject({ sent: 0 });
        }
      }
      writeAgents();
      const held = await send(url, { token: await through(person), amount: 50_000 });
      expect(await approve(url, held.body["hold_id"])).toMatchObject({ status: 201, sent: 1 });
    });

    it("keeps a hold to the chain it was made through", async () => {
      const { url } = await start();
      const held = await send(url, { token: await through(person), amount: 50_000 });
      for (const [presented, status] of [
        [await release(), 404],
        [await through(["planner", "planner"]), 404],
        [await through([], "app-planner"), 404],
        [await through(person), 200],
      ] as const) {
        const response = await fetch(
          `${url}/_agentsafe/v1/escalations/${String(held.body["hold_id"])}`,
          {
            headers: {
              "agentsafe-resume-token": String(held.body["resume_token"]),
              "agentsafe-agent-token": presented,
            },
          },
        );
        await response.arrayBuffer();
        expect(response.status).toBe(status);
      }
    });

    it("lets a policy decide on the chain and how long it is", async () => {
      const rule = (id: string, when: string, priority: number) =>
        `  - rule_id: ${id}\n    name: "${id}"\n    when: ${when}\n    then: { action: AUTO_REJECT }\n    priority: ${String(priority)}\n`;
      const signed = signPolicy({
        policy: readPolicyFile(
          starterPolicy().replace(
            /^rules:\n/m,
            `rules:\n${rule("no-planner-notes", '{ all: [{ field: context.agent_safe.action.type, operator: EQ, value: notes.create }, { field: context.agent.chain, operator: CONTAINS, value: "planner" }] }', 990)}${rule("short", "{ field: context.agent.depth, operator: GT, value: 2 }", 980)}${rule("no-person", '{ all: [{ field: context.agent.depth, operator: EQ, value: 2 }, { field: context.agent.on_behalf_of, operator: EQ, value: "app-planner" }] }', 970)}`,
          ),
        ),
        key: operator,
        orgId: LOCAL_TENANT_ID,
        issuedAt: Date.now() / 1_000 - 60,
        days: 1,
      });
      writeFileSync(at("chain.policy.jws"), `${signed.token}\n`);
      const { url } = await start({
        file: {
          authority: {
            kind: "policy",
            policyBundle: at("chain.policy.jws"),
            trustJwks: at("policy.jwks.json"),
            mode: "enforcement",
          },
        },
      });
      const block = { status: 403, body: { state: "BLOCK" }, sent: 0 };
      expect(await send(url, { token: await release(), path: "/notes" })).toMatchObject({
        sent: 1,
      });
      expect(await send(url, { token: await through(person), path: "/notes" })).toMatchObject(
        block,
      );
      expect(await send(url, { token: await through(person) })).toMatchObject({ sent: 1 });
      expect(await send(url, { token: await through(["planner", "planner"]) })).toMatchObject(
        block,
      );
      // An agent that began the chain is not stated as a person.
      expect(await send(url, { token: await through([], "app-planner") })).toMatchObject({
        sent: 1,
      });
    });
  });

  it("answers a hold's status and resume to the agent it is for, and to no other", async () => {
    const { url } = await start();
    const held = await send(url, { token: await billing(), amount: 50_000 });
    const hold = String(held.body["hold_id"]);
    const ask = async (presented: string | null, resume = false) => {
      const response = await fetch(
        `${url}/_agentsafe/v1/escalations/${hold}${resume ? "/resume" : ""}`,
        {
          method: resume ? "POST" : "GET",
          headers: {
            "agentsafe-resume-token": String(held.body["resume_token"]),
            ...(presented === null ? {} : { "agentsafe-agent-token": presented }),
          },
        },
      );
      return { status: response.status, text: await response.text() };
    };
    for (const resume of [false, true]) {
      expect((await ask(null, resume)).status).toBe(401);
      const other = await ask(await release(), resume);
      expect(other.status).toBe(404);
      expect(other.text).toContain("ESCALATION_NOT_HELD");
      expect((await ask(await billing(), resume)).status).toBe(resume ? 202 : 200);
      writeAgents({ billing: { status: "suspended" } });
      expect((await ask(await billing(), resume)).status).toBe(403);
      writeAgents();
    }
    expect(await approve(url, hold)).toMatchObject({ status: 201, sent: 1 });
    // Answered: still only the agent whose hold it was is told so.
    expect((await ask(await release(), true)).status).toBe(404);
    expect((await ask(await billing(), true)).status).toBe(409);
  });

  it("keeps one person's hold from another the same agent acts for", async () => {
    const { url } = await start();
    const held = await send(url, { token: await release(), amount: 50_000 });
    const sam = await token(
      platform.key,
      { sub: "sam@company.example", act: { sub: "release-assistant" } },
      { iss: PLATFORM },
    );
    for (const [presented, status] of [
      [sam, 404],
      [await release(), 200],
    ] as const) {
      const response = await fetch(
        `${url}/_agentsafe/v1/escalations/${String(held.body["hold_id"])}`,
        {
          headers: {
            "agentsafe-resume-token": String(held.body["resume_token"]),
            "agentsafe-agent-token": presented,
          },
        },
      );
      await response.arrayBuffer();
      expect(response.status).toBe(status);
    }
  });

  it("does not run what a credential started once it is taken out of the file", async () => {
    const { url } = await start();
    const held = await send(url, { token: await billing(), amount: 50_000 });
    writeFileSync(
      agentsFile,
      readFileSync(agentsFile, "utf8").replace("app-billing", "app-billing-rotated"),
    );
    expect(await approve(url, held.body["hold_id"])).toMatchObject({
      status: 403,
      codes: ["AGENT_UNKNOWN"],
      sent: 0,
    });
  });

  it("bounds the lines a flood without a token can write, and counts the rest", async () => {
    const { url, gateway, io } = await start();
    await Promise.all(Array.from({ length: 60 }, async () => await send(url)));
    expect(reports(io, "INTERCEPTED").length).toBeLessThanOrEqual(10);
    expect(reports(io, "AUTH_FAILED").length).toBeLessThanOrEqual(10);
    expect(gateway.metricsText()).toContain('agentsafe_requests_total{kind="agent_refused"} 60');
  });

  it("names a suspended agent that keeps trying, even during a flood without tokens", async () => {
    const { url, gateway, io } = await start();
    await Promise.all(Array.from({ length: 30 }, async () => await send(url)));
    writeAgents({ billing: { status: "suspended" } });
    const presented = await billing();
    for (let index = 0; index < 15; index += 1) await send(url, { token: presented });
    const named = reports(io, "AGENT_REFUSED");
    expect(named).toHaveLength(10);
    expect(named[0]).toMatchObject({ agent: "billing", reason_codes: ["AGENT_SUSPENDED"] });
    expect(reports(io, "INTERCEPTED").at(-1)).toMatchObject({
      agent: "billing",
      reason_codes: ["AGENT_SUSPENDED"],
    });
    await gateway.close();
    expect(reports(io, "AGENT_REFUSED_SUPPRESSED")).toMatchObject([{ agent: "billing", count: 5 }]);
  });

  it("says at start that leaving a token out is allowed, when it is", async () => {
    const note = (io: CollectedIo) => [...io.out, ...io.err].join("\n");
    const optional = await start({ required: false });
    optional.gateway.started("http://127.0.0.1:1");
    expect(note(optional.io)).toContain("AGENT_IDENTITY_OPTIONAL");
    const required = await start();
    required.gateway.started("http://127.0.0.1:1");
    expect(note(required.io)).not.toContain("AGENT_IDENTITY_OPTIONAL");
  });

  describe("under a payment limit", () => {
    const limit = {
      key: "agent-daily",
      kind: "amount",
      subject: "agent",
      actionTypes: ["PAYMENT_RELEASE"],
      caps: [{ currency: "USD", maxAmount: 1_000_000 }],
    };
    async function limited(actorTypes?: readonly string[]) {
      const seen = {
        reserved: [] as unknown[],
        ended: [] as string[],
        during: () => undefined,
        replayed: false,
      };
      const ledger = {
        limits: async () =>
          await Promise.resolve([
            { ...limit, ...(actorTypes === undefined ? {} : { actorTypes }) },
          ]),
        reserve: async (_key: string, reservation: { subject: unknown }) => {
          seen.reserved.push(reservation.subject);
          seen.during();
          return await Promise.resolve({
            decision: "PROCEED",
            reasonCode: "OK",
            reservationId: "r1",
            replayed: seen.replayed,
            used: null,
            cap: null,
          });
        },
        settle: async () => {
          seen.ended.push("settle");
          await Promise.resolve();
        },
        release: async () => {
          seen.ended.push("release");
          await Promise.resolve();
        },
      };
      const { url } = await hosted({
        required: false,
        deps: { exposureLedger: ledger as unknown as ExposureLedger },
        file: {
          interception: {
            routes: [
              {
                path: "/payments",
                action: "payment.release",
                methods: ["POST"],
                exposure: {
                  amount: "/body/amount_minor",
                  currency: "/body/currency",
                  subjects: { agent: "/headers/x-agent-id" },
                },
              },
            ],
          },
        },
      });
      const pay = async (presented: string | null, claimed: string) => {
        const before = upstream.seen.length;
        const response = await fetch(`${url}/payments`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-agent-id": claimed,
            ...(presented === null ? {} : { "agentsafe-agent-token": presented }),
          },
          body: JSON.stringify({ amount_minor: 500, currency: "USD" }),
        });
        return { status: response.status, sent: upstream.seen.length - before };
      };
      return { seen, pay };
    }

    it("counts a payment against the verified agent, whatever the request claims", async () => {
      const { seen, pay } = await limited();
      expect(await pay(await billing(), "billing")).toMatchObject({ status: 201 });
      expect(await pay(await release(), "billing")).toMatchObject({ status: 201 });
      expect(seen.reserved).toHaveLength(2);
      expect(seen.reserved[0]).not.toEqual(seen.reserved[1]);
    });

    it("applies a limit on either actor type with a token or without one", async () => {
      for (const type of ["GATEWAY", "AI_AGENT"]) {
        const { seen, pay } = await limited([type]);
        await pay(await billing(), "billing");
        await pay(null, "billing");
        expect(seen.reserved, type).toHaveLength(2);
      }
    });

    it("ignores the agent a request without a token claims to be", async () => {
      const { seen, pay } = await limited();
      await pay(null, "billing");
      await pay(null, "release");
      expect(seen.reserved[0]).toEqual(seen.reserved[1]);
      await pay(await billing(), "x");
      expect(seen.reserved[2]).not.toEqual(seen.reserved[0]);
    });

    it("keeps an earlier attempt's reservation when its retry is refused for its agent", async () => {
      const { seen, pay } = await limited();
      seen.replayed = true;
      seen.during = () => {
        writeAgents({ billing: { status: "suspended" } });
        return undefined;
      };
      expect(await pay(await billing(), "billing")).toEqual({ status: 403, sent: 0 });
      expect(seen.reserved).toHaveLength(1);
      expect(seen.ended).toEqual([]);
    });

    it("does not send for an agent suspended while the ledger was being asked", async () => {
      const { seen, pay } = await limited();
      seen.during = () => {
        writeAgents({ billing: { status: "suspended" } });
        return undefined;
      };
      expect(await pay(await billing(), "billing")).toEqual({ status: 403, sent: 0 });
      expect(seen.ended).toEqual(["release"]);
    });
  });

  describe("starting", () => {
    const refusal = async (identity: unknown, extra: Record<string, unknown> = {}) => {
      try {
        await start({ file: { identity, ...extra } });
      } catch (error) {
        return error instanceof GatewayConfigError
          ? `${error.code} ${error.setting}`
          : (error as Error).message;
      }
      return "STARTED";
    };
    const good = () => ({ issuer: CORP, audience: AUDIENCE, jwksFile: corp.file });

    it("refuses an identity it could not check", async () => {
      expect(await refusal({ required: true })).toBe("CONFIG_MISSING identity.issuers");
      expect(await refusal({ required: true, issuers: [good()] })).toBe(
        "CONFIG_MISSING identity.agents",
      );
      expect(await refusal({ required: false, agents: agentsFile })).toBe(
        "CONFIG_MISSING identity.issuers",
      );
      const agents = agentsFile;
      expect(await refusal({ required: true, agents, issuers: [good(), good()] })).toBe(
        "CONFIG_INVALID identity.issuers[1].issuer",
      );
      expect(
        await refusal({ required: true, agents, issuers: [{ issuer: CORP, audience: AUDIENCE }] }),
      ).toBe("CONFIG_MISSING identity.issuers[0].jwksFile");
      expect(
        await refusal({ required: true, agents, issuers: [{ ...good(), agentClaim: "act" }] }),
      ).toBe("CONFIG_INVALID identity.issuers[0].agentClaim");
      expect(
        await refusal({ required: true, agents, issuers: [{ ...good(), agentClaim: "azp" }] }),
      ).toBe("CONFIG_MISSING identity.issuers[0].agentToken");
      for (const claim of ["iss", "aud", "sub", "azp"]) {
        const issuers = [{ ...good(), agentClaim: "azp", agentToken: { claim, value: "x" } }];
        expect(await refusal({ required: true, agents, issuers }), claim).toBe(
          "CONFIG_INVALID identity.issuers[0].agentToken",
        );
      }
      expect(
        await refusal({
          required: true,
          agents,
          issuers: [{ ...good(), jwksFile: "/nowhere.json" }],
        }),
      ).toBe("JWKS_UNAVAILABLE: identity.issuers[0].jwksFile");
    });

    it("refuses an agents file that is missing, or names an issuer it was not given", async () => {
      expect(await refusal({ required: true, agents: agentsFile, issuers: [good()] })).toBe(
        "AGENTS_FILE_INVALID: release names an issuer not in identity.issuers",
      );
      rmSync(agentsFile);
      expect(await refusal({ required: true, agents: agentsFile, issuers: [good()] })).toBe(
        "AGENTS_FILE_UNAVAILABLE: identity.agents",
      );
    });
  });

  it("reads the agent from the claim an issuer uses, when it is not sub", async () => {
    writeFileSync(
      agentsFile,
      JSON.stringify({
        version: "agent-safe.agents/1",
        agents: [
          {
            id: "billing",
            owner: "finance",
            tokens: [{ issuer: CORP, subject: "client-1" }],
            allowed_actions: ["*"],
            status: "active",
          },
        ],
      }),
    );
    const { url } = await start({
      file: {
        identity: {
          required: true,
          agents: agentsFile,
          issuers: [
            {
              issuer: CORP,
              audience: AUDIENCE,
              jwksFile: corp.file,
              agentClaim: "azp",
              agentToken: { claim: "idtyp", value: "app" },
            },
          ],
        },
      },
    });
    const named = await token(corp.key, { sub: "opaque", azp: "client-1", idtyp: "app" });
    expect(await send(url, { token: named })).toMatchObject({ status: 201 });
    // A person's token names the same application, and is not the agent's own.
    for (const idtyp of [undefined, "user"]) {
      const person = await token(corp.key, { sub: "jordan", azp: "client-1", idtyp });
      expect(await send(url, { token: person })).toMatchObject({
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
    }
    const other = await token(corp.key, { sub: "client-1", azp: "client-2", idtyp: "app" });
    expect(await send(url, { token: other })).toMatchObject({ codes: ["AGENT_UNKNOWN"] });
  });

  describe("through /mcp", () => {
    let mcpUpstream: Server;
    let calls: string[] = [];
    let mcpUrl = "";

    beforeAll(async () => {
      let sessions = 0;
      mcpUpstream = createServer((request, response) => {
        let text = "";
        request.on("data", (chunk: Buffer) => (text += chunk.toString()));
        request.on("end", () => {
          if (request.method === "DELETE") return void response.writeHead(204).end();
          const message = JSON.parse(text) as {
            id?: number;
            method: string;
            params?: { name?: string };
          };
          if (message.id === undefined) return void response.writeHead(202).end();
          if (message.method === "tools/call") calls.push(message.params?.name ?? "");
          const result =
            message.method === "initialize"
              ? {
                  protocolVersion: "2025-06-18",
                  capabilities: { tools: {} },
                  serverInfo: { name: "s", version: "1" },
                }
              : message.method === "tools/list"
                ? {
                    tools: [
                      { name: "refund_payment", inputSchema: { type: "object" } },
                      { name: "get_payment", inputSchema: { type: "object" } },
                    ],
                  }
                : { content: [{ type: "text", text: "done" }] };
          response
            .writeHead(200, {
              "content-type": "application/json",
              ...(message.method === "initialize"
                ? { "mcp-session-id": `up-${String((sessions += 1))}` }
                : {}),
            })
            .end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
        });
      });
      await new Promise<void>((resolve) => mcpUpstream.listen(0, "127.0.0.1", resolve));
      const address = mcpUpstream.address();
      mcpUrl = `${LOOPBACK_ORIGIN}:${String(typeof address === "object" ? address?.port : 0)}/mcp`;
      writeFileSync(at("mcp.key"), Buffer.alloc(32, "k"));
      writeFileSync(
        at("mcp.profile.json"),
        JSON.stringify({
          profile: "agent-safe.profile.mcp/1",
          id: "billing/mcp/v1",
          title: "Synthetic billing MCP server",
          system: "billing.example",
          tools: [
            {
              tool: "refund_payment",
              action: "payment.refund",
              operation: "payments.refund",
              summary: "Refund a payment.",
              target: "billing:payment:{paymentId}",
              consequential: ["paymentId", "amountMinor"],
              arguments: {
                paymentId: { type: "string", required: true, maxLength: 64 },
                amountMinor: { type: "integer", required: true },
              },
            },
          ],
        }),
      );
    });
    beforeEach(() => {
      calls = [];
    });
    afterAll(async () => {
      mcpUpstream.closeAllConnections();
      await new Promise<void>((resolve) => mcpUpstream.close(() => resolve()));
    });

    const withMcp = (extra: Record<string, unknown> = {}) => ({
      file: {
        mcp: {
          upstream: mcpUrl,
          profile: at("mcp.profile.json"),
          read: ["get_payment"],
          ...extra,
        },
      },
    });

    async function rpc(
      url: string,
      presented: string | null,
      session: string | null,
      method: string,
      params: unknown = {},
    ) {
      const response = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          ...(presented === null ? {} : { "agentsafe-agent-token": presented }),
          ...(session === null ? {} : { "mcp-session-id": session }),
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      return {
        status: response.status,
        session: response.headers.get("mcp-session-id"),
        text: await response.text(),
      };
    }
    const open = async (url: string, presented: string) => {
      const answer = await rpc(url, presented, null, "initialize", {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "c", version: "1" },
      });
      expect(answer.status).toBe(200);
      return answer.session ?? "";
    };
    const refund = (amount: number, name = "refund_payment") => ({
      name,
      arguments: { paymentId: "p-1", ...(name === "get_payment" ? {} : { amountMinor: amount }) },
    });

    it("continues an agent's sealed session on another replica, for that agent", async () => {
      const extra = { sessionKeyFile: at("mcp.key") };
      const first = await start(withMcp(extra));
      const second = await start(withMcp(extra));
      const session = await open(first.url, await billing());
      const answer = await rpc(
        second.url,
        await billing(),
        session,
        "tools/call",
        refund(500, "get_payment"),
      );
      expect(answer).toMatchObject({ status: 200 });
      expect(calls).toEqual(["get_payment"]);
    });

    it("needs a token to open a session and for every call after it", async () => {
      const { url, io } = await start(withMcp());
      expect(await rpc(url, null, null, "initialize")).toMatchObject({ status: 401 });
      const session = await open(url, await billing());
      expect(await rpc(url, null, session, "tools/call", refund(500))).toMatchObject({
        status: 401,
      });
      expect(calls).toEqual([]);
      await rpc(url, await billing(), session, "tools/call", refund(500));
      expect(calls).toEqual(["refund_payment"]);
      expect(reports(io, "MCP_CALL").at(-1)).toMatchObject({ agent: "billing", verdict: "ALLOW" });
    });

    it("refuses a suspended agent's reads and writes, and an action outside its list", async () => {
      for (const mode of ["enforcement", "shadow"]) {
        writeAgents();
        const { url } = await start({ mode, ...withMcp() });
        const session = await open(url, await billing());
        writeAgents({ billing: { status: "suspended" } });
        for (const name of ["refund_payment", "get_payment"]) {
          const answer = await rpc(url, await billing(), session, "tools/call", refund(500, name));
          expect(answer).toMatchObject({ status: 403 });
        }
        writeAgents({ billing: { actions: ["notes.*"] } });
        const answer = await rpc(url, await billing(), session, "tools/call", refund(500));
        expect(answer.text).toContain("AGENT_ACTION_FORBIDDEN");
        expect(calls).toEqual([]);
      }
    });

    it("answers another agent's session as one that does not exist, sealed or not", async () => {
      for (const extra of [{}, { sessionKeyFile: at("mcp.key") }]) {
        const first = await start(withMcp(extra));
        const session = await open(first.url, await billing());
        // Another replica: with the same key it could continue the session, for its own agent.
        const second = await start(withMcp(extra));
        for (const { url } of [first, second]) {
          const answer = await rpc(url, await release(), session, "tools/call", refund(500));
          expect(answer).toMatchObject({ status: 404 });
        }
        expect(calls).toEqual([]);
      }
    });

    it("keeps one person's session from another the same agent acts for", async () => {
      const { url } = await start(withMcp());
      const session = await open(url, await release());
      const other = await token(
        platform.key,
        { sub: "sam@company.example", act: { sub: "release-assistant" } },
        { iss: PLATFORM },
      );
      expect(await rpc(url, other, session, "tools/call", refund(500))).toMatchObject({
        status: 404,
      });
      expect(calls).toEqual([]);
      await rpc(url, await release(), session, "tools/call", refund(500));
      expect(calls).toEqual(["refund_payment"]);
    });

    it("holds a call to every agent it came through, and its session to that chain", async () => {
      const { url } = await start(withMcp());
      const handed = await through(["planner"]);
      const session = await open(url, handed);
      expect(await rpc(url, await release(), session, "tools/call", refund(500))).toMatchObject({
        status: 404,
      });
      writeAgents({ planner: { actions: ["notes.*"] } });
      const refused = await rpc(url, handed, session, "tools/call", refund(500));
      expect(refused.text).toContain("AGENT_DELEGATOR_ACTION_FORBIDDEN");
      writeAgents({ planner: { status: "suspended" } });
      expect(
        await rpc(url, handed, session, "tools/call", refund(500, "get_payment")),
      ).toMatchObject({ status: 403 });
      expect(calls).toEqual([]);
      writeAgents();
      await rpc(url, handed, session, "tools/call", refund(500));
      expect(calls).toEqual(["refund_payment"]);
    });

    it("does not let one agent run a call approved for another", async () => {
      const { url } = await start(withMcp());
      const mine = await open(url, await billing());
      const theirs = await open(url, await release());
      const held = await rpc(url, await billing(), mine, "tools/call", refund(50_000));
      const hold = /[0-9a-f]{8}-[0-9a-f-]{27}/.exec(held.text)?.[0];
      expect((await approve(url, hold)).status).toBe(200);
      await rpc(url, await release(), theirs, "tools/call", refund(50_000));
      expect(calls).toEqual([]);
      writeAgents({ billing: { status: "suspended" } });
      await rpc(url, await billing(), mine, "tools/call", refund(50_000));
      expect(calls).toEqual([]);
      writeAgents();
      await rpc(url, await billing(), mine, "tools/call", refund(50_000));
      expect(calls).toEqual(["refund_payment"]);
    });
  });
});
