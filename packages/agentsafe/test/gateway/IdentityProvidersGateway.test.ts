import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWTPayload } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import { GatewayConfigError } from "../../src/gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

/**
 * Okta and Auth0 end to end, in one gateway: each token through its
 * provider's rules, the agents file and the demo policy to the upstream.
 */
const OKTA = "https://okta.example/oauth2/default";
const AUTH0 = "https://auth0.example/";
const GATEWAY = "https://gateway.example/mcp";
const HOUR = 3_600;
const directory = mkdtempSync(join(tmpdir(), "identity-providers-"));
const agentsFile = join(directory, "agents.json");
const upstream = new UpstreamDouble();
let key: CryptoKey;
let keys: object;

const sign = async (issuer: string, claims: JWTPayload, ageSeconds = 60, life = 24 * HOUR) => {
  const now = Math.floor(Date.now() / 1_000);
  return await new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "k" })
    .setIssuer(issuer)
    .setAudience(issuer === OKTA ? "api://default" : GATEWAY)
    .setIssuedAt(now - ageSeconds)
    .setExpirationTime(now - ageSeconds + life)
    .sign(key);
};
const okta = {
  own: { cid: "worker", sub: "worker", scp: ["tools"] },
  handed: {
    cid: "worker",
    uid: "00uJordan",
    sub: "jordan@company.example",
    scp: ["tools"],
    act: { sub: "worker", sub_profile: "service", act: { sub: "planner" } },
  },
};
const auth0 = {
  own: { azp: "worker", sub: "worker@clients", gty: "client-credentials", scope: "tools" },
  handed: {
    azp: "worker",
    sub: "auth0|jordan",
    scope: "tools",
    act: { sub: "worker", act: { sub: "planner" } },
  },
};

function writeAgents(planner: { status?: string; allowed_actions?: string[] } = {}): void {
  const names = (client: string) =>
    [OKTA, AUTH0].flatMap((issuer) => [
      { issuer, subject: client },
      { issuer, actor: client },
    ]);
  writeFileSync(
    agentsFile,
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: ["worker", "planner"].map((id) => ({
        id,
        owner: "finance",
        tokens: names(id),
        allowed_actions: ["*"],
        status: "active",
        ...(id === "planner" ? planner : {}),
      })),
    }),
  );
}

describe("a gateway with agents from Okta and Auth0", () => {
  const closers: (() => Promise<void>)[] = [];
  const fetched: string[] = [];
  const io = collectedIo();

  const create = async (issuers: readonly object[], extra: Record<string, unknown> = {}) => {
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        file: {
          version: 2,
          authority: { kind: "demo", mode: "enforcement" },
          identity: { required: true, agents: agentsFile, issuers },
          interception: {
            routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
          },
          ...extra,
        },
      }),
      {
        env: {},
        io,
        version: "0.0.0-test",
        agentJwksFetch: async (url) => {
          fetched.push(String(url));
          return await Promise.resolve(Response.json(keys));
        },
      },
    );
    closers.push(async () => await gateway.close());
    return gateway;
  };
  const both = [
    { issuer: OKTA, audience: "api://default", provider: "okta" },
    { issuer: AUTH0, audience: GATEWAY, provider: "auth0" },
  ];
  const listen = async (gateway: Gateway) => {
    const server = new GatewayHttpServer(gateway);
    const { port } = await server.listen(0, "127.0.0.1");
    closers.unshift(async () => await server.close(50));
    return async (presented: string) => {
      const before = upstream.seen.length;
      const response = await fetch(`${LOOPBACK_ORIGIN}:${String(port)}/payments`, {
        method: "POST",
        headers: { "content-type": "application/json", "agentsafe-agent-token": presented },
        body: JSON.stringify({ amount_minor: 500, currency: "USD" }),
      });
      const body = (await response.json()) as { reason_codes?: string[] };
      return {
        status: response.status,
        codes: body.reason_codes,
        sent: upstream.seen.length - before,
      };
    };
  };

  beforeAll(async () => {
    const pair = await generateKeyPair("RS256");
    key = pair.privateKey;
    keys = { keys: [{ ...(await exportJWK(pair.publicKey)), kid: "k" }] };
    await upstream.start();
  });
  afterEach(async () => {
    for (const close of closers.splice(0)) await close();
  });
  afterAll(async () => {
    await upstream.stop();
    rmSync(directory, { recursive: true, force: true });
  });

  it("admits each by its provider's rules, and holds handed-on work to the whole chain", async () => {
    writeAgents();
    const send = await listen(await create(both));
    expect(fetched.sort()).toEqual([
      "https://auth0.example/.well-known/jwks.json",
      "https://okta.example/oauth2/default/v1/keys",
    ]);
    for (const [issuer, tokens] of [
      [OKTA, okta],
      [AUTH0, auth0],
    ] as const) {
      writeAgents();
      const handed = await sign(issuer, tokens.handed);
      expect(await send(await sign(issuer, tokens.own)), issuer).toMatchObject({ sent: 1 });
      expect(await send(handed), issuer).toMatchObject({ status: 201, sent: 1 });
      writeAgents({ allowed_actions: ["notes.*"] });
      expect(await send(handed)).toMatchObject({
        codes: ["AGENT_DELEGATOR_ACTION_FORBIDDEN"],
        sent: 0,
      });
      writeAgents({ status: "suspended" });
      expect(await send(handed)).toMatchObject({ codes: ["AGENT_DELEGATOR_SUSPENDED"], sent: 0 });
      // The same claims from the other provider are another provider's rules to read.
      const crossed = issuer === OKTA ? auth0.own : okta.own;
      expect(await send(await sign(issuer, crossed))).toMatchObject({
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
    }
  });

  it("admits Keycloak's agents, and not an account an exchange left in a person's place", async () => {
    const issuer = "https://id.example/realms/agents";
    writeFileSync(
      agentsFile,
      JSON.stringify({
        version: "agent-safe.agents/1",
        agents: [
          {
            id: "worker",
            owner: "finance",
            tokens: [
              { issuer, subject: "worker" },
              { issuer, actor: "worker" },
            ],
            allowed_actions: ["*"],
            status: "active",
          },
        ],
      }),
    );
    const send = await listen(await create([{ issuer, audience: GATEWAY, provider: "keycloak" }]));
    const claims = { typ: "Bearer", azp: "worker", sub: "an-account" };
    for (const [extra, expected] of [
      [{ client_id: "worker" }, { sent: 1 }],
      [{ sid: "a-session", preferred_username: "mira" }, { sent: 1 }],
      [{ sid: "a-session" }, { codes: ["AGENT_TOKEN_INVALID"], sent: 0 }],
      [
        { preferred_username: "mira", act: { sub: "the-workers-account", client_id: "worker" } },
        { sent: 1 },
      ],
      [{}, { codes: ["AGENT_TOKEN_INVALID"], sent: 0 }],
      [
        { sid: "a-session", preferred_username: "mira", typ: "ID" },
        { codes: ["AGENT_TOKEN_INVALID"], sent: 0 },
      ],
    ] as const) {
      const presented = await sign(issuer, { ...claims, ...extra });
      expect(await send(presented), JSON.stringify(extra)).toMatchObject(expected);
    }
  });

  it("refuses a token bound to a key, since it asks for no proof of it", async () => {
    writeAgents();
    const send = await listen(await create(both));
    for (const [issuer, { own }] of [
      [OKTA, okta],
      [AUTH0, auth0],
    ] as const) {
      expect(await send(await sign(issuer, { ...own, cnf: { jkt: "a-key" } }))).toMatchObject({
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
    }
  });

  it("takes a token for the day it lasts, and no longer", async () => {
    writeAgents();
    const send = await listen(await create(both));
    for (const [issuer, { own }] of [
      [OKTA, okta],
      [AUTH0, auth0],
    ] as const) {
      expect(await send(await sign(issuer, own, 23 * HOUR))).toMatchObject({ sent: 1 });
      expect(await send(await sign(issuer, own, 26 * HOUR, 72 * HOUR))).toMatchObject({
        codes: ["AGENT_TOKEN_INVALID"],
        sent: 0,
      });
    }
  });

  it("states the person by an id that does not change, and the scopes of either provider", async () => {
    writeAgents();
    const profile = join(directory, "tools.json");
    writeFileSync(
      profile,
      JSON.stringify({
        profile: "agent-safe.profile.mcp/1",
        id: "tools/mcp/v1",
        title: "Synthetic tools",
        system: "tools.example",
        tools: [
          {
            tool: "pay",
            action: "payment.create",
            operation: "payments.create",
            summary: "Pay.",
            target: "tools:payment:{id}",
            consequential: ["id"],
            arguments: { id: { type: "string", required: true, maxLength: 64 } },
          },
        ],
      }),
    );
    const gateway = await create(both, {
      mcp: {
        upstream: "https://tools.example/mcp",
        profile,
        oauth: { resource: GATEWAY, scopes: ["tools"] },
      },
    });
    const session = async (issuer: string, claims: JWTPayload) =>
      await gateway.mcpSubject({ authorization: `Bearer ${await sign(issuer, claims)}` });
    expect(await session(OKTA, okta.handed)).toMatchObject({
      agent: { id: "worker", onBehalfOf: "00uJordan", delegators: [{ id: "planner" }] },
    });
    expect(await session(AUTH0, auth0.handed)).toMatchObject({
      agent: { id: "worker", onBehalfOf: "auth0|jordan", delegators: [{ id: "planner" }] },
    });
    for (const [issuer, claims] of [
      [OKTA, { ...okta.handed, scp: ["other"] }],
      [AUTH0, { ...auth0.handed, scope: "other" }],
    ] as const) {
      expect(await session(issuer, claims)).toBe("AGENT_SCOPE_INSUFFICIENT");
    }
  });

  it("refuses an issuer that is not one it reads, and settings the provider decides", async () => {
    const refusal = async (issuer: object) => {
      try {
        await create([issuer]);
      } catch (error) {
        return error instanceof GatewayConfigError ? `${error.code} ${error.setting}` : "OTHER";
      }
      return "STARTED";
    };
    for (const [provider, issuer] of [
      ["okta", "https://okta.example"],
      ["auth0", "https://auth0.example"],
      ["entra", OKTA],
      ["keycloak", "https://id.example/realms/agents/"],
    ]) {
      expect(await refusal({ issuer, audience: "a", provider }), provider).toBe(
        "CONFIG_INVALID identity.issuers[0].issuer",
      );
    }
    for (const entry of both) {
      for (const [name, value] of Object.entries({
        agentClaim: "azp",
        agentToken: { claim: "gty", value: "client-credentials" },
        clientClaim: "azp",
        jwksUrl: "https://keys.example/keys",
      })) {
        expect(await refusal({ ...entry, [name]: value })).toBe(
          `CONFIG_INVALID identity.issuers[0].${name}`,
        );
      }
    }
  });
});
