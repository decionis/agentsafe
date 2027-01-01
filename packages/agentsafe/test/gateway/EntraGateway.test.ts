import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportJWK, exportPKCS8, generateKeyPair, SignJWT, type CryptoKey } from "jose";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import { GatewayConfigError } from "../../src/gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import { AgentIdentity, grantsAll } from "../../src/identity/AgentIdentity.js";
import { ENTRA_MAX_TOKEN_AGE_SECONDS, entraKeysUrl } from "../../src/identity/EntraTokens.js";
import { WorkloadJwtVerifier } from "../../src/identity/WorkloadJwtVerifier.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

/**
 * Tokens shaped as Microsoft documents Entra's v2.0 access tokens: `azp` and
 * `idtyp`, no `act`, an `iat` five minutes back, a life of over an hour, and
 * keys that name no algorithm. Synthetic: a live tenant is a separate check.
 */
const ISSUER = "https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/v2.0";
const KEYS =
  "https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/discovery/v2.0/keys";
const VERSION_1_ISSUER = "https://sts.windows.net/11111111-2222-4333-8444-555555555555/";
const GATEWAY_APP = "aaaaaaaa-0000-4000-8000-000000000001";
const AGENT_APP = "aaaaaaaa-0000-4000-8000-000000000002";
const CLIENT_APP = "aaaaaaaa-0000-4000-8000-000000000003";
const PERSON = "bbbbbbbb-0000-4000-8000-000000000001";
const MINUTE = 60;

const directory = mkdtempSync(join(tmpdir(), "entra-"));
const agentsFile = join(directory, "agents.yaml");
const keyFile = join(directory, "gateway.key");
const upstream = new UpstreamDouble();
let key: CryptoKey;
let keys: { keys: Record<string, unknown>[] };

const own = { azp: AGENT_APP, sub: "agent-object", oid: "agent-object", idtyp: "app" };
const person = { azp: CLIENT_APP, sub: "pairwise", oid: PERSON, idtyp: "user", scp: "mcp.tools" };

async function token(claims: Record<string, unknown>, ageMinutes = 5, lifeMinutes = 90) {
  const now = Math.floor(Date.now() / 1_000);
  return await new SignJWT({ ver: "2.0", ...claims })
    .setProtectedHeader({ typ: "JWT", alg: "RS256", kid: "entra-1" })
    .setIssuer(ISSUER)
    .setAudience(GATEWAY_APP)
    .setIssuedAt(now - ageMinutes * MINUTE)
    .setNotBefore(now - ageMinutes * MINUTE)
    .setExpirationTime(now + (lifeMinutes - ageMinutes) * MINUTE)
    .sign(key);
}

beforeAll(async () => {
  const pair = await generateKeyPair("RS256", { extractable: true });
  key = pair.privateKey;
  keys = { keys: [{ ...(await exportJWK(pair.publicKey)), kid: "entra-1", use: "sig" }] };
  const client = await generateKeyPair("PS256", { extractable: true });
  writeFileSync(keyFile, await exportPKCS8(client.privateKey), { mode: 0o600 });
  writeFileSync(
    agentsFile,
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: [
        { id: "billing", subject: AGENT_APP },
        { id: "assistant", actor: CLIENT_APP },
      ].map(({ id, ...named }) => ({
        id,
        owner: "finance",
        tokens: [{ issuer: ISSUER, ...named }],
        allowed_actions: ["*"],
        status: "active",
      })),
    }),
  );
  await upstream.start();
});
afterAll(async () => {
  await upstream.stop();
  rmSync(directory, { recursive: true, force: true });
});

describe("who an Entra token speaks for", () => {
  const admit = async (claims: Record<string, unknown>, age?: number, life?: number) =>
    await new AgentIdentity({
      required: true,
      file: agentsFile,
      clock: Date.now,
      issuers: [
        {
          issuer: ISSUER,
          agentClaim: "sub",
          agentToken: null,
          clientClaim: null,
          provider: "entra",
          verifier: new WorkloadJwtVerifier({
            audiences: [GATEWAY_APP],
            keys: WorkloadJwtVerifier.parseJwks(JSON.stringify(keys)),
            clockToleranceSeconds: 60,
            maxTokenAgeSeconds: ENTRA_MAX_TOKEN_AGE_SECONDS,
          }),
        },
      ],
    }).admit({}, await token(claims, age, life));

  it("reads an agent's own token by its application, with its roles", async () => {
    expect(await admit({ ...own, roles: ["payments.write"], scp: "ignored" })).toMatchObject({
      id: "billing",
      onBehalfOf: null,
      delegatedUntil: null,
      scopes: ["payments.write"],
    });
  });

  it("reads a person's token as its application acting for the person, by object id", async () => {
    expect(await admit({ ...person, roles: ["admin"] })).toMatchObject({
      id: "assistant",
      onBehalfOf: PERSON,
      scopes: ["mcp.tools"],
    });
  });

  it("keeps an agent's own token and a person's apart, though one application has both", async () => {
    expect(await admit({ ...own, azp: CLIENT_APP })).toMatchObject({ refused: "AGENT_UNKNOWN" });
    expect(await admit({ ...person, azp: AGENT_APP })).toMatchObject({ refused: "AGENT_UNKNOWN" });
  });

  it.each([
    ["no idtyp, so an application reads like a person", { ...own, idtyp: undefined }],
    ["no idtyp on a person's", { ...person, idtyp: undefined }],
    ["another idtyp", { ...person, idtyp: "device" }],
    ["no application", { ...own, azp: undefined }],
    ["an application that is not text", { ...own, azp: [AGENT_APP] }],
    ["an empty application", { ...own, azp: "" }],
    ["an application too long to be one", { ...own, azp: "a".repeat(201) }],
    ["a person without an object id", { ...person, oid: undefined }],
    ["an act, which Entra never writes", { ...own, act: { sub: AGENT_APP } }],
    ["a user account that belongs to an agent", { ...person, xms_sub_fct: "3 9 13" }],
    ["the same, as a list", { ...person, xms_sub_fct: [3, 13] }],
    ["the same, as a number", { ...person, xms_sub_fct: 13 }],
  ])("refuses a token with %s", async (_, claims) => {
    expect(await admit(claims)).toMatchObject({ refused: "AGENT_TOKEN_INVALID" });
  });

  it("admits an agent acting for a person, whatever other facets the token lists", async () => {
    const claims = { ...person, xms_act_fct: "3 9 11", xms_sub_fct: "1 113" };
    expect(await admit(claims)).toMatchObject({ id: "assistant", onBehalfOf: PERSON });
  });

  it("takes a token for its whole default life, and none older than two hours", async () => {
    expect(await admit(own, 89, 90)).toMatchObject({ id: "billing" });
    expect(await admit(own, 125, 24 * 60)).toMatchObject({ refused: "AGENT_TOKEN_INVALID" });
  });

  it("matches a scope asked for by its full name to the short one a token carries", () => {
    const agent = (provider: "entra" | null) => ({ scopes: ["mcp.tools"], provider });
    expect(grantsAll(agent("entra"), ["api://gateway/mcp.tools"])).toBe(true);
    expect(grantsAll(agent("entra"), ["mcp.tools"])).toBe(true);
    expect(grantsAll(agent("entra"), ["api://gateway/mcp.tools", "api://gateway/x"])).toBe(false);
    expect(grantsAll(agent(null), ["api://gateway/mcp.tools"])).toBe(false);
  });
});

describe("a tenant's keys", () => {
  it("are found from its v2.0 issuer, and from no other", () => {
    expect(entraKeysUrl(ISSUER)).toBe(KEYS);
    for (const issuer of [
      ISSUER.replace(/\/[0-9a-f-]{36}\//, "/common/"),
      VERSION_1_ISSUER,
      `${ISSUER}/`,
      `x${ISSUER}`,
      ISSUER.replace(".com", "Xcom"),
    ]) {
      expect(entraKeysUrl(issuer), issuer).toBeNull();
    }
  });
});

describe("a gateway with Entra's agents", () => {
  const closers: (() => Promise<void>)[] = [];
  const asked: URLSearchParams[] = [];
  const fetched: string[] = [];
  let server: Server;
  let tokenUrl = "";

  beforeAll(async () => {
    server = createServer((request, response) => {
      let text = "";
      request.on("data", (chunk: Buffer) => (text += chunk.toString()));
      request.on("end", () => {
        asked.push(new URLSearchParams(text));
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ access_token: "for-erp", token_type: "Bearer", expires_in: 3599 }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    tokenUrl = `${LOOPBACK_ORIGIN}:${String(typeof address === "object" ? address?.port : 0)}/token`;
  });
  beforeEach(() => {
    asked.length = 0;
    fetched.length = 0;
  });
  afterEach(async () => {
    for (const close of closers.splice(0)) await close();
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const onBehalfOf = (extra: Record<string, unknown> = {}) => ({
    tokenUrl,
    grant: "on_behalf_of",
    clientId: GATEWAY_APP,
    clientAuth: "private_key_jwt",
    algorithm: "PS256",
    certificateThumbprint: "A".repeat(43),
    keyFile,
    scope: "api://erp/.default",
    ...extra,
  });

  async function create(
    options: { issuer?: Record<string, unknown>; upstreamToken?: Record<string, unknown> } = {},
  ) {
    const io = collectedIo();
    const env = { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true" };
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: {
          version: 2,
          authority: { kind: "demo", mode: "enforcement" },
          identity: {
            required: true,
            agents: agentsFile,
            issuers: [
              { issuer: ISSUER, audience: GATEWAY_APP, provider: "entra", ...options.issuer },
            ],
          },
          gateway: { upstreamToken: options.upstreamToken ?? onBehalfOf() },
          interception: {
            routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
          },
        },
      }),
      {
        env,
        io,
        version: "0.0.0-test",
        agentJwksFetch: async (url) => {
          fetched.push(String(url));
          return await Promise.resolve(new Response(JSON.stringify(keys)));
        },
      },
    );
    closers.push(async () => await gateway.close());
    return gateway;
  }

  it("exchanges the person's token the way Entra asks for, once it may be sent", async () => {
    const gateway = await create();
    expect(fetched).toEqual([KEYS]);
    const http = new GatewayHttpServer(gateway);
    const { port } = await http.listen(0, "127.0.0.1");
    closers.unshift(async () => await http.close(50));
    const presented = await token(person);
    const before = upstream.seen.length;
    const response = await fetch(`${LOOPBACK_ORIGIN}:${String(port)}/payments`, {
      method: "POST",
      headers: { "content-type": "application/json", "agentsafe-agent-token": presented },
      body: JSON.stringify({ amount_minor: 500, currency: "USD" }),
    });
    expect(response.status).toBe(201);
    expect(asked).toHaveLength(1);
    const form = Object.fromEntries(asked[0] ?? []);
    expect(form).toMatchObject({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      requested_token_use: "on_behalf_of",
      assertion: presented,
      scope: "api://erp/.default",
      client_id: GATEWAY_APP,
    });
    expect(form).not.toHaveProperty("subject_token");
    const sent = upstream.seen.slice(before);
    expect(sent.map(({ headers }) => headers["authorization"])).toEqual(["Bearer for-erp"]);
    expect(JSON.stringify(sent)).not.toContain(presented);
  });

  it("refuses settings that Entra's rules decide, or that its exchange does not take", async () => {
    const refusal = async (options: Parameters<typeof create>[0]) => {
      try {
        await create(options);
      } catch (error) {
        return error instanceof GatewayConfigError ? `${error.code} ${error.setting}` : "OTHER";
      }
      return "STARTED";
    };
    for (const [name, value] of Object.entries({
      agentClaim: "azp",
      agentToken: { claim: "idtyp", value: "app" },
      clientClaim: "azp",
    })) {
      expect(await refusal({ issuer: { [name]: value } })).toBe(
        `CONFIG_INVALID identity.issuers[0].${name}`,
      );
    }
    expect(
      await refusal({
        issuer: { issuer: VERSION_1_ISSUER },
      }),
    ).toBe("CONFIG_INVALID identity.issuers[0].issuer");
    for (const [name, value] of Object.entries({ audience: "erp", resource: "erp" })) {
      expect(await refusal({ upstreamToken: onBehalfOf({ [name]: value }) })).toBe(
        `CONFIG_INVALID gateway.upstreamToken.${name}`,
      );
    }
    expect(await refusal({ upstreamToken: onBehalfOf({ scope: undefined }) })).toBe(
      "CONFIG_INVALID gateway.upstreamToken.scope",
    );
  });
});
