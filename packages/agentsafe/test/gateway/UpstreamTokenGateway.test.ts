import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import {
  createServer,
  type IncomingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  LOCAL_AUTHORITY_API_KEY,
  LocalAuthority,
  LocalPresence,
} from "@decionis/agent-safe-pipeline/testing";
import {
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  jwtVerify,
  SignJWT,
  type CryptoKey,
  type JWTPayload,
} from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { runIntercept } from "../../src/cli/Intercept.js";
import { demoPolicy } from "../../src/gateway/DemoAuthority.js";
import { Gateway, type GatewayDependencies } from "../../src/gateway/Gateway.js";
import { GatewayConfigError, LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  fakeProcess,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
} from "../support/GatewayHarness.js";

/**
 * ADR 0018, end to end: the gateway mints the upstream's access token once a
 * request may be sent, as itself or in exchange for the agent's own, and MCP
 * clients find out where to sign in. The token server is a double that keeps
 * every request it was asked.
 */
const IDP = "https://login.corp.example";
const RESOURCE = "https://gateway.example/mcp";
const APPROVAL = "synthetic-local-approval";
const directory = mkdtempSync(join(tmpdir(), "upstream-token-"));
const at = (name: string) => join(directory, name);
const upstream = new UpstreamDouble();

interface Asked {
  readonly form: URLSearchParams;
  readonly authorization: string | undefined;
}

class TokenServer {
  public asked: Asked[] = [];
  public status = 200;
  public lifetime: number | undefined = 300;
  public body: string | null = null;
  public during: () => void = () => undefined;
  /** Holds one answer back: the request with this number waits for the promise. */
  public gate: { readonly request: number; readonly open: Promise<void> } | null = null;
  public url = "";
  public issued = 0;
  private server: Server | null = null;

  public async start(): Promise<void> {
    this.server = createServer((request, response) => {
      let text = "";
      request.on("data", (chunk: Buffer) => (text += chunk.toString()));
      request.on("end", () => {
        this.asked.push({
          form: new URLSearchParams(text),
          authorization: request.headers.authorization,
        });
        this.during();
        void (this.gate?.request === this.asked.length ? this.gate.open : Promise.resolve()).then(
          () => this.answer(response),
        );
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(0, "127.0.0.1", resolve));
    const address = this.server.address();
    this.url = `${LOOPBACK_ORIGIN}:${String(typeof address === "object" ? address?.port : 0)}/token`;
  }

  private answer(response: ServerResponse): void {
    this.issued += 1;
    response.writeHead(this.status, { "content-type": "application/json" }).end(
      this.body ??
        JSON.stringify({
          access_token: `minted-${String(this.issued)}`,
          token_type: "Bearer",
          ...(this.lifetime === undefined ? {} : { expires_in: this.lifetime }),
        }),
    );
  }

  public reset(): void {
    this.asked = [];
    this.issued = 0;
    this.status = 200;
    this.lifetime = 300;
    this.body = null;
    this.during = () => undefined;
    this.gate = null;
  }

  public async stop(): Promise<void> {
    this.server?.closeAllConnections();
    await new Promise<void>((resolve) => this.server?.close(() => resolve()));
  }
}

const tokens = new TokenServer();
let idpKey: CryptoKey;
let clientPublic: CryptoKey;

/** How far the gateways' clock is ahead of the machine's, to pass the least interval between mints. */
let ahead = 0;
const pass = (seconds: number) => {
  ahead += seconds * 1_000;
};

function writeAgents(status = "active"): void {
  writeFileSync(
    at("agents.yaml"),
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: [
        {
          id: "billing",
          owner: "finance",
          tokens: [
            { issuer: IDP, subject: "app-billing" },
            { issuer: IDP, actor: "desktop-client" },
          ],
          allowed_actions: ["*"],
          status,
        },
      ],
    }),
  );
}

async function agentToken(claims: JWTPayload = { sub: "app-billing", idtyp: "app" }) {
  return await new SignJWT({ jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", kid: "k1" })
    .setIssuer(IDP)
    .setAudience(RESOURCE)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(idpKey);
}

/** One agent with these credentials of its own, and no other. */
function agents(names: readonly string[]): void {
  writeFileSync(
    at("agents.yaml"),
    JSON.stringify({
      version: "agent-safe.agents/1",
      agents: [
        {
          id: "billing",
          owner: "finance",
          status: "active",
          allowed_actions: ["*"],
          tokens: names.map((subject) => ({ issuer: IDP, subject })),
        },
      ],
    }),
  );
}

describe("short-lived upstream credentials and OAuth on /mcp", () => {
  const closers: (() => Promise<void>)[] = [];

  const minted = (extra: Record<string, unknown> = {}) => ({
    tokenUrl: tokens.url,
    grant: "client_credentials",
    clientId: "gateway client",
    clientAuth: "client_secret_basic",
    keyFile: at("client.secret"),
    ...extra,
  });

  async function start(
    options: {
      gateway?: Record<string, unknown>;
      mode?: string;
      kind?: "policy" | "demo";
      identity?: Record<string, unknown>;
      file?: Record<string, unknown>;
      env?: Record<string, string>;
      deps?: Partial<GatewayDependencies>;
    } = {},
  ) {
    const io = collectedIo();
    const env = { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true", ...options.env };
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: {
          version: 2,
          authority:
            options.kind === "demo"
              ? { kind: "demo", mode: options.mode ?? "enforcement" }
              : {
                  kind: "policy",
                  policyBundle: at("policy.jws"),
                  trustJwks: at("policy.jwks.json"),
                  mode: options.mode ?? "enforcement",
                },
          identity: options.identity ?? {
            required: true,
            issuers: [
              {
                issuer: IDP,
                audience: RESOURCE,
                jwksFile: at("idp.jwks.json"),
                agentToken: { claim: "idtyp", value: "app" },
                clientClaim: "client_id",
              },
            ],
            agents: at("agents.yaml"),
          },
          gateway: options.gateway ?? { upstreamToken: minted() },
          interception: {
            routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
          },
          ...options.file,
        },
      }),
      { env, io, version: "0.0.0-test", clock: () => Date.now() + ahead, ...options.deps },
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
    init: {
      method?: string;
      amount?: number;
      token?: string;
      headers?: Record<string, string>;
    } = {},
  ) {
    const before = upstream.seen.length;
    const method = init.method ?? "POST";
    const response = await fetch(`${url}/payments`, {
      method,
      headers: {
        "content-type": "application/json",
        "agentsafe-agent-token": init.token ?? (await agentToken()),
        ...init.headers,
      },
      ...(method === "GET"
        ? {}
        : { body: JSON.stringify({ amount_minor: init.amount ?? 500, currency: "USD" }) }),
    });
    const text = await response.text();
    const seen = upstream.seen.slice(before);
    return {
      status: response.status,
      execution: response.headers.get("agentsafe-execution"),
      body: (text === "" ? {} : JSON.parse(text)) as Record<string, unknown>,
      sent: seen.length,
      authorization: seen.at(-1)?.headers["authorization"],
    };
  }

  beforeAll(async () => {
    const idp = await generateKeyPair("ES256");
    idpKey = idp.privateKey;
    writeFileSync(
      at("idp.jwks.json"),
      JSON.stringify({ keys: [{ ...(await exportJWK(idp.publicKey)), kid: "k1" }] }),
    );
    const client = await generateKeyPair("ES256", { extractable: true });
    clientPublic = client.publicKey;
    writeFileSync(at("client.pem"), await exportPKCS8(client.privateKey));
    writeFileSync(at("client.secret"), "s3cret:with/odd chars");
    const operator = policySigningKey(newPolicyKeyPem());
    writeFileSync(
      at("policy.jws"),
      signPolicy({
        policy: readPolicyFile(starterPolicy()),
        key: operator,
        orgId: LOCAL_TENANT_ID,
        issuedAt: Date.now() / 1_000 - 60,
        days: 1,
      }).token,
    );
    writeFileSync(at("policy.jwks.json"), JSON.stringify(policyJwks(operator)));
    await upstream.start();
    await tokens.start();
  });
  beforeEach(() => {
    writeAgents();
    tokens.reset();
    ahead = 0;
  });
  afterAll(async () => {
    for (const close of closers) await close();
    await upstream.stop();
    await tokens.stop();
    rmSync(directory, { recursive: true, force: true });
  });

  it("completes a write for an agent that holds only its corporate token", async () => {
    const { url, io } = await start({ gateway: { upstreamToken: minted({ scope: "erp.write" }) } });
    const agent = await agentToken();
    const first = await send(url, {
      token: agent,
      headers: { authorization: "Bearer callers-own" },
    });
    expect(first).toMatchObject({ status: 201, authorization: "Bearer minted-1" });
    const asked = tokens.asked[0];
    expect(Object.fromEntries(asked?.form ?? [])).toEqual({
      grant_type: "client_credentials",
      scope: "erp.write",
    });
    const basic = Buffer.from(String(asked?.authorization).slice(6), "base64").toString();
    expect(basic).toBe("gateway+client:s3cret%3Awith%2Fodd+chars");
    // Fresh, so used again, for a read as well.
    expect(await send(url, { method: "GET" })).toMatchObject({ authorization: "Bearer minted-1" });
    expect(tokens.asked).toHaveLength(1);
    const lines = [...io.out, ...io.err].join("\n");
    for (const secret of [agent, "minted-1", "s3cret", "callers-own"]) {
      expect(lines).not.toContain(secret);
    }
  });

  it("proves itself with a signed assertion, or a secret in the form", async () => {
    const signed = await start({
      gateway: {
        upstreamToken: minted({
          clientAuth: "private_key_jwt",
          keyFile: at("client.pem"),
          keyId: "gw-1",
          resource: "https://erp.example",
        }),
      },
    });
    expect(await send(signed.url)).toMatchObject({ status: 201 });
    const form = tokens.asked[0]?.form;
    expect(form?.get("resource")).toBe("https://erp.example");
    expect(tokens.asked[0]?.authorization).toBeUndefined();
    const assertion = await jwtVerify(form?.get("client_assertion") ?? "", clientPublic, {
      issuer: "gateway client",
      subject: "gateway client",
      audience: tokens.url,
    });
    expect(assertion.protectedHeader).toMatchObject({ alg: "ES256", kid: "gw-1" });
    tokens.reset();
    const posted = await start({
      gateway: { upstreamToken: minted({ clientAuth: "client_secret_post" }) },
    });
    await send(posted.url);
    expect(tokens.asked[0]?.form.get("client_secret")).toBe("s3cret:with/odd chars");
  });

  it("mints nothing for a request that is refused, held, or not from a known agent", async () => {
    const { url } = await start();
    expect(await send(url, { amount: 500_000 })).toMatchObject({ status: 403, sent: 0 });
    expect(await send(url, { amount: 50_000 })).toMatchObject({ status: 202, sent: 0 });
    expect(await send(url, { token: "bad" })).toMatchObject({ status: 401, sent: 0 });
    expect(tokens.asked).toHaveLength(0);
  });

  it("sends nothing without a token, in enforcement, in shadow and for a read", async () => {
    for (const mode of ["enforcement", "shadow"]) {
      for (const method of ["POST", "GET"]) {
        const { url } = await start({ mode });
        ahead = 0;
        for (const [status, body, code] of [
          [400, null, "UPSTREAM_TOKEN_REFUSED"],
          [302, null, "UPSTREAM_TOKEN_REFUSED"],
          [200, "not json", "UPSTREAM_TOKEN_INVALID"],
          [200, '{"access_token":"a b","token_type":"Bearer"}', "UPSTREAM_TOKEN_INVALID"],
          [200, '{"access_token":"a","token_type":"DPoP"}', "UPSTREAM_TOKEN_INVALID"],
        ] as const) {
          tokens.reset();
          tokens.status = status;
          tokens.body = body;
          pass(6);
          const answer = await send(url, { method });
          expect(answer, `${mode} ${method} ${code}`).toMatchObject({
            status: 502,
            execution: "NOT_FORWARDED",
            sent: 0,
          });
          expect(JSON.stringify(answer.body)).toContain(code);
        }
      }
    }
  });

  it("does not send for an agent suspended while the token server was answering, on any path", async () => {
    const failingOpen = {
      kind: "demo" as const,
      deps: { authorityFetch: async () => await Promise.reject(new Error("down")) },
      file: {
        interception: {
          routes: [
            {
              path: "/payments",
              action: "payment.create",
              methods: ["POST"],
              failurePolicy: "failOpen",
            },
          ],
        },
      },
    };
    for (const [path, options, method] of [
      ["a write", {}, "POST"],
      ["a read", {}, "GET"],
      ["a write in shadow", { mode: "shadow" }, "POST"],
      ["a write failing open", failingOpen, "POST"],
    ] as const) {
      writeAgents();
      const { url } = await start(options);
      tokens.during = () => writeAgents("suspended");
      expect(await send(url, { method }), path).toMatchObject({
        status: 403,
        execution: "NOT_FORWARDED",
        body: { reason_codes: ["AGENT_SUSPENDED"], execution: "NOT_FORWARDED" },
        sent: 0,
      });
      tokens.during = () => undefined;
      writeAgents();
      expect(await send(url, { method }), path).toMatchObject({ sent: 1 });
    }
  });

  it("bounds what callers can make it ask a failing token server, or for a refused token", async () => {
    const { url } = await start({ identity: { required: false } });
    tokens.status = 500;
    for (let index = 0; index < 10; index += 1) await fetch(`${url}/anything`);
    expect(tokens.asked).toHaveLength(1);
    pass(6);
    tokens.reset();
    for (let index = 0; index < 10; index += 1) {
      upstream.next.push(401);
      await fetch(`${url}/anything`);
    }
    expect(tokens.asked).toHaveLength(1);
  });

  /** A gateway that exchanges tokens, its holds approved through Decionis's double. */
  async function managed() {
    const presence = new LocalPresence({
      pendingLookups: 0,
      roles: { "synthetic-approver": "CRO" },
    });
    const authority = new LocalAuthority({ presence, policy: demoPolicy });
    await presence.start();
    await authority.start();
    closers.push(async () => {
      await authority.stop();
      await presence.stop();
    });
    return await start({
      env: {
        DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
        DECIONIS_API_URL: authority.baseUrl,
        DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000009",
        AGENTSAFE_PRESENCE_MANAGED: "true",
        PRESENCE_APPROVER_ID: "synthetic-approver",
        PRESENCE_APPROVER_ROLE: "CRO",
      },
      gateway: { upstreamToken: minted({ grant: "token_exchange" }) },
      file: { authority: { kind: "decionis", mode: "enforcement" } },
    });
  }

  /** A payment held for `presented`, and how to resume it with another token. */
  async function holdFor(url: string, presented: string) {
    const held = (await (
      await fetch(`${url}/payments`, {
        method: "POST",
        headers: { "content-type": "application/json", "agentsafe-agent-token": presented },
        body: JSON.stringify({ amount: 500 }),
      })
    ).json()) as Record<string, string>;
    return async (presentedNow: string) => {
      for (;;) {
        const response = await fetch(
          `${url}/_agentsafe/v1/escalations/${String(held["intent_id"])}/resume`,
          {
            method: "POST",
            headers: {
              "agentsafe-resume-token": String(held["resume_token"]),
              "agentsafe-agent-token": presentedNow,
            },
          },
        );
        await response.arrayBuffer();
        if (response.status !== 202) return response.status;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    };
  }

  it("runs one person's approved hold for that person only", async () => {
    const { url } = await managed();
    const alice = await agentToken({ sub: "alice", client_id: "desktop-client" });
    const bob = await agentToken({ sub: "bob", client_id: "desktop-client" });
    const resume = await holdFor(url, alice);
    expect(await resume(bob)).toBe(404);
    expect(tokens.asked).toHaveLength(0);
    // A token she has now, not the one she started with: that one is not kept.
    const now = await agentToken({ sub: "alice", client_id: "desktop-client" });
    expect(await resume(now)).toBe(201);
    expect(tokens.asked.map(({ form }) => form.get("subject_token"))).toEqual([now]);
  });

  it("does not send on a credential removed while it was resuming a hold", async () => {
    agents(["good", "compromised"]);
    const { url } = await managed();
    const of = async (sub: string) => await agentToken({ sub, idtyp: "app" });
    const resume = await holdFor(url, await of("good"));
    tokens.during = () => agents(["good"]);
    const before = upstream.seen.length;
    expect(await resume(await of("compromised"))).toBe(403);
    expect(upstream.seen).toHaveLength(before);
  });

  it("records what became of a write that failed open and was not sent", async () => {
    const { url, gateway, io } = await start({
      kind: "demo",
      deps: { authorityFetch: async () => await Promise.reject(new Error("down")) },
      file: {
        interception: {
          routes: [
            {
              path: "/payments",
              action: "payment.create",
              methods: ["POST"],
              failurePolicy: "failOpen",
            },
          ],
        },
      },
    });
    const last = () =>
      JSON.parse(
        io.out.filter((line) => line.includes('"event":"INTERCEPTED"')).at(-1) ?? "{}",
      ) as Record<string, unknown>;
    const ungoverned = () => gateway.status().counts["ungoverned"] ?? 0;
    tokens.status = 500;
    expect(await send(url)).toMatchObject({ status: 502, sent: 0 });
    expect(last()).toMatchObject({ execution: "NOT_FORWARDED", upstream_status: null });
    expect(last()["reason_codes"]).toContain("UPSTREAM_TOKEN_REFUSED");
    pass(6);
    tokens.status = 200;
    tokens.during = () => writeAgents("suspended");
    expect(await send(url)).toMatchObject({ status: 403, sent: 0 });
    expect(last()).toMatchObject({ state: "REFUSED", execution: "NOT_FORWARDED" });
    expect(last()["reason_codes"]).toContain("AGENT_SUSPENDED");
    expect(ungoverned()).toBe(0);
    expect([...io.out, ...io.err].join("")).not.toContain("EXECUTION_UNGOVERNED");
    tokens.during = () => undefined;
    writeAgents();
    expect(await send(url)).toMatchObject({ status: 201, sent: 1 });
    expect(last()).toMatchObject({ execution: "FORWARDED_UNGOVERNED", upstream_status: 201 });
    expect(ungoverned()).toBe(1);
  });

  it("says in its fingerprint that it sends a token of its own", async () => {
    const { gateway } = await start();
    expect(gateway.status().fingerprint?.document.upstream_identity).toMatchObject({
      mode: "GATEWAY_TOKEN",
      header: "authorization",
    });
  });

  it("does not take an application's own token for a person's", async () => {
    const { url } = await start();
    const own = await agentToken({ sub: "desktop-client", client_id: "desktop-client" });
    expect(await send(url, { token: own })).toMatchObject({ status: 401, sent: 0 });
    const person = await agentToken({ sub: "jordan", client_id: "desktop-client" });
    expect(await send(url, { token: person })).toMatchObject({ status: 201 });
    const issuer = { issuer: IDP, audience: RESOURCE, jwksFile: at("idp.jwks.json") };
    await expect(
      start({
        identity: {
          required: true,
          agents: at("agents.yaml"),
          issuers: [{ ...issuer, clientClaim: "client_id" }],
        },
      }),
    ).rejects.toMatchObject({ setting: "identity.issuers[0].agentToken" });
  });

  it("asks once for requests made together, and again when a token is refused or has no lifetime", async () => {
    const { url } = await start();
    const together = await Promise.all(Array.from({ length: 8 }, async () => await send(url)));
    expect(new Set(together.map((answer) => answer.authorization))).toEqual(
      new Set(["Bearer minted-1"]),
    );
    expect(tokens.asked).toHaveLength(1);
    // Refused: the write is not repeated, and the next request has another token.
    upstream.next.push(401);
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-1" });
    // Not at once: an upstream that refuses everything does not flood the token server.
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-1" });
    pass(6);
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-2" });
    tokens.reset();
    tokens.lifetime = undefined;
    const unnamed = await start();
    await send(unnamed.url);
    pass(6);
    await send(unnamed.url);
    expect(tokens.asked).toHaveLength(2);
  });

  it("counts a token's life from when it was asked for, and never sends one that ran out on the way", async () => {
    const { url } = await start();
    // Good for ten seconds, and the answer takes four: past its half-life two seconds later.
    tokens.lifetime = 10;
    tokens.during = () => pass(4);
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-1" });
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-1" });
    pass(2);
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-2" });
    // The answer takes as long as the token lives: nothing is sent, by a write or a read.
    for (const method of ["POST", "GET"]) {
      pass(6);
      tokens.during = () => pass(10);
      const late = await send(url, { method });
      expect(late).toMatchObject({ status: 502, execution: "NOT_FORWARDED", sent: 0 });
      expect(JSON.stringify(late.body)).toContain("UPSTREAM_TOKEN_INVALID");
    }
    // And it was not kept: the next answer in time is another token.
    pass(6);
    tokens.during = () => undefined;
    expect(await send(url)).toMatchObject({ sent: 1, authorization: "Bearer minted-5" });
  });

  it("exchanges each agent's own token, and keeps one agent's from another", async () => {
    const { url } = await start({
      kind: "demo",
      gateway: {
        upstreamToken: minted({ grant: "token_exchange", audience: "erp" }),
      },
    });
    const one = await agentToken();
    const two = await agentToken({ sub: "jordan@company.example", client_id: "desktop-client" });
    const first = await send(url, { token: one });
    const second = await send(url, { token: two });
    expect([first.status, second.status]).toEqual([201, 201]);
    expect(first.authorization).not.toBe(second.authorization);
    expect((await send(url, { token: one })).authorization).toBe(first.authorization);
    expect(tokens.asked.map(({ form }) => form.get("subject_token"))).toEqual([one, two]);
    expect(Object.fromEntries(tokens.asked[0]?.form ?? [])).toMatchObject({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "erp",
    });
    // The agent's own token went to the token server and nowhere else.
    expect(JSON.stringify(upstream.seen)).not.toContain(one);
  });

  describe("what is refused at start", () => {
    const refusal = async (options: Parameters<typeof start>[0]) => {
      try {
        await start(options);
      } catch (error) {
        return error instanceof GatewayConfigError
          ? `${error.code} ${error.setting}`
          : (error as Error).message;
      }
      return "STARTED";
    };
    const token = (extra: Record<string, unknown>) => ({
      gateway: { upstreamToken: minted(extra) },
    });

    it("refuses a token it could not mint or exchange safely", async () => {
      expect(await refusal(token({ grant: "token_exchange" }))).toBe(
        "CONFIG_INVALID gateway.upstreamToken.grant",
      );
      expect(
        await refusal({
          ...token({ grant: "token_exchange" }),
          kind: "demo",
          identity: { required: false },
        }),
      ).toBe("CONFIG_INVALID gateway.upstreamToken.grant");
      expect(await refusal(token({ audience: "erp" }))).toBe(
        "CONFIG_INVALID gateway.upstreamToken.audience",
      );
      expect(await refusal(token({ tokenUrl: "http://login.example/token" }))).toBe(
        "CONFIG_INVALID gateway.upstreamToken.tokenUrl",
      );
      expect(
        await refusal({
          gateway: {
            upstreamToken: minted(),
            upstreamCredential: { header: "x-api-key", file: at("client.secret") },
          },
        }),
      ).toBe("CONFIG_INVALID gateway.upstreamToken");
      expect(
        await refusal(
          token({
            clientAuth: "private_key_jwt",
            keyFile: at("client.pem"),
            algorithm: "RS256",
          }),
        ),
      ).toBe("CONFIG_INVALID gateway.upstreamToken.keyFile");
      expect(await refusal(token({ keyFile: "/nowhere/key" }))).toContain(
        "AGENTSAFE_UPSTREAM_CLIENT_KEY",
      );
    });
  });

  it("is refused by agentsafe intercept", async () => {
    const io = fakeProcess({ env: { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true" } });
    io.stored.set("/work/agentsafe.yaml", {
      text: JSON.stringify({
        version: 2,
        authority: { kind: "demo", mode: "shadow" },
        gateway: { upstreamToken: minted() },
      }),
      mode: undefined,
    });
    await runIntercept(io, [
      "--config",
      "/work/agentsafe.yaml",
      "--govern",
      "erp.example",
      "--mode",
      "shadow",
    ]);
    expect([...io.err, ...io.out].join("")).toContain("gateway.upstreamToken");
    expect(io.exits[0]).not.toBe(0);
  });

  describe("through /mcp", () => {
    let server: Server;
    let mcpUrl = "";
    let seen: { method: string; headers: IncomingHttpHeaders }[] = [];
    let unauthorized = false;

    beforeAll(async () => {
      server = createServer((request, response) => {
        let text = "";
        request.on("data", (chunk: Buffer) => (text += chunk.toString()));
        request.on("end", () => {
          if (request.method === "DELETE") {
            seen.push({ method: "DELETE", headers: request.headers });
            return void response.writeHead(204).end();
          }
          const message = JSON.parse(text) as { id?: number; method: string };
          seen.push({ method: message.method, headers: request.headers });
          if (message.id === undefined) return void response.writeHead(202).end();
          if (unauthorized) return void response.writeHead(401).end();
          const result =
            message.method === "initialize"
              ? {
                  protocolVersion: "2025-06-18",
                  capabilities: { tools: {} },
                  serverInfo: { name: "s", version: "1" },
                }
              : { content: [{ type: "text", text: "done" }] };
          response
            .writeHead(200, { "content-type": "application/json", "mcp-session-id": "up-1" })
            .end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
        });
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const address = server.address();
      mcpUrl = `${LOOPBACK_ORIGIN}:${String(typeof address === "object" ? address?.port : 0)}/mcp`;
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
      seen = [];
      unauthorized = false;
    });
    afterAll(async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });

    const signIn = (extra: Record<string, unknown> = {}, oauth: Record<string, unknown> = {}) => ({
      gateway: {},
      file: {
        mcp: {
          upstream: mcpUrl,
          profile: at("mcp.profile.json"),
          oauth: { resource: RESOURCE, ...oauth },
          ...extra,
        },
      },
    });

    async function rpc(
      url: string,
      headers: Record<string, string>,
      method = "initialize",
      params: unknown = {},
    ) {
      const response = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json", ...headers },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      return {
        status: response.status,
        challenge: response.headers.get("www-authenticate"),
        origin: response.headers.get("access-control-allow-origin"),
        session: response.headers.get("mcp-session-id") ?? "",
        text: await response.text(),
      };
    }
    const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
    const refund = (amount: number) => ({
      name: "refund_payment",
      arguments: { paymentId: "p-1", amountMinor: amount },
    });
    const METADATA = "https://gateway.example/.well-known/oauth-protected-resource/mcp";

    it("tells a client where to sign in, then takes the token it comes back with", async () => {
      const { url } = await start(signIn({}, { scopes: ["mcp.tools"] }));
      const first = await rpc(url, {});
      expect(first).toMatchObject({
        status: 401,
        challenge: `Bearer scope="mcp.tools", resource_metadata="${METADATA}"`,
      });
      const metadata = await fetch(`${url}${new URL(METADATA).pathname}`);
      expect(metadata.status).toBe(200);
      expect(await metadata.json()).toEqual({
        resource: RESOURCE,
        authorization_servers: [IDP],
        bearer_methods_supported: ["header"],
        scopes_supported: ["mcp.tools"],
      });
      expect(await rpc(url, bearer("nonsense"))).toMatchObject({
        status: 401,
        challenge: `Bearer error="invalid_token", scope="mcp.tools", resource_metadata="${METADATA}"`,
      });
      const person = { sub: "jordan@company.example", client_id: "desktop-client" };
      expect(await rpc(url, bearer(await agentToken(person)))).toMatchObject({
        status: 403,
        challenge: `Bearer error="insufficient_scope", scope="mcp.tools", resource_metadata="${METADATA}"`,
      });
      for (const granted of [{ scope: "openid mcp.tools" }, { scp: ["mcp.tools"] }]) {
        const opened = await rpc(url, bearer(await agentToken({ ...person, ...granted })));
        expect(opened.status).toBe(200);
      }
    });

    it("reads a person's sign-in as the client acting for them", async () => {
      const { url, io } = await start(signIn());
      const person = await agentToken({ sub: "jordan", client_id: "desktop-client" });
      const { session } = await rpc(url, bearer(person));
      const call = { ...bearer(person), "mcp-session-id": session };
      expect((await rpc(url, call, "tools/call", refund(500))).text).toContain("done");
      expect([...io.out, ...io.err].join("\n")).toContain('"agent":"billing"');
      // Another person, through the same client: not their session.
      const sam = await agentToken({ sub: "sam", client_id: "desktop-client" });
      expect(
        await rpc(url, { ...bearer(sam), "mcp-session-id": session }, "tools/call", refund(500)),
      ).toMatchObject({ status: 404 });
      // Some other client the file does not name.
      const unknown = await agentToken({ sub: "jordan", client_id: "other" });
      expect(await rpc(url, bearer(unknown))).toMatchObject({ status: 403, challenge: null });
    });

    it("wants the token on every request, and one token", async () => {
      const { url } = await start(signIn());
      const agent = await agentToken();
      const { session } = await rpc(url, bearer(agent));
      expect(
        await rpc(url, { "mcp-session-id": session }, "tools/call", refund(500)),
      ).toMatchObject({ status: 401 });
      expect(await rpc(url, { ...bearer(agent), "agentsafe-agent-token": agent })).toMatchObject({
        status: 400,
      });
      expect(await rpc(url, { authorization: `Basic ${agent}` })).toMatchObject({ status: 401 });
      expect((await fetch(`${url}/mcp?access_token=${agent}`, { method: "POST" })).status).toBe(
        401,
      );
      expect(await rpc(url, { "agentsafe-agent-token": agent })).toMatchObject({ status: 200 });
    });

    it("lets an allowed browser origin read how to sign in, and no other", async () => {
      const { url } = await start(signIn({ allowedOrigins: ["https://app.example"] }));
      expect(await rpc(url, { origin: "https://app.example" })).toMatchObject({
        status: 401,
        origin: "https://app.example",
      });
      expect((await rpc(url, { origin: "https://evil.example" })).origin).toBeNull();
    });

    it("never passes the client's token on, and exchanges it for the MCP server's own", async () => {
      const { url } = await start(
        signIn({ upstreamToken: minted({ grant: "token_exchange", resource: mcpUrl }) }),
      );
      const agent = await agentToken();
      const { session } = await rpc(url, bearer(agent));
      const call = { ...bearer(agent), "mcp-session-id": session };
      expect((await rpc(url, call, "tools/call", refund(500))).text).toContain("done");
      expect(tokens.asked).toHaveLength(1);
      expect(tokens.asked[0]?.form.get("subject_token")).toBe(agent);
      expect(JSON.stringify(seen)).not.toContain(agent);
      expect(new Set(seen.map(({ headers }) => headers.authorization)).size).toBe(1);
      expect(seen.at(-1)?.headers.authorization).toMatch(/^Bearer minted-/);
      // The server refuses that token: the next call has another.
      unauthorized = true;
      await rpc(url, call, "tools/call", refund(501));
      unauthorized = false;
      pass(6);
      await rpc(url, call, "tools/call", refund(502));
      expect(tokens.asked).toHaveLength(2);
    });

    it("does not call the tool without a token, or for an agent suspended while it was minted", async () => {
      const { url } = await start(signIn({ upstreamToken: minted() }));
      tokens.lifetime = undefined;
      const agent = await agentToken();
      const { session } = await rpc(url, bearer(agent));
      const call = { ...bearer(agent), "mcp-session-id": session };
      const calls = () => seen.filter(({ method }) => method === "tools/call").length;
      pass(6);
      tokens.status = 500;
      expect((await rpc(url, call, "tools/call", refund(500))).text).toContain(
        "UPSTREAM_TOKEN_REFUSED",
      );
      pass(6);
      tokens.status = 200;
      tokens.during = () => writeAgents("suspended");
      expect((await rpc(url, call, "tools/call", refund(500))).text).toContain("AGENT_SUSPENDED");
      expect(calls()).toBe(0);
    });

    /** Starts a call and waits until its mint is being held back. */
    async function heldBack(work: () => Promise<{ text: string }>) {
      let open: () => void = () => undefined;
      const request = tokens.asked.length + 1;
      tokens.gate = { request, open: new Promise<void>((resolve) => (open = resolve)) };
      const running = work();
      while (tokens.asked.length < request) await new Promise((resolve) => setTimeout(resolve, 5));
      return { open, running };
    }
    const toolCalls = () => seen.filter(({ method }) => method === "tools/call");

    it("sends each call with its own token when two run at once in a session", async () => {
      const { url } = await start(signIn({ upstreamToken: minted({ grant: "token_exchange" }) }));
      const { session } = await rpc(url, bearer(await agentToken()));
      const [one, two] = [await agentToken(), await agentToken()];
      const call = (presented: string, amount: number) =>
        rpc(url, { ...bearer(presented), "mcp-session-id": session }, "tools/call", refund(amount));
      const first = await heldBack(async () => await call(one, 501));
      expect((await call(two, 502)).text).toContain("done");
      first.open();
      expect((await first.running).text).toContain("done");
      const [, , later] = tokens.asked.map(({ form }) => form.get("subject_token"));
      expect(later).toBe(two);
      // `two` was answered first, so its token is the lower number.
      expect(toolCalls().map(({ headers }) => headers.authorization)).toEqual([
        "Bearer minted-2",
        "Bearer minted-3",
      ]);
    });

    it("does not send on a credential taken out of the file while another call ran", async () => {
      agents(["good", "compromised"]);
      const { url } = await start(signIn({ upstreamToken: minted({ grant: "token_exchange" }) }));
      const of = async (sub: string) => await agentToken({ sub, idtyp: "app" });
      const { session } = await rpc(url, bearer(await of("good")));
      const bad = await of("compromised");
      const first = await heldBack(
        async () =>
          await rpc(
            url,
            { ...bearer(await of("good")), "mcp-session-id": session },
            "tools/call",
            refund(501),
          ),
      );
      await rpc(url, { ...bearer(bad), "mcp-session-id": session }, "ping");
      agents(["good"]);
      first.open();
      expect((await first.running).text).toContain("done");
      expect(tokens.asked.map(({ form }) => form.get("subject_token"))).not.toContain(bad);
    });

    it("mints once for a call, even when the token has no lifetime", async () => {
      const { url } = await start(signIn({ upstreamToken: minted() }));
      tokens.lifetime = undefined;
      const agent = await agentToken();
      const { session } = await rpc(url, bearer(agent));
      pass(6);
      const before = tokens.asked.length;
      // The clock passes the token's use between the mint and the send.
      tokens.during = () => pass(6);
      const call = { ...bearer(agent), "mcp-session-id": session };
      expect((await rpc(url, call, "tools/call", refund(500))).text).toContain("done");
      expect(tokens.asked.length - before).toBe(1);
    });

    it("ends a session with a token it already had, and mints none for it", async () => {
      const { url, gateway } = await start(
        signIn({ upstreamToken: minted({ grant: "token_exchange" }) }),
      );
      const { session } = await rpc(url, bearer(await agentToken()));
      await rpc(url, { ...bearer(await agentToken()), "mcp-session-id": session }, "ping");
      const before = tokens.asked.length;
      writeAgents("suspended");
      await gateway.mcp?.close();
      expect(tokens.asked).toHaveLength(before);
      const ended = () => seen.filter(({ method }) => method === "DELETE");
      expect(ended().at(-1)?.headers.authorization).toMatch(/^Bearer minted-/);
    });

    it("ends it on the caller's own token when they ask, and not at all on one that ran out", async () => {
      const ended = () => seen.filter(({ method }) => method === "DELETE");
      const { url } = await start(signIn({ upstreamToken: minted() }));
      const agent = await agentToken();
      const first = await rpc(url, bearer(agent));
      pass(280);
      const answer = await fetch(`${url}/mcp`, {
        method: "DELETE",
        headers: { ...bearer(agent), "mcp-session-id": first.session },
      });
      expect(answer.status).toBe(204);
      while (ended().length === 0) await new Promise((resolve) => setTimeout(resolve, 5));
      expect(ended()[0]?.headers.authorization).toBe("Bearer minted-2");
      ahead = 0;
      const second = await start(signIn({ upstreamToken: minted() }));
      await rpc(second.url, bearer(await agentToken()));
      pass(280);
      await second.gateway.mcp?.close();
      expect(ended()).toHaveLength(1);
    });

    it("answers a browser's preflight for the metadata, and says why an unknown client is refused", async () => {
      const { url, gateway, io } = await start(
        signIn(
          { allowedOrigins: ["https://app.example"] },
          { resource: "https://elsewhere.example/mcp" },
        ),
      );
      gateway.started("http://127.0.0.1:1");
      expect([...io.out, ...io.err].join("")).toContain("MCP_OAUTH_AUDIENCE");
      const preflight = await fetch(`${url}/.well-known/oauth-protected-resource/mcp`, {
        method: "OPTIONS",
      });
      expect(preflight.status).toBe(204);
      expect(preflight.headers.get("access-control-allow-origin")).toBe("*");
      const unknown = await agentToken({ sub: "x", client_id: "nobody" });
      expect(await rpc(url, { origin: "https://app.example", ...bearer(unknown) })).toMatchObject({
        status: 403,
        challenge: null,
        origin: "https://app.example",
      });
    });

    it("refuses a sign-in it could not verify, or a token it would pass on", async () => {
      const refusal = async (options: Parameters<typeof start>[0]) => {
        try {
          await start(options);
        } catch (error) {
          return error instanceof GatewayConfigError ? error.setting : String(error);
        }
        return "STARTED";
      };
      expect(await refusal({ ...signIn(), identity: { required: false } })).toBe(
        "identity.required",
      );
      for (const resource of [
        "http://gateway.example/mcp",
        "https://gateway.example",
        "https://gateway.example/mcp?x=1",
        "https://gateway.example/mcp#x",
        "https://user:pw@gateway.example/mcp",
        "gateway.example/mcp",
      ]) {
        expect(await refusal(signIn({}, { resource })), resource).toBe("mcp.oauth.resource");
      }
      expect(await refusal({ ...signIn({ forwardHeader: "authorization" }), mode: "shadow" })).toBe(
        "mcp.forwardHeader",
      );
    });
  });

  it("has nothing at the metadata address when /mcp has no sign-in", async () => {
    const { url } = await start({ gateway: {} });
    expect(readFileSync(at("agents.yaml"), "utf8")).toContain("billing");
    const answer = await fetch(`${url}/.well-known/oauth-protected-resource/mcp`);
    expect(answer.status).toBe(401);
  });
});
