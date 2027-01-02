import { createServer, type Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Gateway } from "../../src/gateway/Gateway.js";
import {
  IssuerSubjectVerifier,
  SubjectSessions,
  TOKEN_EXCHANGE_GRANT,
  type SubjectTokenVerifier,
} from "../../src/gateway/SubjectSessions.js";
import { JwtError, WorkloadJwtVerifier } from "../../src/identity/WorkloadJwtVerifier.js";
import { collectedIo, LOOPBACK_ORIGIN, testConfig } from "../support/GatewayHarness.js";

const JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";

/** A verifier that names the token itself as the subject, and refuses "bad". */
const echo = (expiresAt: number): SubjectTokenVerifier => ({
  verify: async (token) => {
    if (token === "bad") throw new JwtError("JWT_EXPIRED");
    if (token === "odd") throw new Error("not a JwtError");
    return { subject: token, expiresAt };
  },
});

const form = (token: string, extra: Record<string, string> = {}): URLSearchParams =>
  new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT,
    subject_token: token,
    subject_token_type: JWT_TYPE,
    ...extra,
  });

describe("SubjectSessions", () => {
  it("holds a session no longer than the token, and no longer than its own lifetime", async () => {
    let now = 1_000_000;
    const sessions = new SubjectSessions(echo(now + 120_000), {
      ttlSeconds: 900,
      clock: () => now,
    });
    const answer = await sessions.exchange(form("C-1"));
    if (answer.status !== 200) throw new Error("expected a session");
    expect(answer.body.expires_in).toBe(120);
    expect(answer.session).toMatchObject({ subject: "C-1", expiresAt: now + 120_000 });
    expect(answer.session.id).toMatch(/^sha256:[0-9a-f]{12}$/);
    expect(await sessions.resolve({ "agentsafe-session": answer.body.access_token })).toMatchObject(
      {
        subject: "C-1",
      },
    );
    expect(sessions.size).toBe(1);
    now += 120_000;
    expect(await sessions.resolve({ "agentsafe-session": answer.body.access_token })).toBe(
      "SUBJECT_SESSION_INVALID",
    );
    expect(sessions.size).toBe(0);
  });

  it("replaces a token's session when the token is exchanged again, so one token cannot fill it", async () => {
    const sessions = new SubjectSessions(echo(Date.now() + 600_000), {
      ttlSeconds: 900,
      clock: () => Date.now(),
      maxSessions: 2,
    });
    const first = await sessions.exchange(form("C-1"));
    const again = await sessions.exchange(form("C-1"));
    if (first.status !== 200 || again.status !== 200) throw new Error("expected sessions");
    expect(sessions.size).toBe(1);
    expect(await sessions.resolve({ "agentsafe-session": first.body.access_token })).toBe(
      "SUBJECT_SESSION_INVALID",
    );
    expect(await sessions.resolve({ "agentsafe-session": again.body.access_token })).toMatchObject({
      subject: "C-1",
    });
    for (let index = 0; index < 5; index += 1) await sessions.exchange(form("C-1"));
    expect(sessions.size).toBe(1);
    // Another token still gets a session of its own.
    expect((await sessions.exchange(form("C-2"))).status).toBe(200);
    expect(sessions.size).toBe(2);
  });

  it("refuses past its capacity rather than drop a session, and names a refusal by code", async () => {
    const sessions = new SubjectSessions(echo(Date.now() + 600_000), {
      ttlSeconds: 900,
      clock: () => Date.now(),
      maxSessions: 1,
    });
    expect((await sessions.exchange(form("C-1"))).status).toBe(200);
    expect(await sessions.exchange(form("C-2"))).toMatchObject({
      status: 503,
      body: { error: "temporarily_unavailable", error_description: "SESSION_CAPACITY_EXCEEDED" },
    });
    expect(await sessions.exchange(form("bad"))).toMatchObject({
      body: { error: "invalid_request", error_description: "JWT_EXPIRED" },
    });
    expect(await sessions.exchange(form("odd"))).toMatchObject({
      body: { error_description: "JWT_INVALID" },
    });
    expect(
      await sessions.exchange(form("C-3", { requested_token_type: "urn:x:other" })),
    ).toMatchObject({ body: { error_description: "REQUESTED_TOKEN_TYPE_UNSUPPORTED" } });
    const twice = form("C-3");
    twice.append("subject_token", "C-4");
    expect(await sessions.exchange(twice)).toMatchObject({
      body: { error_description: "SUBJECT_TOKEN_MISSING" },
    });
  });

  it("takes the provider's token per request, refusing one that does not verify or has expired", async () => {
    const live = new SubjectSessions(echo(Date.now() + 60_000), {
      ttlSeconds: 900,
      clock: () => Date.now(),
    });
    expect(await live.resolve({})).toBeNull();
    expect(await live.resolve({ "agentsafe-subject-token": "C-9" })).toMatchObject({
      subject: "C-9",
    });
    expect(await live.resolve({ "agentsafe-subject-token": "bad" })).toBe("SUBJECT_TOKEN_INVALID");
    expect(await live.resolve({ "agentsafe-subject-token": " " })).toBe("SUBJECT_TOKEN_INVALID");
    const stale = new SubjectSessions(echo(Date.now() - 1), {
      ttlSeconds: 900,
      clock: () => Date.now(),
    });
    expect(await stale.resolve({ "agentsafe-subject-token": "C-9" })).toBe("SUBJECT_TOKEN_INVALID");
  });
});

describe("who acts for the subject", () => {
  it("is held with the session, by exchange and per request", async () => {
    const delegated: SubjectTokenVerifier = {
      verify: async (token) => ({
        subject: token,
        actor: "synthetic-agent-app",
        actorChain: ["synthetic-agent-app", "synthetic-orchestrator"],
        expiresAt: Date.now() + 60_000,
      }),
    };
    const sessions = new SubjectSessions(delegated, { ttlSeconds: 900, clock: () => Date.now() });
    const answer = await sessions.exchange(form("synthetic-user-1"));
    if (answer.status !== 200) throw new Error("expected a session");
    expect(answer.session).toMatchObject({
      subject: "synthetic-user-1",
      actor: "synthetic-agent-app",
      actorChain: ["synthetic-agent-app", "synthetic-orchestrator"],
    });
    expect(await sessions.resolve({ "agentsafe-session": answer.body.access_token })).toMatchObject(
      { subject: "synthetic-user-1", actor: "synthetic-agent-app" },
    );
    expect(await sessions.resolve({ "agentsafe-subject-token": "synthetic-user-2" })).toMatchObject(
      {
        subject: "synthetic-user-2",
        actor: "synthetic-agent-app",
        actorChain: ["synthetic-agent-app", "synthetic-orchestrator"],
      },
    );
    // A token that names no actor gives a session with none.
    const plain = new SubjectSessions(echo(Date.now() + 60_000), {
      ttlSeconds: 900,
      clock: () => Date.now(),
    });
    const alone = await plain.resolve({ "agentsafe-subject-token": "synthetic-user-3" });
    expect(alone).not.toHaveProperty("actor");
    expect(alone).not.toHaveProperty("actorChain");
    // A verifier that names an actor but no chain gives neither: both, or none.
    const half = new SubjectSessions(
      {
        verify: async (token) => ({
          subject: token,
          actor: "synthetic-agent-app",
          expiresAt: Date.now() + 60_000,
        }),
      },
      { ttlSeconds: 900, clock: () => Date.now() },
    );
    const partial = await half.resolve({ "agentsafe-subject-token": "synthetic-user-4" });
    expect(partial).not.toHaveProperty("actor");
    expect(partial).not.toHaveProperty("actorChain");
  });
});

describe("IssuerSubjectVerifier", () => {
  it("reads the subject from the configured claim, a number as its decimal string", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256" };
    const jwt = new WorkloadJwtVerifier({
      audiences: ["agentsafe-gateway"],
      keys: { keys: [jwk] },
      clockToleranceSeconds: 0,
    });
    const sign = (claims: Record<string, unknown>): Promise<string> =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "ES256", kid: "k1" })
        .setIssuer("https://login.example/synthetic")
        .setAudience("agentsafe-gateway")
        .setSubject("synthetic-user")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
    const verifier = new IssuerSubjectVerifier(jwt, "https://login.example/synthetic", "customer");
    expect((await verifier.verify(await sign({ customer: 10000 }))).subject).toBe("10000");
    await expect(verifier.verify(await sign({ customer: "x".repeat(201) }))).rejects.toThrow(
      "JWT_SUBJECT_UNKNOWN",
    );
    await expect(verifier.verify(await sign({ customer: true }))).rejects.toThrow(
      "JWT_SUBJECT_UNKNOWN",
    );
  });

  it("reads RFC 8693's act claim as who acts for the subject, and refuses one it cannot read", async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k2", alg: "RS256" };
    const jwt = new WorkloadJwtVerifier({
      audiences: ["agentsafe-gateway"],
      keys: { keys: [jwk] },
      clockToleranceSeconds: 0,
    });
    // The shape an agent platform issues for an agent acting for a person:
    // the person as sub, the agent application in act.
    const sign = (claims: Record<string, unknown>): Promise<string> =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "RS256", kid: "k2", typ: "at+jwt" })
        .setIssuer("https://synthetic-zone.idp.example")
        .setAudience("agentsafe-gateway")
        .setSubject("synthetic-user-1")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
    const verifier = new IssuerSubjectVerifier(jwt, "https://synthetic-zone.idp.example", "sub");
    const delegated = await verifier.verify(
      await sign({
        sub_profile: "user",
        act: { sub: "synthetic-agent-app", sub_profile: "app" },
      }),
    );
    expect(delegated).toMatchObject({
      subject: "synthetic-user-1",
      actor: "synthetic-agent-app",
      actorChain: ["synthetic-agent-app"],
    });
    // The outermost act is the one acting now; each nested one is the one before.
    const chained = await verifier.verify(
      await sign({ act: { sub: "synthetic-agent-b", act: { sub: "synthetic-agent-a" } } }),
    );
    expect(chained.actor).toBe("synthetic-agent-b");
    expect(chained.actorChain).toEqual(["synthetic-agent-b", "synthetic-agent-a"]);
    const nest = (subs: string[]): Record<string, unknown> =>
      subs.reduceRight<Record<string, unknown> | null>(
        (inner, sub) => (inner === null ? { sub } : { sub, act: inner }),
        null,
      ) ?? {};
    // Four levels, the links a delegated grant chain may have, and no more.
    expect(
      (await verifier.verify(await sign({ act: nest(["d", "c", "b", "a"]) }))).actorChain,
    ).toEqual(["d", "c", "b", "a"]);
    await expect(
      verifier.verify(await sign({ act: nest(["e", "d", "c", "b", "a"]) })),
    ).rejects.toThrow("JWT_ACTOR_INVALID");
    // A nested level is read as strictly as the outermost.
    for (const inner of ["synthetic-agent-a", null, {}, { sub: 7 }, { sub: "a".repeat(201) }]) {
      await expect(
        verifier.verify(await sign({ act: { sub: "synthetic-agent-b", act: inner } })),
        JSON.stringify(inner),
      ).rejects.toThrow("JWT_ACTOR_INVALID");
    }
    const plain = await verifier.verify(await sign({}));
    expect(plain).not.toHaveProperty("actor");
    expect(plain).not.toHaveProperty("actorChain");
    for (const act of [
      "synthetic-agent-app",
      ["synthetic-agent-app"],
      null,
      {},
      { sub: 7 },
      { sub: "" },
      { sub: "a".repeat(201) },
    ]) {
      await expect(verifier.verify(await sign({ act })), JSON.stringify(act)).rejects.toThrow(
        "JWT_ACTOR_INVALID",
      );
    }
    expect(
      (await verifier.verify(await sign({ act: { sub: "a".repeat(200) } }))).actor,
    ).toHaveLength(200);
  });
});

describe("the task a token was issued in", () => {
  const claims = { task_basis: "human", txn: "synthetic-task-1" };

  async function verifierWith(taskClaims?: boolean) {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwt = new WorkloadJwtVerifier({
      audiences: ["agentsafe-gateway"],
      keys: { keys: [{ ...(await exportJWK(publicKey)), kid: "k3", alg: "ES256" }] },
      clockToleranceSeconds: 0,
    });
    const issuer = "https://login.example/synthetic";
    const iat = Math.floor(Date.now() / 1_000);
    const verifier = new IssuerSubjectVerifier(jwt, issuer, "sub", taskClaims);
    return {
      iat,
      read: async (extra: Record<string, unknown>) =>
        await verifier.verify(
          await new SignJWT(extra)
            .setProtectedHeader({ alg: "ES256", kid: "k3" })
            .setIssuer(issuer)
            .setAudience("agentsafe-gateway")
            .setSubject("synthetic-user-1")
            .setIssuedAt(iat)
            .setExpirationTime("5m")
            .sign(privateKey),
        ),
    };
  }

  it("is read only from an issuer the operator trusts to say", async () => {
    const trusted = await verifierWith(true);
    for (const basis of ["human", "schedule", "agent"]) {
      expect(
        (await trusted.read({ ...claims, task_basis: basis, task_iat: trusted.iat - 720 })).task,
      ).toEqual({ basis, txn: "synthetic-task-1", createdAt: trusted.iat - 720 });
    }
    for (const setting of [undefined, false]) {
      const untrusted = await verifierWith(setting);
      expect(await untrusted.read({ ...claims, task_iat: untrusted.iat })).not.toHaveProperty(
        "task",
      );
    }
  });

  it("is left unstated, and the token still accepted, when a claim is missing or malformed", async () => {
    const { iat, read } = await verifierWith(true);
    const whole = { ...claims, task_iat: iat };
    for (const wrong of [
      { task_basis: undefined },
      { task_basis: "Human" },
      { task_basis: ["human"] },
      { txn: undefined },
      { txn: "" },
      { txn: 7 },
      { txn: "t".repeat(201) },
      { task_iat: undefined },
      { task_iat: String(iat) },
      { task_iat: null },
      { task_iat: -1 },
      { task_iat: iat + 1 },
    ]) {
      const verified = await read({ ...whole, ...wrong });
      expect(verified.subject).toBe("synthetic-user-1");
      expect(verified, JSON.stringify(wrong)).not.toHaveProperty("task");
    }
    // The bounds themselves stand: created with the token, at the epoch, the longest txn.
    expect((await read(whole)).task?.createdAt).toBe(iat);
    expect((await read({ ...whole, task_iat: 0 })).task?.createdAt).toBe(0);
    expect((await read({ ...whole, txn: "t".repeat(200) })).task?.txn).toHaveLength(200);
  });

  it("is held with the session, by exchange and per request", async () => {
    const task = { basis: "human", txn: "synthetic-task-1", createdAt: 1_000 };
    const sessions = new SubjectSessions(
      { verify: async (token) => ({ subject: token, task, expiresAt: Date.now() + 60_000 }) },
      { ttlSeconds: 900, clock: () => Date.now() },
    );
    const answer = await sessions.exchange(form("synthetic-user-1"));
    if (answer.status !== 200) throw new Error("expected a session");
    expect(await sessions.resolve({ "agentsafe-session": answer.body.access_token })).toMatchObject(
      { task },
    );
    expect(await sessions.resolve({ "agentsafe-subject-token": "synthetic-user-2" })).toMatchObject(
      { task },
    );
    const plain = new SubjectSessions(echo(Date.now() + 60_000), {
      ttlSeconds: 900,
      clock: () => Date.now(),
    });
    expect(
      await plain.resolve({ "agentsafe-subject-token": "synthetic-user-3" }),
    ).not.toHaveProperty("task");
  });
});

describe("the identity provider's key set by address", () => {
  let server: Server;
  let jwksUrl = "";
  let served = "";
  beforeAll(async () => {
    const { publicKey } = await generateKeyPair("ES256");
    served = JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "k1" }] });
    server = createServer((request, response) => {
      response.writeHead(request.url === "/jwks" ? 200 : 404, {
        "content-type": "application/json",
      });
      response.end(request.url === "/jwks" ? served : "{}");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    jwksUrl = `${LOOPBACK_ORIGIN}:${typeof address === "object" && address !== null ? address.port : 0}`;
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const config = (path: string) =>
    testConfig("http://127.0.0.1:1", {
      env: { DECIONIS_ALLOW_INSECURE_LOOPBACK: "true" },
      file: {
        version: 1,
        subject: {
          issuer: "https://login.example/synthetic",
          audience: "agentsafe-gateway",
          jwksUrl: `${jwksUrl}${path}`,
        },
      },
    });

  it("is fetched at start through the guarded egress when there is no file", async () => {
    const gateway = await Gateway.create(config("/jwks"), {
      env: {},
      io: collectedIo(),
      version: "9.9.9",
    });
    expect((await gateway.exchange(new URLSearchParams({ grant_type: "password" }))).status).toBe(
      400,
    );
    await gateway.close();
  });

  it("refuses to start, by name, when it cannot be fetched", async () => {
    await expect(
      Gateway.create(config("/missing"), { env: {}, io: collectedIo(), version: "9.9.9" }),
    ).rejects.toThrow(/^JWKS_UNAVAILABLE: subject\.jwksUrl \(http:.*\): HTTP_404$/);
  });

  it("answers the exchange with not found on a gateway that pins no subject", async () => {
    const gateway = await Gateway.create(testConfig("http://127.0.0.1:1"), {
      env: {},
      io: collectedIo(),
      version: "9.9.9",
    });
    const answer = await gateway.exchange(new URLSearchParams());
    expect(answer.status).toBe(404);
    expect(JSON.parse(answer.body.toString("utf8"))).toEqual({
      error: "invalid_request",
      error_description: "SUBJECT_NOT_CONFIGURED",
    });
    await gateway.close();
  });
});
