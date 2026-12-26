import { timingSafeEqual } from "node:crypto";
import { request as httpRequest } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
  AuthorityHttpServer,
  MAX_AUTHORITY_BODY_BYTES,
} from "../../src/http/AuthorityHttpServer.js";
import type { AuthorityAnswer, AuthorityService } from "../../src/authority/AuthorityService.js";

/**
 * The HTTP face of `agentsafe authority`: which route reaches which part of
 * the service, under which key, and what is refused before it does. The
 * service is a recorder here; its own tests hold what it answers.
 */
const KEY = "synthetic-authority-key-0001";
const LOOPBACK = "http://127.0.0.1";

interface Call {
  readonly route: "grant" | "claim" | "receipt" | "evaluate" | "escalation" | "answer";
  readonly body: unknown;
  readonly argument: string | null;
}

let server: AuthorityHttpServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

const CHANNEL = "synthetic-channel-token";

const keyMatches = (presented: Buffer): boolean => {
  const key = Buffer.from(KEY, "utf8");
  return key.length === presented.length && timingSafeEqual(key, presented);
};

async function start(
  options: {
    ready?: () => boolean;
    answer?: AuthorityAnswer;
    fail?: boolean;
    channel?: string | null;
  } = {},
): Promise<{ origin: string; calls: Call[] }> {
  const calls: Call[] = [];
  const answer = options.answer ?? { status: 200, body: { ok: true } };
  const record =
    (route: Call["route"]) =>
    (body: unknown, argument: string | null): Promise<AuthorityAnswer> => {
      calls.push({ route, body, argument });
      return options.fail === true
        ? Promise.reject(new Error("synthetic failure"))
        : Promise.resolve(answer);
    };
  const service = {
    grant: record("grant"),
    claim: record("claim"),
    receipt: record("receipt"),
    evaluate: record("evaluate"),
    escalation: (id: string) => record("escalation")(null, id),
    answer: (id: string, decision: string, approver: string) => {
      calls.push({ route: "answer", body: { decision, approver }, argument: id });
      return Promise.resolve({
        status: 200,
        headers: { "agentsafe-state": "ALLOW", "agentsafe-execution": "GRANT_READY" },
        body: { reason_codes: ["LOCAL_APPROVAL_GRANTED"] },
      });
    },
  } as unknown as AuthorityService;
  const channel = options.channel === undefined ? CHANNEL : options.channel;
  server = new AuthorityHttpServer(service, {
    keyMatches,
    approvalToken: () => channel,
    ...(options.ready === undefined ? {} : { ready: options.ready }),
  });
  const address = await server.listen(0, "127.0.0.1");
  return { origin: `${LOOPBACK}:${String(address.port)}`, calls };
}

interface Reply {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: unknown;
}

function send(
  origin: string,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      `${origin}${path}`,
      { method: options.method ?? "POST", headers: options.headers ?? {} },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: JSON.parse(text) });
        });
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

const authorized = {
  authorization: `Bearer ${KEY}`,
  "content-type": "application/json",
};

describe("the authority's routes", () => {
  it.each([
    ["/v1/authority/grants", "grant", null],
    ["/v1/authority/enforce-and-bind", "grant", null],
    ["/v1/authority/grants/grant-1/claims", "claim", "grant-1"],
    ["/v1/authority/grants/grant%2F2/claims", "claim", "grant/2"],
    ["/v1/authority/grants/%E0%A4%A/claims", "claim", "%E0%A4%A"],
    ["/v1/execution/claim-token", "claim", null],
    ["/v1/authority/grants/grant-3/receipts?x=1", "receipt", "grant-3"],
    ["/v1/execution/finalize-token", "receipt", null],
    ["/v1/protocol/evaluate-decision", "evaluate", null],
  ])("send %s to the %s", async (path, route, argument) => {
    const { origin, calls } = await start({ answer: { status: 201, body: { answered: true } } });
    const reply = await send(origin, path, {
      headers: { ...authorized, "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({ synthetic: true }),
    });
    expect(reply.status).toBe(201);
    expect(reply.body).toEqual({ answered: true });
    expect(reply.headers["cache-control"]).toBe("no-store");
    expect(calls).toEqual([{ route, body: { synthetic: true }, argument }]);
  });

  it("hand a grant the idempotency key the caller sent, and null when there was none", async () => {
    const { origin, calls } = await start();
    await send(origin, "/v1/authority/grants", {
      headers: { ...authorized, "idempotency-key": "intent-1" },
      body: "{}",
    });
    await send(origin, "/v1/authority/grants", { headers: authorized, body: "{}" });
    expect(calls.map((call) => call.argument)).toEqual(["intent-1", null]);
  });

  it("read a held escalation under the key, by GET only", async () => {
    const { origin, calls } = await start();
    const id = "00000000-0000-4000-8000-000000000009";
    const reply = await send(origin, `/v1/authority/escalations/${id}`, {
      method: "GET",
      headers: { authorization: `Bearer ${KEY}` },
    });
    expect(reply).toMatchObject({ status: 200, body: { ok: true } });
    expect(calls).toEqual([{ route: "escalation", body: null, argument: id }]);
    expect(
      await send(origin, `/v1/authority/escalations/${id}`, { headers: authorized, body: "{}" }),
    ).toMatchObject({ status: 405 });
    expect(await send(origin, `/v1/authority/escalations/${id}`, { method: "GET" })).toMatchObject({
      status: 401,
    });
  });
});

describe("agentsafe approve and deny", () => {
  const id = "00000000-0000-4000-8000-000000000009";
  const local = { authorization: `Bearer ${CHANNEL}`, "content-type": "application/json" };

  it.each([
    ["approve", "APPROVE"],
    ["deny", "DENY"],
  ])("%s a hold from this machine with the channel's token", async (answer, decision) => {
    const { origin, calls } = await start();
    const reply = await send(origin, `/_agentsafe/v1/escalations/${id}/${answer}`, {
      headers: local,
      body: JSON.stringify({ approver: "synthetic-approver" }),
    });
    expect(reply).toMatchObject({
      status: 200,
      body: { reason_codes: ["LOCAL_APPROVAL_GRANTED"] },
    });
    expect(reply.headers["agentsafe-execution"]).toBe("GRANT_READY");
    expect(calls).toEqual([
      { body: { approver: "synthetic-approver", decision }, route: "answer", argument: id },
    ]);
  });

  it("refuse another token, a name that cannot be recorded, a GET, and an authority holding nothing", async () => {
    const { origin, calls } = await start();
    const path = `/_agentsafe/v1/escalations/${id}/approve`;
    const wrong = await send(origin, path, {
      headers: { ...local, authorization: `Bearer ${KEY}` },
      body: JSON.stringify({ approver: "synthetic-approver" }),
    });
    expect(wrong).toMatchObject({
      status: 401,
      body: { reason_codes: ["LOCAL_APPROVAL_TOKEN_INVALID"] },
    });
    expect(wrong.headers["www-authenticate"]).toBe("Bearer");
    const unnamed = JSON.stringify({ approver: "a\nb" });
    for (const body of ["{}", "not json", unnamed]) {
      expect(await send(origin, path, { headers: local, body })).toMatchObject({
        status: 400,
        body: { reason_codes: ["LOCAL_APPROVER_INVALID"] },
      });
    }
    expect(await send(origin, path, { method: "GET", headers: local })).toMatchObject({
      status: 405,
    });
    expect(calls).toEqual([]);
    await server?.close();
    const shadow = await start({ channel: null });
    expect(
      await send(shadow.origin, path, {
        headers: local,
        body: JSON.stringify({ approver: "synthetic-approver" }),
      }),
    ).toMatchObject({ status: 409, body: { reason_codes: ["LOCAL_APPROVAL_REFUSED"] } });
  });
});

describe("a request refused before the service", () => {
  it("without a key, or with another key, or with a malformed header", async () => {
    const { origin, calls } = await start();
    const path = "/v1/authority/grants";
    expect(await send(origin, path, { body: "{}" })).toMatchObject({
      status: 401,
      body: { error: "UNAUTHORIZED", message: "Missing API key" },
    });
    for (const header of [`Bearer ${KEY}x`, `Bearer ${KEY.slice(1)}`, `Basic ${KEY}`, "Bearer "]) {
      expect(
        await send(origin, path, { headers: { authorization: header }, body: "{}" }),
      ).toMatchObject({ status: 401, body: { error: "UNAUTHORIZED", message: "Invalid API key" } });
    }
    expect(calls).toEqual([]);
  });

  it("at a path the authority does not serve", async () => {
    const { origin } = await start();
    const reply = await send(origin, "/v1/protocol/dossiers/x", { headers: authorized });
    expect(reply).toMatchObject({ status: 404, body: { error: "NOT_FOUND" } });
  });

  it("with another method than POST", async () => {
    const { origin } = await start();
    const reply = await send(origin, "/v1/authority/grants", {
      method: "GET",
      headers: { authorization: `Bearer ${KEY}` },
    });
    expect(reply).toMatchObject({ status: 405, body: { error: "METHOD_NOT_ALLOWED" } });
  });

  it("whose body is not JSON, or not declared as JSON", async () => {
    const { origin, calls } = await start();
    const path = "/v1/authority/grants";
    expect(
      await send(origin, path, {
        headers: { authorization: `Bearer ${KEY}`, "content-type": "text/plain" },
        body: "{}",
      }),
    ).toMatchObject({ status: 415, body: { error: "UNSUPPORTED_MEDIA_TYPE" } });
    expect(
      await send(origin, path, { headers: { authorization: `Bearer ${KEY}` }, body: "{}" }),
    ).toMatchObject({ status: 415 });
    expect(await send(origin, path, { headers: authorized, body: "{not json" })).toMatchObject({
      status: 400,
      body: { error: "BAD_REQUEST", message: "Invalid request body" },
    });
    expect(calls).toEqual([]);
  });

  it("whose body is larger than the authority reads", async () => {
    const { origin, calls } = await start();
    const reply = await send(origin, "/v1/authority/grants", {
      headers: authorized,
      body: JSON.stringify({ filler: "x".repeat(MAX_AUTHORITY_BODY_BYTES) }),
    });
    expect(reply).toMatchObject({ status: 413, body: { error: "PAYLOAD_TOO_LARGE" } });
    expect(calls).toEqual([]);
  });

  it("answered as an internal error when the service fails, naming nothing of it", async () => {
    const { origin } = await start({ fail: true });
    const reply = await send(origin, "/v1/execution/claim-token", {
      headers: authorized,
      body: "{}",
    });
    expect(reply).toMatchObject({ status: 500, body: { error: "INTERNAL_ERROR" } });
  });
});

describe("health", () => {
  it("is answered without a key", async () => {
    const { origin } = await start();
    expect(await send(origin, "/_agentsafe/healthz", { method: "GET" })).toMatchObject({
      status: 200,
      body: { status: "ok" },
    });
    expect(await send(origin, "/_agentsafe/readyz", { method: "GET" })).toMatchObject({
      status: 200,
      body: { status: "ready" },
    });
  });

  it("says unavailable while the authority cannot decide", async () => {
    const { origin } = await start({ ready: () => false });
    expect(await send(origin, "/_agentsafe/readyz", { method: "GET" })).toMatchObject({
      status: 503,
      body: { status: "unavailable" },
    });
  });
});

describe("listening", () => {
  it("refuses a port that is taken", async () => {
    const first = await start();
    const port = Number(new URL(first.origin).port);
    const second = new AuthorityHttpServer({} as AuthorityService, { keyMatches });
    await expect(second.listen(port, "127.0.0.1")).rejects.toMatchObject({ code: "EADDRINUSE" });
  });
});
