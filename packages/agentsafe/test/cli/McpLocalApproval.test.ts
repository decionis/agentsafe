import { PassThrough } from "node:stream";
import type { IncomingMessage, ServerResponse } from "node:http";
import { describe, expect, it } from "vitest";
import { approvalDirectory, runLocalApproval } from "../../src/cli/LocalApproval.js";
import { runMcp } from "../../src/cli/Mcp.js";
import { CODING_SCENARIO, DemoServer } from "../../src/cli/McpDemo.js";
import type { LocalEscalation } from "../../src/edge/LocalEscalation.js";
import { serveLocalApprovals } from "../../src/http/McpApprovalServer.js";
import { fakeProcess } from "../support/GatewayHarness.js";

/**
 * `agentsafe mcp` on your own policy, served to a client: a held call is
 * answered with `agentsafe approve` or `deny` on this machine, through the
 * same channel file a gateway writes, and an approved call runs once when the
 * agent makes the same call again. The coding demo is your own policy here:
 * the coding preset, signed for the run.
 */
const SCOPED_DELETE = "DELETE FROM users WHERE last_login < '2024-01-01'";

async function until(condition: () => boolean): Promise<void> {
  for (let tick = 0; tick < 600 && !condition(); tick += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  expect(condition()).toBe(true);
}

function agent() {
  const input = new PassThrough();
  const lines: string[] = [];
  let id = 0;
  const call = async (name: string, args: Record<string, unknown>) => {
    id += 1;
    const asked = id;
    input.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: asked, method: "tools/call", params: { name, arguments: args } })}\n`,
    );
    await until(() => lines.some((line) => (JSON.parse(line) as { id: number }).id === asked));
    const line = lines.find((candidate) => (JSON.parse(candidate) as { id: number }).id === asked);
    return (JSON.parse(line as string) as { result: Record<string, unknown> }).result;
  };
  return { streams: { input, output: (line: string) => lines.push(line) }, input, call };
}

const text = (result: Record<string, unknown>): string =>
  (result["content"] as { text: string }[])[0]?.text ?? "";

const holdIdOf = (result: Record<string, unknown>): string =>
  (result["structuredContent"] as { hold: { holdId: string } }).hold.holdId;

function lines(err: readonly string[]): Record<string, unknown>[] {
  return err
    .join("")
    .split("\n")
    .filter((line) => line.startsWith("{"))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

const fieldsOf = (line: Record<string, unknown>): Record<string, unknown> =>
  (line["fields"] as Record<string, unknown> | undefined) ?? line;

async function serve(options: { mode?: string } = {}) {
  const server = new DemoServer(CODING_SCENARIO);
  const client = agent();
  const io = fakeProcess({ env: { AGENTSAFE_HOME: "/state" }, fetch });
  await runMcp(
    io,
    [
      "--demo",
      "--scenario",
      "coding",
      ...(options.mode === undefined ? [] : ["--mode", options.mode]),
    ],
    { agent: client.streams, demoServer: () => server },
  );
  return { server, client, io };
}

describe("agentsafe mcp: an operator on this machine answers your own policy's holds", () => {
  it("holds the call, names its hold id to the model, and runs it once after agentsafe approve", async () => {
    const { server, client, io } = await serve();
    expect(lines(io.err)[0]).toMatchObject({ event: "MCP_STARTED", escalation: "LOCAL" });
    const channels = [...io.stored.keys()].filter((key) =>
      key.startsWith(`${approvalDirectory(io)}/`),
    );
    expect(channels).toHaveLength(1);
    expect(io.stored.get(channels[0] as string)?.mode ?? 0o600).toBe(0o600);

    const first = await client.call("execute_sql", { sql: SCOPED_DELETE });
    const holdId = holdIdOf(first);
    expect(holdId).toMatch(/^[0-9a-f-]{36}$/);
    expect(first["structuredContent"]).toMatchObject({
      verdict: "ESCALATE",
      executed: false,
      retry: "after-approval",
      approver: "local",
      hold: { resumable: true, holdId },
    });
    expect(text(first)).toContain(`\`agentsafe approve ${holdId}\``);
    expect(text(first)).toContain(`\`agentsafe deny ${holdId}\``);

    // Before an answer, the same call is still held.
    const waiting = await client.call("execute_sql", { sql: SCOPED_DELETE });
    expect(text(waiting)).toMatch(/^Still not run: /);
    expect(server.received).toEqual([]);

    await runLocalApproval(io, [holdId, "--as", "synthetic-reviewer"], "approve");
    expect(io.exits.at(-1)).toBe(0);
    expect(io.out.at(-1)).toBe(
      `Approved by synthetic-reviewer: ${holdId} runs once when the agent makes the same call again.\n`,
    );
    // Nothing ran at the answer.
    expect(server.received).toEqual([]);
    await runLocalApproval(io, [holdId, "--json"], "approve");
    expect(io.exits.at(-1)).toBe(1);
    expect(JSON.parse(io.out.at(-1) ?? "{}")).toMatchObject({
      status: 409,
      reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"],
    });

    const ran = await client.call("execute_sql", { sql: SCOPED_DELETE });
    expect(text(ran)).toBe(`Ran: ${SCOPED_DELETE}. Synthetic: no database exists.`);
    expect(server.received).toEqual([{ name: "execute_sql", arguments: { sql: SCOPED_DELETE } }]);

    // Once: the same call again is a new decision, held again.
    const again = await client.call("execute_sql", { sql: SCOPED_DELETE });
    expect(holdIdOf(again)).not.toBe(holdId);
    expect(server.received).toHaveLength(1);

    const events = lines(io.err).map(fieldsOf);
    expect(events).toContainEqual(
      expect.objectContaining({
        event: "LOCAL_APPROVAL",
        hold_id: holdId,
        decision: "APPROVED",
        approver: "synthetic-reviewer",
        verified: false,
      }),
    );

    client.input.end();
    await until(() => io.exits.includes(0) && io.exits.length > 2);
    expect(channels.some((key) => io.stored.has(key))).toBe(false);
  });

  it("refuses a denied call when the agent makes it again, and runs nothing", async () => {
    const { server, client, io } = await serve();
    const sql = "DELETE FROM users WHERE id = 7";
    const held = await client.call("execute_sql", { sql });
    await runLocalApproval(io, [holdIdOf(held)], "deny");
    expect(io.exits.at(-1)).toBe(0);
    expect(io.out.at(-1)).toContain("was refused; nothing ran");
    const refused = await client.call("execute_sql", { sql });
    expect(refused["structuredContent"]).toMatchObject({
      verdict: "BLOCK",
      executed: false,
      reason: "LOCAL_APPROVAL_DENIED",
      retry: "never",
    });
    expect(server.received).toEqual([]);
    client.input.end();
  });

  it("opens no channel in shadow, where nothing is held", async () => {
    const { client, io } = await serve({ mode: "shadow" });
    expect(lines(io.err)[0]).toMatchObject({ event: "MCP_STARTED", escalation: "NONE" });
    expect([...io.stored.keys()].some((key) => key.startsWith(approvalDirectory(io)))).toBe(false);
    client.input.end();
  });

  it("tells the model nobody can approve when the channel cannot be opened", async () => {
    const server = new DemoServer(CODING_SCENARIO);
    const client = agent();
    const io = fakeProcess({ env: { AGENTSAFE_HOME: "/state" } });
    await runMcp(io, ["--demo", "--scenario", "coding"], {
      agent: client.streams,
      demoServer: () => server,
      approvals: async () => {
        throw new Error("synthetic listen failure");
      },
    });
    const started = lines(io.err);
    expect(started[0]).toMatchObject({ event: "LOCAL_APPROVAL_UNAVAILABLE" });
    expect(started[1]).toMatchObject({ event: "MCP_STARTED", escalation: "NONE" });
    const held = await client.call("execute_sql", { sql: SCOPED_DELETE });
    expect(held["structuredContent"]).toMatchObject({
      approver: "none",
      retry: "never",
    });
    expect(text(held)).toContain("nobody can approve it in this mode yet");
    client.input.end();
  });
});

describe("the approval listener agentsafe mcp serves", () => {
  type Handler = (request: IncomingMessage, response: ServerResponse) => void;

  function request(
    method: string,
    url: string,
    options: { authorization?: string; body?: string; remote?: string } = {},
  ): IncomingMessage {
    const stream = new PassThrough();
    Object.assign(stream, {
      method,
      url,
      headers: options.authorization === undefined ? {} : { authorization: options.authorization },
      socket: { remoteAddress: options.remote ?? "127.0.0.1" },
    });
    queueMicrotask(() => stream.end(options.body ?? ""));
    return stream as unknown as IncomingMessage;
  }

  function response() {
    const answer: { status?: number; headers: Record<string, unknown>; body?: string } = {
      headers: {},
    };
    const done = new Promise<typeof answer>((resolve) => {
      Object.assign(answer, {
        setHeader: (name: string, value: string) => {
          answer.headers[name] = value;
        },
        writeHead: (status: number, headers: Record<string, unknown>) => {
          answer.status = status;
          Object.assign(answer.headers, headers);
        },
        end: (body: string) => {
          answer.body = body;
          resolve(answer);
        },
      });
    });
    return { response: answer as unknown as ServerResponse, done };
  }

  async function ask(handler: Handler, incoming: IncomingMessage) {
    const { response: outgoing, done } = response();
    handler(incoming, outgoing);
    const answer = await done;
    return { ...answer, json: JSON.parse(answer.body ?? "{}") as Record<string, unknown> };
  }

  const HOLD = "11111111-1111-4111-8111-111111111111";
  const route = `/_agentsafe/v1/escalations/${HOLD}/approve`;

  async function listening() {
    let handler: Handler | null = null;
    let closed = 0;
    let atOpen: Awaited<ReturnType<typeof ask>> | null = null;
    const escalation = {
      answer: () => ({
        status: 404,
        state: "ERROR",
        execution: "NOT_FORWARDED",
        body: { reason_codes: ["ESCALATION_NOT_HELD"] },
      }),
    } as unknown as LocalEscalation;
    const served = await serveLocalApprovals(
      escalation,
      (port) => {
        expect(port).toBe(4321);
        return { token: "synthetic-token", close: () => (closed += 1) };
      },
      async (handle) => {
        handler = handle;
        // Asked before the channel file exists: only "starting".
        atOpen = await ask(handle, request("POST", route, { authorization: "Bearer x" }));
        return { port: 4321, close: () => (closed += 1) };
      },
    );
    return {
      handler: handler as unknown as Handler,
      atOpen: atOpen as unknown as Awaited<ReturnType<typeof ask>>,
      close: () => served.close(),
      closed: () => closed,
    };
  }

  it("answers nothing until the channel is open, then only a loopback peer with the token", async () => {
    const { handler, atOpen, close, closed } = await listening();
    expect(atOpen).toMatchObject({
      status: 503,
      json: { reason_codes: ["LOCAL_APPROVAL_STARTING"] },
    });
    const bearer = "Bearer synthetic-token";
    expect(await ask(handler, request("GET", route, { authorization: bearer }))).toMatchObject({
      status: 404,
      json: { reason_codes: ["NOT_FOUND"] },
    });
    expect(
      await ask(
        handler,
        request("POST", "/_agentsafe/v1/escalations/x/approve", { authorization: bearer }),
      ),
    ).toMatchObject({ status: 404 });
    expect(
      await ask(handler, request("POST", route, { authorization: bearer, remote: "198.51.100.7" })),
    ).toMatchObject({ status: 403, json: { reason_codes: ["LOCAL_APPROVAL_NOT_LOCAL"] } });
    expect(
      await ask(
        handler,
        request("POST", route, { authorization: bearer, remote: "::ffff:127.0.0.1" }),
      ),
    ).toMatchObject({ status: 400 });
    expect(
      await ask(handler, request("POST", route, { authorization: "Bearer wrong" })),
    ).toMatchObject({
      status: 401,
      headers: { "www-authenticate": "Bearer" },
      json: { reason_codes: ["LOCAL_APPROVAL_TOKEN_INVALID"] },
    });
    expect(
      await ask(handler, request("POST", route, { authorization: bearer, body: "{" })),
    ).toMatchObject({ status: 400, json: { reason_codes: ["LOCAL_APPROVER_INVALID"] } });
    expect(
      await ask(
        handler,
        request("POST", route, {
          authorization: bearer,
          body: JSON.stringify({ approver: "x".repeat(2_000) }),
        }),
      ),
    ).toMatchObject({ status: 413, json: { reason_codes: ["BODY_TOO_LARGE"] } });
    expect(
      await ask(
        handler,
        request("POST", route, {
          authorization: bearer,
          body: JSON.stringify({ approver: "synthetic" }),
        }),
      ),
    ).toMatchObject({
      status: 404,
      headers: { "agentsafe-state": "ERROR", "agentsafe-execution": "NOT_FORWARDED" },
      json: { reason_codes: ["ESCALATION_NOT_HELD"] },
    });
    close();
    expect(closed()).toBe(2);
  });

  it("closes the listener when the channel file cannot be written", async () => {
    let closed = 0;
    await expect(
      serveLocalApprovals(
        {} as LocalEscalation,
        () => {
          throw new Error("synthetic write failure");
        },
        async () => ({ port: 4321, close: () => (closed += 1) }),
      ),
    ).rejects.toThrow("synthetic write failure");
    expect(closed).toBe(1);
  });
});
