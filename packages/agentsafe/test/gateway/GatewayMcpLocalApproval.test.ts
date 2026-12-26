import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import {
  collectedIo,
  LOOPBACK_ORIGIN,
  TENANT_KEY,
  TENANT_KEY_DIGEST,
  testConfig,
  type CollectedIo,
} from "../support/GatewayHarness.js";
import { startHttpUpstream } from "../adapters/mcp/McpHttpUpstream.js";

/**
 * `/mcp` on your own policy, enforced: a tool call the policy escalates is
 * held for an operator on this machine, as `agentsafe mcp` holds one on
 * stdio. The model is told the hold's id; `agentsafe approve` answers through
 * the gateway's loopback route; the same call, made again in the same agent
 * session, runs once on a local single-use grant bound to the held intent.
 * Without the approval channel, the model is told nobody here can approve it.
 */
const CREDENTIAL_HEADER = "x-billing-credential";
const CREDENTIAL_VALUE = "synthetic-billing-credential";
const UPSTREAM = `${LOOPBACK_ORIGIN}:1`;
const TOKEN = "synthetic-local-approval-token-0002";

const PROFILE = {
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
};

let directory = "";
let profileFile = "";
let credentialFile = "";
let bundleFile = "";
let jwksFile = "";

beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), "agentsafe-gateway-mcp-local-"));
  profileFile = join(directory, "billing.mcp.json");
  writeFileSync(profileFile, JSON.stringify(PROFILE));
  credentialFile = join(directory, "billing.credential");
  writeFileSync(credentialFile, CREDENTIAL_VALUE);
  chmodSync(credentialFile, 0o600);
  const operator = policySigningKey(newPolicyKeyPem());
  jwksFile = join(directory, "policy.jwks.json");
  writeFileSync(jwksFile, JSON.stringify(policyJwks(operator)));
  bundleFile = join(directory, "policy.jws");
  writeFileSync(
    bundleFile,
    signPolicy({
      // Over 10,000 waits for a person; over 100,000 is refused.
      policy: readPolicyFile(starterPolicy()),
      key: operator,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    }).token,
  );
});
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

type ToolAnswer = {
  result: {
    isError?: boolean;
    content: { type: string; text: string }[];
    structuredContent?: Record<string, unknown> & {
      hold?: Record<string, unknown> & { holdId?: string };
    };
  };
};

describe("/mcp on your own policy, answered with agentsafe approve", () => {
  let upstream: Awaited<ReturnType<typeof startHttpUpstream>>;
  let gateway: Gateway;
  let server: GatewayHttpServer;
  let io: CollectedIo;
  let origin = "";

  async function build(options: { mode?: "enforcement" | "shadow"; approvable?: boolean } = {}) {
    upstream = await startHttpUpstream({
      required: { header: CREDENTIAL_HEADER, value: CREDENTIAL_VALUE },
    });
    io = collectedIo();
    gateway = await Gateway.create(
      testConfig(UPSTREAM, {
        flags: {
          mode: options.mode ?? "enforcement",
          policyBundle: bundleFile,
          trustJwks: jwksFile,
        },
        file: {
          version: 1,
          gateway: { tenantKeyDigests: [TENANT_KEY_DIGEST] },
          mcp: {
            upstream: upstream.url,
            profile: profileFile,
            upstreamCredential: { header: CREDENTIAL_HEADER, file: credentialFile },
          },
        },
      }),
      { env: {}, io },
    );
    if (options.approvable !== false) gateway.allowLocalApproval(TOKEN);
    server = new GatewayHttpServer(gateway);
    origin = `${LOOPBACK_ORIGIN}:${(await server.listen(0, "127.0.0.1")).port}`;
  }

  async function initialize(): Promise<Record<string, string>> {
    const answer = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "agentsafe-tenant-key": TENANT_KEY,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18" },
      }),
    });
    expect(answer.status).toBe(200);
    return {
      "mcp-session-id": answer.headers.get("mcp-session-id") ?? "",
      "mcp-protocol-version": "2025-06-18",
    };
  }

  async function refund(session: Record<string, string>, amountMinor: number) {
    const answer = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "agentsafe-tenant-key": TENANT_KEY,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...session,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "refund_payment", arguments: { paymentId: "p-1", amountMinor } },
      }),
    });
    return (await answer.json()) as ToolAnswer;
  }

  async function decide(holdId: string, action: "approve" | "deny") {
    const response = await fetch(`${origin}/_agentsafe/v1/escalations/${holdId}/${action}`, {
      method: "POST",
      headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({ approver: "synthetic-operator" }),
    });
    return {
      status: response.status,
      state: response.headers.get("agentsafe-state"),
      execution: response.headers.get("agentsafe-execution"),
      body: (await response.json()) as Record<string, unknown>,
    };
  }

  function chained(event: string): Record<string, unknown>[] {
    return io.out
      .filter((line) => line.includes(`"event":"${event}"`))
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  }

  async function held(session: Record<string, string>, amountMinor: number): Promise<string> {
    const answer = await refund(session, amountMinor);
    expect(answer.result.isError).toBe(true);
    expect(answer.result.structuredContent).toMatchObject({
      verdict: "ESCALATE",
      retry: "after-approval",
      approver: "local",
      hold: { resumable: true, holdId: expect.any(String) },
    });
    const holdId = answer.result.structuredContent?.hold?.holdId as string;
    expect(answer.result.content[0]?.text).toContain(`agentsafe approve ${holdId}`);
    return holdId;
  }

  afterEach(async () => {
    await server.close(10);
    await gateway.close();
    await upstream.close();
  });

  it("holds an escalated call, and runs the same call once after one approval", async () => {
    await build();
    const session = await initialize();
    const holdId = await held(session, 50_000);
    expect(upstream.calls).toHaveLength(0);

    const waiting = await refund(session, 50_000);
    expect(waiting.result.structuredContent).toMatchObject({
      verdict: "ESCALATE",
      reason: "LOCAL_APPROVAL_PENDING",
    });
    expect(upstream.calls).toHaveLength(0);

    expect(await decide(holdId, "approve")).toMatchObject({
      status: 200,
      state: "ALLOW",
      execution: "AWAITING_CALL",
      body: { reason_codes: ["LOCAL_APPROVAL_GRANTED"], intent_id: holdId },
    });
    expect(upstream.calls).toHaveLength(0);

    const ran = await refund(session, 50_000);
    expect(ran.result).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(upstream.calls).toHaveLength(1);

    // The approval is spent: the same call again is a new action, held again.
    const next = await held(session, 50_000);
    expect(next).not.toBe(holdId);
    expect(upstream.calls).toHaveLength(1);

    expect(await decide(holdId, "approve")).toMatchObject({
      status: 409,
      execution: "NOT_FORWARDED",
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"], decision: "APPROVED" },
    });
    expect(chained("LOCAL_APPROVAL")).toEqual([
      expect.objectContaining({
        stream: "agent-safe.gateway-events/1",
        hold_id: holdId,
        decision: "APPROVED",
        approver: "synthetic-operator",
        approver_kind: "LOCAL_OPERATOR",
        verified: false,
      }),
    ]);
    expect(chained("MCP_CALL").at(-2)).toMatchObject({
      verdict: "ALLOW",
      executed: true,
      resumed: true,
    });
  });

  it("does not carry an approval over to a call with a changed argument", async () => {
    await build();
    const session = await initialize();
    const holdId = await held(session, 50_000);
    await decide(holdId, "approve");
    const changed = await held(session, 60_000);
    expect(changed).not.toBe(holdId);
    expect(upstream.calls).toHaveLength(0);
  });

  it("refuses the same call after a denial, and never runs it", async () => {
    await build();
    const session = await initialize();
    const holdId = await held(session, 50_000);
    expect(await decide(holdId, "deny")).toMatchObject({
      status: 403,
      state: "BLOCK",
      body: { reason_codes: ["LOCAL_APPROVAL_DENIED"] },
    });
    const refused = await refund(session, 50_000);
    expect(refused.result.structuredContent).toMatchObject({
      verdict: "BLOCK",
      reason: "LOCAL_APPROVAL_DENIED",
      retry: "never",
    });
    expect(upstream.calls).toHaveLength(0);
  });

  it("keeps a hold to the agent session that made the call", async () => {
    await build();
    const holdId = await held(await initialize(), 50_000);
    await decide(holdId, "approve");
    const elsewhere = await held(await initialize(), 50_000);
    expect(elsewhere).not.toBe(holdId);
    expect(upstream.calls).toHaveLength(0);
  });

  it("answers an id it does not hold as not held", async () => {
    await build();
    expect(await decide("00000000-0000-4000-8000-000000000009", "approve")).toMatchObject({
      status: 404,
      body: { reason_codes: ["ESCALATION_NOT_HELD"] },
    });
  });

  it("tells the model nobody here can approve when no approval channel is open", async () => {
    await build({ approvable: false });
    const answer = await refund(await initialize(), 50_000);
    expect(answer.result.structuredContent).toMatchObject({
      verdict: "ESCALATE",
      reason: "ESCALATION_NOT_RESUMABLE",
      retry: "never",
      approver: "none",
      hold: { resumable: false },
    });
    expect(JSON.stringify(answer.result.structuredContent)).not.toContain("PRESENCE");
    expect(upstream.calls).toHaveLength(0);
  });

  it("observes in shadow: the call reaches the server and nothing is held", async () => {
    await build({ mode: "shadow" });
    const answer = await refund(await initialize(), 50_000);
    expect(answer.result).toEqual({ content: [{ type: "text", text: "done" }] });
    expect(upstream.calls).toHaveLength(1);
    expect(chained("ESCALATION_HELD")).toEqual([]);
  });
});
