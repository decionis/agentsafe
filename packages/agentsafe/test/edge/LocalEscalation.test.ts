import {
  IntentCapture,
  LocalGrants,
  type CapturedIntent,
  type DecisionAuthority,
  type DecisionGate,
} from "@decionis/agent-safe-pipeline";
import { describe, expect, it } from "vitest";
import { LocalEscalation } from "../../src/edge/LocalEscalation.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import type { EscalationHandoff } from "../../src/service/EscalationResolver.js";

/**
 * Your own policy's `ESCALATE`, held for an operator on this machine: one
 * answer per hold, nothing run at the answer, and an approved call issued a
 * single-use grant for exactly its intent when the agent makes it again.
 */
let sequence = 0;

function capture(): CapturedIntent {
  sequence += 1;
  return new IntentCapture({ ttlSeconds: 300 }).capture(
    {
      action: "tool.execute_sql",
      target: "mcp:execute_sql",
      parameters: { sql: "DELETE FROM users WHERE id = 7" },
    },
    {
      tenantId: LOCAL_TENANT_ID,
      actor: { id: "synthetic-agent", type: "AI_AGENT" },
      downstreamTarget: { system: "synthetic", operation: "sql.execute" },
      idempotencyKey: `local-escalation-${String(sequence)}`,
      context: { mcp_tool: "execute_sql" },
    },
  );
}

function escalated(captured: CapturedIntent): DecisionGate {
  return {
    verdict: "ESCALATE",
    decisionId: "synthetic-decision-escalate",
    dossierId: null,
    intentHash: captured.intentHash,
    reasonCodes: ["PROTOCOL_OUTCOME_ESCALATE"],
    authorization: null,
    failClosed: false,
  } as DecisionGate;
}

function setup(options: { maxHolds?: number } = {}) {
  let now = Date.now();
  const linked: Record<string, unknown>[] = [];
  const grants = new LocalGrants(() => now);
  const authority: DecisionAuthority = {
    evaluate: async (captured: CapturedIntent) => escalated(captured),
  } as unknown as DecisionAuthority;
  const escalation = new LocalEscalation({
    authority,
    grants,
    link: (fields) => linked.push({ ...fields }),
    clock: () => now,
    ...options,
  });
  return {
    escalation,
    grants,
    linked,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

async function held(escalation: LocalEscalation, captured = capture()) {
  const decision = await escalation.evaluate(captured);
  const state = await escalation.handoff(captured, decision);
  if (state === null) throw new Error("not held");
  const handoff = { ...state, intent: captured.intent } as unknown as EscalationHandoff;
  return { captured, state, handoff };
}

describe("LocalEscalation", () => {
  it("decides first with your own policy, and holds under the intent id until it expires", async () => {
    const { escalation } = setup();
    const { captured, state } = await held(escalation);
    expect(state).toEqual({
      mode: "DIRECT",
      request_id: captured.intent.intentId,
      approval_url: null,
      expires_at: captured.intent.expiresAt,
    });
  });

  it("keeps a call waiting until it is answered", async () => {
    const { escalation } = setup();
    const { captured, state, handoff } = await held(escalation);
    expect(await escalation.resume(captured, handoff)).toEqual({
      kind: "PENDING",
      handoff: state,
      reasonCodes: ["LOCAL_APPROVAL_PENDING"],
    });
  });

  it("answers an approval without running anything, chains it, and grants the same call once", async () => {
    const { escalation, grants, linked } = setup();
    const { captured, handoff } = await held(escalation);
    const holdId = captured.intent.intentId;
    const answered = escalation.answer(holdId, "APPROVE", "synthetic-reviewer");
    expect(answered).toMatchObject({
      status: 200,
      state: "ALLOW",
      execution: "AWAITING_CALL",
      body: {
        verdict: "ALLOW",
        reason_codes: ["LOCAL_APPROVAL_GRANTED"],
        intent_id: holdId,
        intent_hash: captured.intentHash,
        expires_at: captured.intent.expiresAt,
      },
    });
    expect(linked).toEqual([
      expect.objectContaining({
        event: "LOCAL_APPROVAL",
        hold_id: holdId,
        intent_hash: captured.intentHash,
        escalation_decision_id: "synthetic-decision-escalate",
        decision: "APPROVED",
        approver: "synthetic-reviewer",
        approver_kind: "LOCAL_OPERATOR",
        verified: false,
      }),
    ]);

    const resumed = await escalation.resume(captured, handoff);
    expect(resumed.kind).toBe("DECISION");
    const decision = (resumed as { decision: DecisionGate }).decision;
    expect(decision).toMatchObject({
      verdict: "ALLOW",
      intentHash: captured.intentHash,
      reasonCodes: ["LOCAL_APPROVAL_GRANTED"],
      failClosed: false,
    });
    expect(decision.decisionId).toMatch(/^local-approval:[0-9a-f]{40}$/);
    expect(decision.dossierId).toBe(decision.decisionId);
    const token = decision.authorization?.token ?? "";
    expect(grants.take(token)).toEqual({
      intentId: holdId,
      intentHash: captured.intentHash,
      decisionId: decision.decisionId,
      dossierId: decision.decisionId,
      expiresAt: new Date(Date.parse(captured.intent.expiresAt)).toISOString(),
    });

    // Granted once: the same resume again is refused, and so is a second answer.
    expect(await escalation.resume(captured, handoff)).toEqual({
      kind: "REFUSED",
      reasonCodes: ["ESCALATION_ALREADY_RESUMED"],
      failClosed: false,
    });
    expect(escalation.answer(holdId, "DENY", "synthetic-reviewer")).toMatchObject({
      status: 409,
      state: "ERROR",
      execution: "NOT_FORWARDED",
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"], decision: "APPROVED" },
    });
  });

  it("refuses a denied call when it is made again", async () => {
    const { escalation, linked } = setup();
    const { captured, handoff } = await held(escalation);
    expect(escalation.answer(captured.intent.intentId, "DENY", "synthetic-reviewer")).toEqual({
      status: 403,
      state: "BLOCK",
      execution: "NOT_FORWARDED",
      body: {
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_DENIED"],
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
      },
    });
    expect(linked[0]).toMatchObject({ decision: "DENIED" });
    expect(await escalation.resume(captured, handoff)).toEqual({
      kind: "REFUSED",
      reasonCodes: ["LOCAL_APPROVAL_DENIED"],
      failClosed: false,
    });
  });

  it("names a hold it does not have, and one that has lapsed, as not held", async () => {
    const { escalation, advance } = setup();
    expect(
      escalation.answer("11111111-1111-4111-8111-111111111111", "APPROVE", "synthetic-reviewer"),
    ).toMatchObject({
      status: 404,
      body: { reason_codes: ["ESCALATION_NOT_HELD"], verdict: null },
    });
    const { captured, handoff } = await held(escalation);
    advance(301_000);
    expect(
      escalation.answer(captured.intent.intentId, "APPROVE", "synthetic-reviewer"),
    ).toMatchObject({ status: 404, body: { reason_codes: ["ESCALATION_NOT_HELD"] } });
    expect(await escalation.resume(captured, handoff)).toEqual({
      kind: "REFUSED",
      reasonCodes: ["ESCALATION_NOT_HELD"],
      failClosed: false,
    });
  });

  it("holds no more than it has room for, and has room again once a hold lapses", async () => {
    const { escalation, advance } = setup({ maxHolds: 1 });
    await held(escalation);
    const second = capture();
    expect(await escalation.handoff(second, escalated(second))).toBeNull();
    advance(301_000);
    const third = capture();
    expect(await escalation.handoff(third, escalated(third))).not.toBeNull();
  });
});
