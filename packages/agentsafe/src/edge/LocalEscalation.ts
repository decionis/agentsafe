import { createHash } from "node:crypto";
import type {
  CapturedIntent,
  DecisionAuthority,
  DecisionGate,
  JsonValue,
  LocalGrants,
} from "@decionis/agent-safe-pipeline";
import type {
  EscalationHandoff,
  EscalationResolution,
  EscalationState,
} from "../service/EscalationResolver.js";

/** The most holds kept at once; a hold past it is said to be unheld, never dropped silently. */
const MAX_HOLDS = 1_000;

/** An operator's answer, as they named themselves; never Presence, never a verified person. */
export interface LocalAnswer {
  readonly decision: "APPROVED" | "DENIED";
  readonly approver: string;
  readonly at: string;
}

interface LocalHold {
  readonly intentHash: string;
  readonly decision: DecisionGate;
  readonly expiresAt: number;
  answer: LocalAnswer | null;
  /** Whether the approved call has been issued its grant; once, then never again. */
  granted: boolean;
}

/** What answering a hold came to, in the shape `agentsafe approve` reads from a gateway. */
export interface LocalAnswerOutcome {
  readonly status: number;
  readonly state: "ALLOW" | "BLOCK" | "ERROR";
  readonly execution: "AWAITING_CALL" | "NOT_FORWARDED";
  readonly body: Record<string, unknown> & {
    readonly state: "ALLOW" | "BLOCK" | "ERROR";
    readonly verdict: "ALLOW" | "BLOCK" | null;
    readonly reason_codes: readonly string[];
    readonly execution: "AWAITING_CALL" | "NOT_FORWARDED";
  };
}

export interface LocalEscalationOptions {
  /** Your own policy's authority, which makes the first decision. */
  readonly authority: DecisionAuthority;
  /** Where an approved call's single-use grant is issued; the verifier takes it from there. */
  readonly grants: LocalGrants;
  /** Chains each answer (`LOCAL_APPROVAL`) on the operator's evidence. */
  readonly link: (fields: Readonly<Record<string, JsonValue>>) => void;
  readonly clock?: () => number;
  readonly maxHolds?: number;
}

/**
 * Your own policy's `ESCALATE`, answered by an operator on this machine, for
 * `agentsafe mcp` and for the gateway's `/mcp`. A held call is kept under its intent id (the hold id);
 * `agentsafe approve` or `deny` answers it through the process's loopback
 * channel. Nothing runs at the answer: the agent is waiting for no reply, so
 * an approved call runs once when the agent makes the same call again, on a
 * single-use grant bound to exactly the held intent, issued then and taken by
 * the same verifier as any local `ALLOW`. A denial refuses it. Each answer is
 * chained as a local approval, the operator's word and nothing more.
 */
export class LocalEscalation {
  private readonly holds = new Map<string, LocalHold>();
  private readonly clock: () => number;

  public constructor(private readonly options: LocalEscalationOptions) {
    this.clock = options.clock ?? Date.now;
  }

  /** The first decision: your own policy's, unchanged. */
  public async evaluate(captured: CapturedIntent): Promise<DecisionGate> {
    return await this.options.authority.evaluate(captured);
  }

  /** Holds an escalated call for an answer; null when there is no room, so the model is told. */
  public async handoff(
    captured: CapturedIntent,
    decision: DecisionGate,
  ): Promise<EscalationState | null> {
    this.sweep();
    if (this.holds.size >= (this.options.maxHolds ?? MAX_HOLDS)) return null;
    const { intentId, expiresAt } = captured.intent;
    this.holds.set(intentId, {
      intentHash: captured.intentHash,
      decision,
      expiresAt: Date.parse(expiresAt),
      answer: null,
      granted: false,
    });
    return { mode: "DIRECT", request_id: intentId, approval_url: null, expires_at: expiresAt };
  }

  /**
   * The same call, made again while held: still waiting, refused, or, once
   * approved, a fresh `ALLOW` with a grant for exactly this intent.
   */
  public async resume(
    captured: CapturedIntent,
    handoff: EscalationHandoff,
  ): Promise<EscalationResolution> {
    const { intentId } = captured.intent;
    const held = this.holds.get(intentId);
    if (held === undefined || held.expiresAt <= this.clock()) {
      return { kind: "REFUSED", reasonCodes: ["ESCALATION_NOT_HELD"], failClosed: false };
    }
    if (held.answer === null) {
      const { intent: _intent, ...state } = handoff;
      void _intent;
      return { kind: "PENDING", handoff: state, reasonCodes: ["LOCAL_APPROVAL_PENDING"] };
    }
    if (held.answer.decision === "DENIED") {
      return { kind: "REFUSED", reasonCodes: ["LOCAL_APPROVAL_DENIED"], failClosed: false };
    }
    if (held.granted) {
      return { kind: "REFUSED", reasonCodes: ["ESCALATION_ALREADY_RESUMED"], failClosed: false };
    }
    held.granted = true;
    const expiresAt = new Date(held.expiresAt).toISOString();
    const decisionId = `local-approval:${createHash("sha256")
      .update(`${captured.intentHash}\n${held.answer.at}\n${held.answer.approver}`, "utf8")
      .digest("hex")
      .slice(0, 40)}`;
    const dossierId = held.decision.dossierId ?? decisionId;
    const token = this.options.grants.issue({
      intentId,
      intentHash: captured.intentHash,
      decisionId,
      dossierId,
      expiresAt,
    });
    return {
      kind: "DECISION",
      decision: Object.freeze({
        verdict: "ALLOW",
        decisionId,
        dossierId,
        intentHash: captured.intentHash,
        reasonCodes: Object.freeze(["LOCAL_APPROVAL_GRANTED"]),
        authorization: Object.freeze({ token, expiresAt }),
        failClosed: false,
      }),
    };
  }

  /**
   * An operator's answer to one hold. One answer per hold: a second, or one
   * after the hold lapsed, is refused by name. Approving runs nothing here.
   */
  public answer(holdId: string, answer: "APPROVE" | "DENY", approver: string): LocalAnswerOutcome {
    this.sweep();
    const held = this.holds.get(holdId);
    if (held === undefined) {
      return LocalEscalation.error(404, "ESCALATION_NOT_HELD", holdId);
    }
    if (held.answer !== null) {
      const refused = LocalEscalation.error(409, "LOCAL_APPROVAL_ALREADY_DECIDED", holdId);
      return { ...refused, body: { ...refused.body, decision: held.answer.decision } };
    }
    const at = new Date(this.clock()).toISOString();
    const decision = answer === "APPROVE" ? "APPROVED" : "DENIED";
    held.answer = { decision, approver, at };
    this.options.link({
      event: "LOCAL_APPROVAL",
      hold_id: holdId,
      intent_id: holdId,
      intent_hash: held.intentHash,
      escalation_decision_id: held.decision.decisionId,
      decision,
      approver,
      approver_kind: "LOCAL_OPERATOR",
      verified: false,
      decided_at: at,
    });
    if (decision === "DENIED") {
      return {
        status: 403,
        state: "BLOCK",
        execution: "NOT_FORWARDED",
        body: {
          state: "BLOCK",
          verdict: "BLOCK",
          reason_codes: ["LOCAL_APPROVAL_DENIED"],
          execution: "NOT_FORWARDED",
          intent_id: holdId,
          intent_hash: held.intentHash,
        },
      };
    }
    return {
      status: 200,
      state: "ALLOW",
      execution: "AWAITING_CALL",
      body: {
        state: "ALLOW",
        verdict: "ALLOW",
        reason_codes: ["LOCAL_APPROVAL_GRANTED"],
        execution: "AWAITING_CALL",
        intent_id: holdId,
        intent_hash: held.intentHash,
        expires_at: new Date(held.expiresAt).toISOString(),
      },
    };
  }

  /** Drops holds past their expiry: an answer to one is a hold no longer held. */
  private sweep(): void {
    const now = this.clock();
    for (const [id, held] of this.holds) {
      if (held.expiresAt <= now) this.holds.delete(id);
    }
  }

  private static error(status: number, code: string, holdId: string): LocalAnswerOutcome {
    return {
      status,
      state: "ERROR",
      execution: "NOT_FORWARDED",
      body: {
        state: "ERROR",
        verdict: null,
        reason_codes: [code],
        execution: "NOT_FORWARDED",
        intent_id: holdId,
      },
    };
  }
}
