import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { CapturedIntent, DecisionGate, LocalGrants } from "@decionis/agent-safe-pipeline";
import type { LocalEscalation } from "../edge/LocalEscalation.js";
import { RequestContext } from "../http/RequestContext.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import {
  GATEWAY_PREFIX,
  OWN_POLICY_HELD,
  OWN_POLICY_HELD_FOR_APPROVAL,
  type GatewayResponse,
  type LocalApproval,
} from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { GrantExecution } from "./GrantExecution.js";
import { HoldRegister } from "./HoldRegister.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { RequestCustody } from "./RequestCustody.js";
import type { TargetWatch } from "./TargetWatch.js";

/** The most local answers a gateway remembers, so a second answer is refused by name. */
const MAX_LOCAL_DECISIONS = 10_000;

/**
 * The holds your own policy makes, and the operator on this machine who
 * answers them: who may, what they said, and the one run an approval gives.
 */
export class OwnPolicyApprovals {
  /** With your own policy, the digest of the token `agentsafe approve` presents; null when no one can approve here. */
  private localApprovalDigest: Buffer | null = null;
  /** Holds an operator answered locally, by intent id, until they lapse. */
  private readonly localDecisions = new Map<string, LocalApproval>();

  public constructor(
    private readonly config: GatewayConfig,
    private readonly holds: HoldRegister,
    private readonly custody: RequestCustody,
    private readonly callers: CapturedCaller,
    private readonly targets: TargetWatch,
    private readonly execution: GrantExecution,
    /** The grants the edge runtime holds, which an approval issues one of; undefined without one. */
    private readonly grants: LocalGrants | undefined,
    /** The calls `/mcp` holds for the same operator; null when it holds none. */
    private readonly mcpLocal: LocalEscalation | null,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /** Whether an operator on this machine can answer a hold at all. */
  public get approvable(): boolean {
    return this.localApprovalDigest !== null;
  }

  /** What an operator already answered for a hold, while it is remembered. */
  public answered(intentId: string): LocalApproval | undefined {
    return this.localDecisions.get(intentId);
  }

  /**
   * An `ESCALATE` your own policy gave: nothing is forwarded. When an
   * operator on this machine can answer it (`agentsafe proxy` installed an
   * approval token), the request is held under its intent id for
   * `agentsafe approve` or `deny`, and the caller gets its resume path, as
   * with any hold; otherwise nothing is kept, because nobody can approve it.
   * The answer names no Decionis approval either way.
   */
  public heldByOwnPolicy(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number,
    admittedUntil: number | null,
  ): GatewayResponse {
    const approvable = this.approvable;
    const resumeToken = randomBytes(32).toString("base64url");
    const until = HoldRegister.holdUntil(captured, admittedUntil);
    const held =
      approvable &&
      this.holds.hold(captured.intent.intentId, {
        captured,
        request: this.custody.holdable(request),
        decision,
        handoff: null,
        heldAt: new Date(this.clock()).toISOString(),
        expiresAt: until.at,
        resumeDigest: HoldRegister.resumeDigest(resumeToken),
      });
    this.recorder.link({
      event: "ESCALATION_HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      resumable: held,
      held,
    });
    this.targets.observeRefusal(captured, "ESCALATE");
    const reasonCodes =
      approvable && !held
        ? [...decision.reasonCodes, "HOLD_CAPACITY_EXCEEDED"]
        : decision.reasonCodes;
    this.recorder.report({
      ...this.recorder.interception(request, captured, startedAt),
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: reasonCodes,
      execution: "HELD",
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      upstream_status: null,
      finalization: null,
      authority_ms: authorityMs,
    });
    return GatewayAnswer.own(202, {
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: reasonCodes,
      execution: "HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      escalation: null,
      hold_id: held ? captured.intent.intentId : null,
      resume: held ? `${GATEWAY_PREFIX}/v1/escalations/${captured.intent.intentId}` : null,
      resume_token: held ? resumeToken : null,
      expires_at: until.iso,
      detail: held ? OWN_POLICY_HELD_FOR_APPROVAL : OWN_POLICY_HELD,
    });
  }

  /**
   * Lets an operator on this machine answer your own policy's holds:
   * `agentsafe proxy` makes a token, keeps it in a file only its user can
   * read, and hands it here. Refused for any other authority: a Decionis
   * deployment's escalations stay with Decionis.
   */
  public allowLocalApproval(token: string): void {
    if (!this.config.authority.ownPolicy) throw new Error("LOCAL_APPROVAL_REFUSED");
    this.localApprovalDigest = createHash("sha256").update(token, "utf8").digest();
  }

  /** Whether a bearer is the local approval token, compared by digest in constant time. */
  public localApprovalToken(presented: string | undefined): boolean {
    if (this.localApprovalDigest === null || presented === undefined) return false;
    return timingSafeEqual(
      createHash("sha256").update(presented, "utf8").digest(),
      this.localApprovalDigest,
    );
  }

  /**
   * An operator's answer to a hold of your own policy. `APPROVE` issues a
   * local single-use grant bound to exactly the held intent (its id, its
   * hash and its expiry) and runs the held request once, through the same
   * verifier and replay store as any local `ALLOW`; `DENY` refuses it and
   * nothing runs. Either is chained as a local approval naming who said so,
   * as they named themselves: never Presence, never a verified person. A
   * hold already answered, or no longer held, is refused by name.
   */
  public async decideLocally(
    intentId: string,
    answer: "APPROVE" | "DENY",
    approver: string,
  ): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "control" });
    if (!this.config.authority.ownPolicy || this.localApprovalDigest === null) {
      return GatewayAnswer.own(409, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["LOCAL_APPROVAL_REFUSED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    const now = this.clock();
    this.sweepLocalDecisions(now);
    const earlier = this.localDecisions.get(intentId);
    if (earlier !== undefined) {
      return GatewayAnswer.own(409, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
        decision: earlier.decision,
      });
    }
    // One answer takes the hold: a second answer, or a resume, finds it gone.
    const claimed =
      this.holds.heldHere(intentId) === undefined ? undefined : this.holds.claim(intentId);
    this.metrics.held.set(this.holds.sweep());
    // Not a request this gateway holds: a call `/mcp` holds, when it serves one.
    if (claimed === undefined && this.mcpLocal !== null) {
      const outcome = this.mcpLocal.answer(intentId, answer, approver);
      return GatewayAnswer.own(outcome.status, outcome.body);
    }
    if (claimed === undefined || claimed.expiresAt <= now) {
      return GatewayAnswer.own(404, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["ESCALATION_NOT_HELD"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    const at = new Date(now).toISOString();
    const decision = answer === "APPROVE" ? "APPROVED" : "DENIED";
    if (this.localDecisions.size >= MAX_LOCAL_DECISIONS) {
      const oldest = this.localDecisions.keys().next().value;
      if (oldest !== undefined) this.localDecisions.delete(oldest);
    }
    const { captured } = claimed;
    this.localDecisions.set(intentId, {
      decision,
      approver,
      at,
      expiresAt: claimed.expiresAt,
      caller: this.callers.callerOf(captured),
    });
    this.recorder.link({
      event: "LOCAL_APPROVAL",
      hold_id: intentId,
      intent_id: intentId,
      intent_hash: captured.intentHash,
      escalation_decision_id: claimed.decision.decisionId,
      decision,
      approver,
      approver_kind: "LOCAL_OPERATOR",
      verified: false,
      decided_at: at,
    });
    if (decision === "DENIED") {
      this.recorder.report({
        ...this.recorder.interception(claimed.request, captured, now),
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_DENIED"],
        execution: "NOT_FORWARDED",
        decision_id: claimed.decision.decisionId,
        dossier_id: claimed.decision.dossierId,
        upstream_status: null,
        finalization: null,
        authority_ms: null,
      });
      return GatewayAnswer.own(403, {
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_DENIED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
        intent_hash: captured.intentHash,
      });
    }
    const grants = this.grants;
    if (grants === undefined) throw new Error("LOCAL_APPROVAL_REFUSED");
    // The grant names this intent and nothing else, and lives no longer than its hold.
    const expiresAt = new Date(claimed.expiresAt).toISOString();
    const decisionId = `local-approval:${createHash("sha256")
      .update(`${captured.intentHash}\n${at}\n${approver}`, "utf8")
      .digest("hex")
      .slice(0, 40)}`;
    const dossierId = claimed.decision.dossierId;
    const token = grants.issue({
      intentId,
      intentHash: captured.intentHash,
      decisionId,
      dossierId: dossierId ?? decisionId,
      expiresAt,
    });
    const approved: DecisionGate = Object.freeze({
      verdict: "ALLOW",
      decisionId,
      dossierId: dossierId ?? decisionId,
      intentHash: captured.intentHash,
      reasonCodes: Object.freeze(["LOCAL_APPROVAL_GRANTED"]),
      authorization: Object.freeze({ token, expiresAt }),
      failClosed: false,
    });
    return await RequestContext.run({ principal: this.callers.principalOf(captured) }, () =>
      this.execution.execute(claimed.request, captured, approved, now, null),
    );
  }

  /**
   * A caller asking after a hold of your own policy: an operator runs or
   * refuses it on this machine, so the caller is told whether that happened
   * yet, and a resume never runs anything itself.
   */
  public resumeOwnPolicy(intentId: string, resumeToken: string | null): GatewayResponse {
    this.sweepLocalDecisions(this.clock());
    const answered = this.localDecisions.get(intentId);
    if (answered !== undefined) {
      return GatewayAnswer.own(409, {
        state: answered.decision === "APPROVED" ? "ERROR" : "BLOCK",
        verdict: answered.decision === "APPROVED" ? null : "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
        decision: answered.decision,
      });
    }
    const entry = this.holds.heldFor(intentId, resumeToken);
    if (typeof entry === "string") {
      return GatewayAnswer.own(entry === "ESCALATION_NOT_HELD" ? 404 : 403, {
        state: "ERROR",
        verdict: null,
        reason_codes: [entry],
        execution: "NOT_FORWARDED",
      });
    }
    return GatewayAnswer.own(202, {
      state: "ESCALATE",
      verdict: "ESCALATE",
      reason_codes: entry.decision.reasonCodes,
      execution: "HELD",
      intent_id: intentId,
      decision_id: entry.decision.decisionId,
      dossier_id: entry.decision.dossierId,
      hold_id: intentId,
      detail: OWN_POLICY_HELD_FOR_APPROVAL,
    });
  }

  private sweepLocalDecisions(now: number): void {
    for (const [id, answer] of this.localDecisions) {
      if (answer.expiresAt <= now) this.localDecisions.delete(id);
    }
  }
}
