import { randomBytes } from "node:crypto";
import type { CapturedIntent, DecisionGate, SafeExecutor } from "@decionis/agent-safe-pipeline";
import type { EscalationResolver } from "../service/EscalationResolver.js";
import type { ActivationFunnel } from "./Activation.js";
import type { AgentGate } from "./AgentGate.js";
import type { CallReader } from "./CallReader.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { FailurePolicy, GatewayConfig } from "./GatewayConfig.js";
import { GATEWAY_PREFIX, RETRY_AFTER_SECONDS, type GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { GrantExecution } from "./GrantExecution.js";
import { HoldRegister } from "./HoldRegister.js";
import type { HeldEscalation } from "./HoldStore.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { OwnPolicyApprovals } from "./OwnPolicyApprovals.js";
import type { RequestCustody } from "./RequestCustody.js";
import { routeFailurePolicy } from "./RouteTable.js";
import type { TargetWatch } from "./TargetWatch.js";
import type { UpstreamFailures } from "./UpstreamFailures.js";
import type { UpstreamRelay } from "./UpstreamRelay.js";

/**
 * A governed request in enforcement: the authority asked, and its answer
 * kept to. An `ALLOW` runs, a `BLOCK` does not, an `ESCALATE` is held, and an
 * authority that cannot be asked is never taken for any of them.
 */
export class Enforcement {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly resolver: EscalationResolver | null,
    private readonly executor: SafeExecutor,
    private readonly execution: GrantExecution,
    private readonly approvals: OwnPolicyApprovals,
    private readonly holds: HoldRegister,
    private readonly custody: RequestCustody,
    private readonly targets: TargetWatch,
    private readonly calls: CallReader,
    private readonly agentGate: AgentGate,
    private readonly failures: UpstreamFailures,
    private readonly relay: UpstreamRelay,
    private readonly activation: ActivationFunnel,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /** Asks the authority about a captured intent and does what it says. */
  public async enforce(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
    admittedUntil: number | null,
  ): Promise<GatewayResponse> {
    const escalation = this.resolver;
    if (escalation === null) throw new Error("MODE_MISMATCH");
    const authorityStarted = this.clock();
    const decision = await escalation.evaluate(captured);
    const authorityMs = this.clock() - authorityStarted;
    this.metrics.observeAuthorityLatency(authorityMs);
    if (decision.failClosed) {
      return await this.unavailable(request, captured, decision, startedAt, authorityMs);
    }
    this.metrics.decisions.inc({ verdict: decision.verdict });
    this.activation.governed();
    if (decision.verdict === "ALLOW") {
      this.metrics.allows.inc();
      this.recorder.count("allows");
      return await this.execution.execute(request, captured, decision, startedAt, authorityMs);
    }
    // A BLOCK or an ESCALATE goes through the executor too, so the evidence
    // chain carries the refusal in the same shape as an execution.
    await this.executor.run(captured, decision);
    if (decision.verdict === "BLOCK") {
      this.metrics.blocks.inc();
      this.recorder.count("blocks");
      this.targets.observeRefusal(captured, "BLOCK");
      this.recorder.report({
        ...this.recorder.interception(request, captured, startedAt),
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        upstream_status: null,
        finalization: null,
        authority_ms: authorityMs,
      });
      return GatewayAnswer.own(403, {
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
      });
    }
    this.metrics.escalations.inc();
    this.recorder.count("escalations");
    if (this.config.authority.ownPolicy) {
      return this.approvals.heldByOwnPolicy(
        request,
        captured,
        decision,
        startedAt,
        authorityMs,
        admittedUntil,
      );
    }
    const handoff = await escalation.handoff(captured, decision);
    const reasonCodes = [
      ...decision.reasonCodes,
      ...(handoff === null && this.config.escalation.mode !== "NONE"
        ? ["ESCALATION_HANDOFF_UNAVAILABLE"]
        : []),
    ];
    // The capability to see and resume this hold: handed to the caller whose
    // request it is, once, in this response, and written nowhere else.
    const resumeToken = randomBytes(32).toString("base64url");
    const until = HoldRegister.holdUntil(captured, admittedUntil);
    const entry: HeldEscalation = {
      captured,
      request: this.custody.holdable(request),
      decision,
      handoff: handoff === null ? null : { ...handoff, intent: captured.intent },
      heldAt: new Date(this.clock()).toISOString(),
      expiresAt: until.at,
      resumeDigest: HoldRegister.resumeDigest(resumeToken),
    };
    const heldOk = this.holds.hold(captured.intent.intentId, entry);
    this.recorder.link({
      event: "ESCALATION_HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      resumable: handoff !== null,
      held: heldOk,
    });
    this.targets.observeRefusal(captured, "ESCALATE");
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
      reason_codes: heldOk ? reasonCodes : [...reasonCodes, "HOLD_CAPACITY_EXCEEDED"],
      execution: "HELD",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      escalation: entry.handoff === null ? null : this.holds.handoffBody(entry.handoff),
      resume: heldOk ? `${GATEWAY_PREFIX}/v1/escalations/${captured.intent.intentId}` : null,
      resume_token: heldOk ? resumeToken : null,
      expires_at: until.iso,
    });
  }

  /** The authority could not be asked: its own state, and never a policy BLOCK. */
  private async unavailable(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number,
  ): Promise<GatewayResponse> {
    const code = decision.reasonCodes[0] ?? "AUTHORITY_UNAVAILABLE";
    this.metrics.authorityErrors.inc({ code });
    this.recorder.count("authority_errors");
    // The refusal is evidence in the executor's own shape, fail-open or not.
    await this.executor.run(captured, decision);
    // Fail-open applies only when no verdict was reached: it never overrides one.
    if (this.failurePolicyOf(request) === "FAIL_OPEN" && decision.verdictReached !== true) {
      // Failing open is about the authority, never about who is asking or
      // whether the upstream's token could be had: nothing is recorded as
      // ungoverned until there is something to send.
      let token: string | null;
      try {
        token = await this.agentGate.tokenFor(
          request,
          async () => await this.agentGate.agentStopped(captured),
        );
      } catch (error) {
        const failure = this.failures.failureOf(error);
        this.recorder.report({
          ...this.recorder.interception(request, captured, startedAt),
          state: failure.status === undefined ? "AUTHORITY_UNAVAILABLE" : "REFUSED",
          verdict: null,
          reason_codes: [...decision.reasonCodes, failure.code],
          execution: failure.execution,
          decision_id: null,
          dossier_id: null,
          upstream_status: null,
          finalization: null,
          authority_ms: authorityMs,
        });
        return GatewayAnswer.failed(failure);
      }
      this.metrics.ungoverned.inc();
      this.recorder.count("ungoverned");
      this.recorder.link({
        event: "EXECUTION_UNGOVERNED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        reason_codes: [...decision.reasonCodes],
        failure_policy: "FAIL_OPEN",
      });
      const forwarded = await this.relay.forwardUnchanged(
        request,
        {
          "agentsafe-state": "AUTHORITY_UNAVAILABLE",
          "agentsafe-execution": "FORWARDED_UNGOVERNED",
        },
        async () => await Promise.resolve(token),
      );
      const sent = forwarded.headers.some(
        ([name, value]) => name === "agentsafe-execution" && value === "FORWARDED_UNGOVERNED",
      );
      this.recorder.report({
        ...this.recorder.interception(request, captured, startedAt),
        state: "AUTHORITY_UNAVAILABLE",
        verdict: null,
        reason_codes: decision.reasonCodes,
        execution: sent ? "FORWARDED_UNGOVERNED" : GatewayAnswer.dispositionOf(forwarded),
        decision_id: null,
        dossier_id: null,
        upstream_status: sent ? forwarded.status : null,
        finalization: null,
        authority_ms: authorityMs,
      });
      return forwarded;
    }
    this.targets.observeRefusal(captured, "AUTHORITY_UNAVAILABLE");
    this.recorder.report({
      ...this.recorder.interception(request, captured, startedAt),
      state: "AUTHORITY_UNAVAILABLE",
      verdict: null,
      reason_codes: decision.reasonCodes,
      execution: "NOT_FORWARDED",
      decision_id: null,
      dossier_id: null,
      upstream_status: null,
      finalization: null,
      authority_ms: authorityMs,
    });
    return GatewayAnswer.own(
      503,
      {
        state: "AUTHORITY_UNAVAILABLE",
        verdict: null,
        reason_codes: decision.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
      },
      { "retry-after": String(RETRY_AFTER_SECONDS) },
    );
  }

  /**
   * What a request does when the authority cannot be asked: its route's own
   * failure policy, else the gateway's. A route that releases money always
   * fails closed, whatever either says; the loader refuses a route that
   * says otherwise, and this holds even for one built without the loader.
   */
  private failurePolicyOf(request: InterceptedRequest): FailurePolicy {
    const plan = this.calls.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    return routeFailurePolicy(route) ?? this.config.authority.failurePolicy;
  }
}
