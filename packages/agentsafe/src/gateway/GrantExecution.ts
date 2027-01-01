import type {
  CapturedIntent,
  DecisionGate,
  SafeExecutionResult,
  SafeExecutor,
} from "@decionis/agent-safe-pipeline";
import type { EffectEvidenceRegister } from "../adapters/EffectEvidenceRegister.js";
import { readSettledAmount } from "../exposure/ExposureFacts.js";
import { ExposureGate, type ExposureBinding } from "../exposure/ExposureGate.js";
import { AGENT_REFUSAL_STATUS } from "../identity/AgentIdentity.js";
import type { AgentGate } from "./AgentGate.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import type { ForwardOutcome, RequestHolder } from "./ForwardHandler.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { GatewayState } from "./GatewayReport.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import { MoneyReleases, type Reserved } from "./MoneyReleases.js";
import type { RequestCustody } from "./RequestCustody.js";
import type { RetryRecords } from "./RetryRecords.js";
import type { SubjectGate } from "./SubjectGate.js";
import type { ObservedEffect } from "./TargetEffect.js";
import type { TargetReader } from "./TargetReader.js";
import type { TargetWatch } from "./TargetWatch.js";
import type { UpstreamResult } from "./Upstream.js";

/** Runs what was allowed, once: the claim, the send, what came of it, and what the caller is told. */
export class GrantExecution {
  public constructor(
    private readonly executor: SafeExecutor,
    /** Where the forwarding handler finds the exact request an intent bound. */
    private readonly holder: RequestHolder,
    private readonly custody: RequestCustody,
    private readonly agentGate: AgentGate,
    private readonly callers: CapturedCaller,
    private readonly subjects: SubjectGate,
    private readonly targets: TargetWatch,
    private readonly reader: TargetReader | null,
    private readonly effects: EffectEvidenceRegister,
    private readonly releases: MoneyReleases,
    private readonly exposure: ExposureGate | null,
    private readonly retries: RetryRecords,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /** An ALLOW: the grant claimed, the exact request sent once, the outcome finalized and relayed. */
  public async execute(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    startedAt: number,
    authorityMs: number | null,
  ): Promise<GatewayResponse> {
    const intentId = captured.intent.intentId;
    const plan = this.targets.planOf(captured) ?? null;
    // A route that releases money: its reservations, made after the claim
    // and before the send, and ended once the upstream has answered. Read
    // again from the request here, so a resumed hold is checked the same way.
    const agent = this.callers.agentIdOf(captured);
    const money = this.releases.moneyOf(request, agent);
    const retryOf =
      money === null
        ? undefined
        : this.retries.retriedReservation(request, this.callers.callerOf(captured));
    const binding: ExposureBinding = {
      intentId,
      intentHash: captured.intentHash,
      capturedAt: captured.intent.capturedAt,
      ...(retryOf === undefined ? {} : { retryOf }),
    };
    const reserved: Reserved = { check: null, refused: false, agent: null };
    // What the read after the write said, when the upstream answered 2xx and
    // the grant committed to an effect: registered for the finalization, and
    // kept for the report. Neither the read nor the comparison throws, so
    // nothing here can make a write that landed read as an unknown one.
    let observed: ObservedEffect | null = null;
    const effect = plan === null || typeof plan.effect === "string" ? null : plan.effect;
    const reader = this.reader;
    this.holder.hold(
      intentId,
      this.custody.holdable(request),
      {},
      plan === null || effect === null || reader === null
        ? null
        : async (authorization) => {
            observed = await reader.effect(plan, effect);
            this.effects.attach(authorization, observed.record);
          },
      this.releases.beforeDispatch(
        async () => await this.agentGate.runnerStands(request, captured),
        money,
        binding,
        reserved,
      ),
      this.agentGate.agentTokenOf(request),
    );
    const forwardStarted = this.clock();
    let outcome: SafeExecutionResult<UpstreamResult>;
    let forward: ForwardOutcome;
    try {
      outcome = await this.executor.run<UpstreamResult>(captured, decision);
    } finally {
      forward = this.holder.release(intentId);
    }
    this.metrics.observeForwardLatency(this.clock() - forwardStarted);
    const check = reserved.check;
    // A retry refused for its agent sent nothing itself, but what the ledger
    // answered with is the first attempt's reservation, and that attempt may
    // have paid: it is kept, never released by the retry.
    const keptForEarlier =
      reserved.agent !== null &&
      check !== null &&
      "replayed" in check &&
      (check.replayed ?? []).length > 0;
    const settlement =
      check === null || this.exposure === null
        ? null
        : await this.exposure.conclude(
            check,
            outcome.outcome === "COMPLETED"
              ? "COMMITTED"
              : outcome.outcome === "UNKNOWN_AFTER_DISPATCH"
                ? "INDETERMINATE"
                : keptForEarlier
                  ? "INDETERMINATE"
                  : "NOT_EXECUTED",
            binding,
            outcome.outcome === "COMPLETED" && money !== null && money.facts.ok
              ? readSettledAmount(money.declaration, money.facts.facts, outcome.result)
              : null,
          );
    const exposure = MoneyReleases.exposureReport(check, settlement);
    const base = {
      ...this.recorder.interception(request, captured, startedAt),
      verdict: "ALLOW" as const,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      authority_ms: authorityMs,
      ...(exposure === null ? {} : { exposure }),
    };
    const finalization = "finalization" in outcome ? outcome.finalization : null;
    const evidenceHeaders = {
      "agentsafe-decision": "ALLOW",
      ...(decision.dossierId === null ? {} : { "agentsafe-dossier-id": decision.dossierId }),
      "agentsafe-intent-hash": captured.intentHash,
      ...(exposure === null ? {} : { "agentsafe-exposure": exposure.status }),
    };
    if (reserved.agent !== null) {
      // Allowed, then refused as it was about to be sent: the agent was
      // suspended, or its file changed, while this was held or being decided.
      const code = this.agentGate.agentRefusal(reserved.agent, agent);
      this.recorder.report({
        ...base,
        state: "REFUSED",
        reason_codes: [code],
        execution: "NOT_FORWARDED",
        upstream_status: null,
        finalization,
      });
      return GatewayAnswer.own(AGENT_REFUSAL_STATUS[code], {
        state: "REFUSED",
        verdict: "ALLOW",
        reason_codes: [code],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        finalization,
      });
    }
    if (check !== null && reserved.refused) {
      return this.releases.exposureRefused(captured, decision, base, check, finalization);
    }
    if (outcome.outcome === "COMPLETED") {
      this.retries.settleAttempt(request, captured, decision, "DEFINITE");
      const said = this.targets.effectOf(captured, plan, observed);
      this.metrics.effects.inc({ effect: said.confirmation });
      this.recorder.report({
        ...base,
        state: "ALLOW",
        reason_codes: decision.reasonCodes,
        execution: "FORWARDED",
        upstream_status: outcome.result.status,
        finalization,
        effect: { confirmation: said.confirmation, reason_codes: said.reasonCodes },
      });
      return this.subjects.answer(request, outcome.result, {
        ...evidenceHeaders,
        "agentsafe-execution": "FORWARDED",
      });
    }
    if (outcome.outcome === "DEFINITELY_NOT_EXECUTED" && forward.response !== null) {
      this.retries.settleAttempt(request, captured, decision, "DEFINITE");
      this.recorder.report({
        ...base,
        state: "EXECUTION_FAILED",
        reason_codes: [outcome.reason],
        execution: "FAILED",
        upstream_status: forward.response.status,
        finalization,
      });
      return GatewayAnswer.relay(forward.response, {
        ...evidenceHeaders,
        "agentsafe-execution": "FAILED",
      });
    }
    if (outcome.outcome === "UNKNOWN_AFTER_DISPATCH") {
      this.metrics.indeterminate.inc();
      this.recorder.count("indeterminate");
      this.retries.settleAttempt(
        request,
        captured,
        decision,
        "INDETERMINATE",
        check === null ? undefined : ExposureGate.reservationKey(binding),
      );
      const codes = [outcome.reason, ...(forward.failure === null ? [] : [forward.failure])];
      this.recorder.report({
        ...base,
        state: "EXECUTION_INDETERMINATE",
        reason_codes: codes,
        execution: "INDETERMINATE",
        upstream_status: forward.response?.status ?? null,
        finalization,
      });
      if (forward.response !== null) {
        return GatewayAnswer.relay(forward.response, {
          ...evidenceHeaders,
          "agentsafe-execution": "INDETERMINATE",
        });
      }
      return GatewayAnswer.own(502, {
        state: "EXECUTION_INDETERMINATE",
        verdict: "ALLOW",
        reason_codes: codes,
        execution: "INDETERMINATE",
        intent_id: intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        finalization,
      });
    }
    // Blocked at the claim, or failed before anything was sent: nothing reached the upstream.
    const reason = "reason" in outcome ? outcome.reason : "EXECUTION_BLOCKED";
    // A handler's own refusal code follows the category (PAYLOAD_BINDING_MISMATCH).
    const reasonCodes =
      outcome.outcome === "FAILED_BEFORE_DISPATCH" && outcome.code !== undefined
        ? [reason, outcome.code]
        : [reason];
    const state: GatewayState = outcome.outcome === "BLOCKED" ? "ERROR" : "EXECUTION_FAILED";
    this.recorder.report({
      ...base,
      state,
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      upstream_status: null,
      finalization,
    });
    return GatewayAnswer.own(outcome.outcome === "BLOCKED" ? 503 : 502, {
      state,
      verdict: "ALLOW",
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      intent_id: intentId,
      intent_hash: captured.intentHash,
      decision_id: decision.decisionId,
      dossier_id: decision.dossierId,
      finalization,
    });
  }
}
