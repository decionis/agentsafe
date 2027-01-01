import type { CapturedIntent } from "@decionis/agent-safe-pipeline";
import type { CallReader } from "./CallReader.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { PendingReads } from "./PendingReads.js";
import type { EffectStatement, ObservedEffect } from "./TargetEffect.js";
import type { TargetPlan, TargetReader, TargetRefusal } from "./TargetReader.js";

/**
 * What the gateway reads of a write's target: before the authority is asked,
 * after the write lands, and again once it is refused.
 */
export class TargetWatch {
  /**
   * What the gateway read of each captured write's target before the
   * authority was asked, for the reads after it: once the write lands, or
   * once it is refused. Keyed by the captured intent, which a held
   * escalation keeps, so a resumed write is read back too.
   */
  private readonly plans = new WeakMap<CapturedIntent, TargetPlan>();

  public constructor(
    private readonly config: GatewayConfig,
    /** A profiled write's target reads, in enforcement only; null otherwise. */
    private readonly reader: TargetReader | null,
    private readonly calls: CallReader,
    private readonly observing: PendingReads,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /** Keeps what was read for a captured write, for the reads after it. */
  public keep(captured: CapturedIntent, plan: TargetPlan): void {
    this.plans.set(captured, plan);
  }

  /** What was read for a captured write before the authority was asked. */
  public planOf(captured: CapturedIntent): TargetPlan | undefined {
    return this.plans.get(captured);
  }

  /**
   * The read a profiled write's operation names, made before the authority
   * is asked, in enforcement only; null when there is none to make: no
   * profile, a call the profile does not name as this action, or an
   * operation that names no read.
   */
  public async targetPlan(
    request: InterceptedRequest,
    action: string,
  ): Promise<TargetPlan | TargetRefusal | null> {
    if (this.reader === null) return null;
    const call = this.calls.profileRequest(request);
    const matched = call === null ? null : (this.calls.profile()?.match(call) ?? null);
    if (call === null || matched === null || matched.action !== action) return null;
    return await this.reader.plan(
      matched.operation,
      call,
      this.config.interception.privacy === "FACTS",
    );
  }

  /**
   * A write whose target stated no usable version: refused before the
   * authority is asked, as an executor's is, rather than decided against no
   * version at all. A report line, a line on the evidence chain naming the
   * reason, and the gateway's own `502`, since it is the upstream's answer
   * that could not be read.
   */
  public targetUnreadable(
    request: InterceptedRequest,
    action: string,
    refusal: TargetRefusal,
  ): GatewayResponse {
    this.metrics.requests.inc({ kind: "target_state_unreadable" });
    this.recorder.count("target_state_unreadable");
    this.recorder.link({
      event: "TARGET_STATE_UNREADABLE",
      action,
      reason_codes: [...refusal.reasonCodes],
    });
    this.recorder.report({
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      state: "ERROR",
      verdict: null,
      reason_codes: refusal.reasonCodes,
      execution: "NOT_FORWARDED",
      mode: this.config.authority.mode,
      authority: this.recorder.authorityName,
      intent_id: null,
      intent_hash: null,
      decision_id: null,
      dossier_id: null,
      upstream_status: null,
      finalization: null,
      latency_ms: 0,
      authority_ms: null,
    });
    return GatewayAnswer.own(502, {
      state: "ERROR",
      verdict: null,
      reason_codes: refusal.reasonCodes,
      execution: "NOT_FORWARDED",
    });
  }

  /**
   * After a refusal of a write whose operation names a read: the target read
   * again once the window has passed, and a chained `REFUSAL_OBSERVATION`
   * naming the version before the decision, the version after and both
   * instants. An unchanged version says no write landed on that resource
   * between the two reads, by any route; nothing about another resource or
   * another time. The caller's answer never waits for it; the stop does.
   */
  public observeRefusal(
    captured: CapturedIntent,
    refusal: "BLOCK" | "ESCALATE" | "AUTHORITY_UNAVAILABLE",
  ): void {
    const plan = this.plans.get(captured);
    const reader = this.reader;
    if (plan === undefined || reader === null || !this.config.interception.observeRefusals) return;
    const window = this.config.interception.refusalWindowMs;
    const observation = (async () => {
      await new Promise<void>((resolve) => setTimeout(resolve, window).unref());
      const read = await reader.refusal(plan);
      this.metrics.refusalObservations.inc({ outcome: read.outcome });
      this.recorder.link({
        event: "REFUSAL_OBSERVATION",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        refusal,
        operation: plan.operation,
        source: plan.precondition.source,
        outcome: read.outcome,
        version_before: plan.precondition.version,
        version_after: read.version,
        read_before_at: plan.precondition.read_at,
        read_after_at: read.readAt,
      });
    })();
    const settle = (): void => {
      this.observing.delete(observation);
    };
    this.observing.add(observation);
    void observation.then(settle, settle);
  }

  /**
   * What a forwarded write's report says of its effect: what the read after
   * it said, or why nothing was read. A write that names no read, or no
   * effect, holds only the upstream's acknowledgement.
   */
  public effectOf(
    captured: CapturedIntent,
    plan: TargetPlan | null,
    observed: ObservedEffect | null,
  ): EffectStatement {
    if (plan === null) return { confirmation: "PENDING", reasonCodes: ["EFFECT_UNDECLARED"] };
    if (typeof plan.effect === "string") {
      return { confirmation: "PENDING", reasonCodes: [plan.effect] };
    }
    // An effect the grant committed to and nothing read: the upstream
    // answered with a redirect, which is not a write to read back after.
    if (observed === null) return { confirmation: "PENDING", reasonCodes: ["EFFECT_NOT_READ"] };
    this.recorder.link({
      event: "EFFECT_OBSERVED",
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      operation: plan.operation,
      confirmation: observed.statement.confirmation,
      mismatched: [...observed.record.mismatched],
      expected_effect_digest: observed.record.expectedEffectDigest,
      observed_effect_digest: observed.record.observedEffectDigest,
      evidence_digest: observed.record.evidenceDigest,
    });
    return observed.statement;
  }
}
