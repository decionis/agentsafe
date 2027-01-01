import type { CapturedIntent, ShadowPipeline } from "@decionis/agent-safe-pipeline";
import type { GuardrailCheck } from "../guardrail/GuardrailCheck.js";
import { GuardrailText } from "../guardrail/GuardrailContent.js";
import { RequestContext } from "../http/RequestContext.js";
import { callerKey, type AgentIdentity } from "../identity/AgentIdentity.js";
import type { AcceptanceDesk } from "./AcceptanceDesk.js";
import type { ActivationFunnel } from "./Activation.js";
import type { AgentGate } from "./AgentGate.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import type { Enforcement } from "./Enforcement.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import { RETRY_OF_HEADER, type GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { IntentBinder } from "./IntentBinder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import { repeatsName } from "./JsonText.js";
import type { MoneyReleases } from "./MoneyReleases.js";
import type { RetryRecords } from "./RetryRecords.js";
import type { ShadowObserver } from "./ShadowObserver.js";
import type { SubjectGate } from "./SubjectGate.js";
import type { TargetWatch } from "./TargetWatch.js";

/**
 * The order a consequential request is taken in, which is the gateway's
 * security: who asks, for whom, under which key, against which target, then
 * the capture, and only then the decision.
 */
export class GovernedRequests {
  public constructor(
    private readonly agents: AgentIdentity | null,
    private readonly agentGate: AgentGate,
    private readonly callers: CapturedCaller,
    private readonly subjects: SubjectGate,
    private readonly retries: RetryRecords,
    private readonly targets: TargetWatch,
    private readonly releases: MoneyReleases,
    /** The content guardrail, when one is configured; see `GatewayDependencies.guardrail`. */
    private readonly guardrail: GuardrailCheck | null,
    private readonly binder: IntentBinder,
    private readonly acceptance: AcceptanceDesk,
    private readonly shadow: ShadowPipeline | null,
    private readonly observer: ShadowObserver,
    private readonly enforcement: Enforcement,
    private readonly activation: ActivationFunnel,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /**
   * A consequential request, through the whole lifecycle. When the gateway
   * pins subjects, a session the request presents is resolved first: one
   * that does not stand is refused before anything else, and the subject of
   * one that does is stated to the authority as `session.subject`, so a
   * write's policy can compare a fact with it.
   */
  public async govern(request: InterceptedRequest, action: string): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "governed" });
    this.recorder.count("governed");
    const startedAt = this.clock();
    // Who is asking comes before anything about what is asked.
    const agent = await this.agentGate.agentOf(request.headers);
    if (agent !== null && "refused" in agent) {
      return this.agentGate.agentRefused(request, action, agent.refused, agent.agent);
    }
    const forbidden =
      agent === null || this.agents === null ? null : await this.agents.stands(agent, action);
    if (forbidden !== null) {
      return this.agentGate.agentRefused(request, action, forbidden, agent?.id ?? null);
    }
    // The bytes are forwarded as they came. Of a name given twice, policy would
    // judge one value and the upstream could act on the other.
    if (this.shadow === null && repeatsName(request.body)) {
      this.metrics.requests.inc({ kind: "body_field_repeated" });
      this.recorder.count("body_field_repeated");
      this.recorder.link({
        event: "BODY_FIELD_REPEATED",
        action,
        reason_codes: ["BODY_FIELD_REPEATED"],
      });
      return GatewayAnswer.own(400, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["BODY_FIELD_REPEATED"],
        execution: "NOT_FORWARDED",
      });
    }
    const session = await this.subjects.sessionOf(request);
    if (typeof session === "string")
      return this.subjects.subjectRefused(request, action, null, session, null);
    // A write whose operation names a subject is for one subject: without a
    // session there is nothing to state to policy or to check its answer by.
    const scoped = this.subjects.scopedOperation(request, action);
    if (scoped !== null) {
      if (session === null) {
        return this.subjects.subjectRefused(
          request,
          action,
          scoped.id,
          "SUBJECT_SESSION_REQUIRED",
          null,
        );
      }
      if (scoped.subject?.response !== undefined) {
        this.subjects.scope(request, { session, operation: scoped.id, action });
      }
    }
    // A key that promised another operation is refused before anything,
    // the target read included, reaches the upstream.
    const retry = this.retries.retryLink(request, agent === null ? null : callerKey(agent));
    if (retry !== null && retry.retryOf !== null && retry.retryOf.requestDigest !== retry.digest) {
      return this.retries.keyReused(request, action, retry.retryOf);
    }
    const retryOf = retry?.retryOf ?? null;
    const target = await this.targets.targetPlan(request, action);
    if (target !== null && "reasonCodes" in target) {
      return this.targets.targetUnreadable(request, action, target);
    }
    // A payment whose amount, currency or subject cannot be read cannot be
    // counted, so it is refused before anyone is asked; in shadow it goes
    // through as everything does, and the observation says so.
    const money = this.releases.moneyOf(request, agent?.id ?? null);
    if (money !== null && !money.facts.ok && this.shadow === null) {
      this.metrics.exposure.inc({ outcome: "UNREADABLE" });
      return GatewayAnswer.own(400, {
        state: "ERROR",
        verdict: null,
        reason_codes: [money.facts.code],
        execution: "NOT_FORWARDED",
      });
    }
    // The guardrail is asked by the gateway, about the bytes it will forward,
    // before the intent is captured: its verdict is bound into the hash. It
    // always answers, UNAVAILABLE included, so its absence is never a pass.
    const guardrail =
      this.guardrail === null
        ? undefined
        : await this.guardrail.check({
            source: "INPUT",
            text: GuardrailText.ofRequest(request, this.guardrail.maxChars),
          });
    let captured: CapturedIntent;
    try {
      captured = this.binder.captureIntent(
        request,
        action,
        session,
        target,
        retryOf,
        guardrail,
        agent,
      );
    } catch (error) {
      const code = error instanceof Error ? error.message : "INTENT_INVALID";
      return GatewayAnswer.own(
        code === "INTENT_TOO_LARGE" || code === "INTENT_TOO_COMPLEX" ? 413 : 400,
        {
          state: "ERROR",
          verdict: null,
          reason_codes: [code],
          execution: "NOT_FORWARDED",
        },
      );
    }
    if (target !== null) this.targets.keep(captured, target);
    this.acceptance.captured(request, captured);
    this.metrics.interceptions.inc({ action });
    this.recorder.count("interceptions");
    this.activation.intercepted();
    return await RequestContext.run({ principal: this.callers.principalOf(captured) }, async () => {
      if (this.shadow !== null) return await this.observer.observe(request, captured, startedAt);
      const answer = await this.enforcement.enforce(
        request,
        captured,
        startedAt,
        GovernedRequests.earliest(session?.expiresAt ?? null, agent?.delegatedUntil ?? null),
      );
      if (retryOf === null || retryOf.dossierId === null) return answer;
      return { ...answer, headers: [...answer.headers, [RETRY_OF_HEADER, retryOf.dossierId]] };
    });
  }

  /** The earlier of two moments, either of which may not apply. */
  private static earliest(a: number | null, b: number | null): number | null {
    return a === null ? b : b === null ? a : Math.min(a, b);
  }
}
