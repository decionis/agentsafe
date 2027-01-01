import type {
  CapturedIntent,
  ShadowObservation,
  ShadowPipeline,
} from "@decionis/agent-safe-pipeline";
import type { AgentGate } from "./AgentGate.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { GatewayAnswer, type UpstreamFailure } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { ExposureReport } from "./GatewayReport.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { MoneyReleases } from "./MoneyReleases.js";
import type { PendingReads } from "./PendingReads.js";
import type { ShadowReports } from "./ShadowReports.js";
import type { SubjectGate } from "./SubjectGate.js";
import type { Upstream } from "./Upstream.js";
import type { UpstreamFailures } from "./UpstreamFailures.js";

/**
 * A governed request in shadow: sent on unchanged while the authority is
 * asked what it would have decided, and reported once it has answered.
 */
export class ShadowObserver {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly shadow: ShadowPipeline | null,
    private readonly upstream: Upstream,
    private readonly agentGate: AgentGate,
    private readonly callers: CapturedCaller,
    private readonly subjects: SubjectGate,
    private readonly failures: UpstreamFailures,
    private readonly releases: MoneyReleases,
    private readonly reports: ShadowReports,
    private readonly observing: PendingReads,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /**
   * The observation, when it has settled by now or settles within `waitMs`;
   * otherwise null. With 0 it never waits: an already settled promise wins
   * the race against the resolved sentinel because it is listed first.
   */
  private static async settledWithin(
    observation: Promise<ShadowObservation>,
    waitMs: number,
  ): Promise<ShadowObservation | null> {
    const late = Symbol("late");
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline =
      waitMs <= 0
        ? Promise.resolve(late)
        : new Promise<typeof late>((resolve) => {
            timer = setTimeout(() => resolve(late), waitMs);
          });
    try {
      const winner = await Promise.race([observation, deadline]);
      return winner === late ? null : winner;
    } catch {
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  /** The request forwarded, its answer relayed, and its observation reported when it settles. */
  public async observe(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
  ): Promise<GatewayResponse> {
    const shadow = this.shadow;
    if (shadow === null) throw new Error("MODE_MISMATCH");
    const forwardStarted = this.clock();
    const run = await shadow.observe(captured, async () => {
      const token = await this.agentGate.tokenFor(
        request,
        async () => await this.agentGate.agentStopped(captured),
      );
      return await this.upstream.send(
        request.method.toUpperCase(),
        request.path,
        request.search,
        this.upstream.headersFor(
          request,
          { "x-agent-safe-intent-hash": captured.intentHash },
          token,
        ),
        request.body,
        this.upstream.signal(),
      );
    });
    this.metrics.observeForwardLatency(this.clock() - forwardStarted);
    const production = run.production;
    let upstreamStatus: number | null = null;
    let failure: UpstreamFailure | null = null;
    let answer: GatewayResponse;
    if (production.status === "COMPLETED") {
      upstreamStatus = production.result.status;
      // What the policy would have decided, if it is known by now (or within
      // the wait the operator allows): the caller sees it, and nothing waits
      // longer than that for it.
      const seen = await ShadowObserver.settledWithin(
        run.observation,
        this.config.shadowVerdictWaitMs,
      );
      answer = this.subjects.answer(request, production.result, {
        "agentsafe-mode": "SHADOW",
        "agentsafe-execution": "PASSTHROUGH",
        "agentsafe-shadow-verdict": seen === null ? "PENDING" : (seen.verdict ?? "NONE"),
        ...(seen?.decisionId ? { "agentsafe-decision-id": seen.decisionId } : {}),
      });
    } else {
      failure = this.failures.failureOf(production.error);
      answer = GatewayAnswer.failed(failure);
    }
    // The observation settles on its own bound and is reported when it does;
    // the client's response never waits for the authority, nor the ledger.
    const money = this.releases.moneyOf(request, this.callers.agentIdOf(captured));
    const settled = (observation: ShadowObservation, exposure: ExposureReport | null): void => {
      this.metrics.shadowDecisions.inc({ verdict: observation.verdict ?? "NONE" });
      if (exposure !== null) this.reports.ledger.recordExposure(exposure.status);
      this.recorder.count("shadow");
      this.reports.ledger.record(
        captured.intent.action,
        observation.verdict,
        new Date(this.clock()).toISOString(),
        upstreamStatus,
      );
      this.recorder.report({
        ...this.recorder.interception(request, captured, startedAt),
        state: "SHADOW",
        verdict: observation.verdict,
        // A forward that failed says so after the authority's codes, and
        // whether it can have reached the upstream.
        reason_codes: [
          ...(observation.status === "OBSERVED" ? [] : [observation.status]),
          ...observation.reasonCodes,
          ...(failure === null ? [] : [failure.code]),
        ],
        execution: failure?.execution ?? "PASSTHROUGH",
        decision_id: observation.decisionId,
        dossier_id: observation.dossierId,
        upstream_status: upstreamStatus,
        finalization: null,
        authority_ms: observation.durationMs,
        ...(exposure === null ? {} : { exposure }),
      });
      this.reports.shadowReportOnCadence();
    };
    void run.observation.then((observation: ShadowObservation) => {
      // The ledger is asked only after an ALLOW, as it would be in enforcement.
      if (money === null || observation.verdict !== "ALLOW") {
        settled(observation, null);
        return;
      }
      const probing = this.releases.observeExposure(money, captured).then(
        (exposure) => settled(observation, exposure),
        () => settled(observation, null),
      );
      this.observing.add(probing);
      void probing.finally(() => this.observing.delete(probing));
    });
    return answer;
  }
}
