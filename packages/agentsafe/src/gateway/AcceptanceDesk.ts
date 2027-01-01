import { createHash, timingSafeEqual } from "node:crypto";
import type { CapturedIntent, ShadowPipeline } from "@decionis/agent-safe-pipeline";
import { splitTarget, writeBody, type PlanWrite } from "../acceptance/AcceptancePlan.js";
import { signAcceptanceReport, type AcceptanceSigningKey } from "../acceptance/AcceptanceReport.js";
import {
  AcceptanceRuns,
  type AcceptanceHost,
  type Admission,
  type OutageOutcome,
  type RouteFacts,
  type RunAnswer,
  type ShadowOutcome,
} from "../acceptance/AcceptanceRun.js";
import { coverageOf } from "../acceptance/Coverage.js";
import type { EnforcementBoundary } from "../boundary/BoundaryIdentity.js";
import { RequestContext } from "../http/RequestContext.js";
import type { DeploymentFingerprint } from "../posture/DeploymentFingerprint.js";
import type { SecretStore } from "../secrets/SecretStore.js";
import type { CallReader } from "./CallReader.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { ACCEPTANCE_TOKEN_SECRET, type GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { IntentBinder } from "./IntentBinder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { PendingReads } from "./PendingReads.js";
import type { RoutePlan, RouteTable } from "./RouteTable.js";

/** The second gateway an outage case runs on, as far as the run uses it. */
export interface OutageGateway {
  readonly plan: (method: string, path: string, search?: string) => RoutePlan;
  readonly govern: (request: InterceptedRequest, action: string) => Promise<GatewayResponse>;
  readonly passthrough: (request: InterceptedRequest) => Promise<GatewayResponse>;
  readonly close: () => Promise<void>;
}

/** What a gateway that serves acceptance runs is given when it is assembled (ADR 0009). */
export interface AcceptanceParts {
  readonly key: AcceptanceSigningKey;
  /** A client of the same authority in shadow, whatever the gateway's own mode: it forwards nothing. */
  readonly shadow: ShadowPipeline;
  /** A second gateway from this configuration, its authority unreachable and its upstream recording. */
  readonly outage: () => Promise<{
    readonly gateway: OutageGateway;
    readonly writes: () => number;
  }>;
}

/**
 * Where acceptance runs are served (ADR 0009): who may open one, which
 * requests are its writes, and what this gateway lends it.
 */
export class AcceptanceDesk {
  /** Acceptance runs, when the configuration names their key and token; null otherwise. */
  public readonly runs: AcceptanceRuns | null;
  /** The plan write each request a run sent is, by request. */
  private readonly acceptanceWrites = new WeakMap<InterceptedRequest, string>();

  public constructor(
    private readonly config: GatewayConfig,
    acceptance: AcceptanceParts | null,
    private readonly secrets: SecretStore | null,
    private readonly routes: RouteTable,
    private readonly calls: CallReader,
    private readonly binder: IntentBinder,
    private readonly callers: CapturedCaller,
    private readonly observing: PendingReads,
    private readonly boundary: EnforcementBoundary,
    private readonly fingerprint: DeploymentFingerprint,
    private readonly recorder: GatewayRecorder,
    private readonly clock: () => number,
  ) {
    this.runs = acceptance === null ? null : new AcceptanceRuns(this.acceptanceHost(acceptance));
  }

  /**
   * Whether a bearer is the acceptance runs' operator token: compared by
   * digest, in constant time, against the file as it is now, so a rotated
   * token takes effect at once. Never an agent's credential.
   */
  public acceptanceToken(presented: string | undefined): boolean {
    if (this.runs === null || this.secrets === null || presented === undefined) return false;
    const given = createHash("sha256").update(presented).digest();
    return this.secrets
      .get(ACCEPTANCE_TOKEN_SECRET)
      .use((value) => timingSafeEqual(given, createHash("sha256").update(value).digest()));
  }

  public openAcceptance(body: unknown): RunAnswer {
    return this.runs?.open(body) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  public async decideAcceptance(runId: string, write: string): Promise<RunAnswer> {
    return (await this.runs?.decide(runId, write)) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  public async closeAcceptance(runId: string, zone: unknown): Promise<RunAnswer> {
    return (await this.runs?.close(runId, zone)) ?? { status: 404, body: { code: "NOT_FOUND" } };
  }

  /**
   * Whether a request carrying the run header is a write the open run names,
   * sent as named: tracked when it is, refused when it is not. A gateway that
   * serves no run refuses every request carrying the header.
   */
  public admitAcceptance(request: InterceptedRequest, tag: string | undefined): Admission {
    if (tag === undefined) return { kind: "NONE" };
    if (this.runs === null) return { kind: "REFUSE", code: "ACCEPTANCE_RUN_UNKNOWN" };
    const admission = this.runs.admit(tag, request);
    if (admission.kind === "TRACK") this.acceptanceWrites.set(request, admission.name);
    return admission;
  }

  /** The answer to a write a run sent, for one the gateway refused before capturing it. */
  public answeredAcceptance(request: InterceptedRequest, answer: GatewayResponse): void {
    const name = this.acceptanceWrites.get(request);
    if (name === undefined) return;
    const header = (key: string): string | null =>
      answer.headers.find(([candidate]) => candidate === key)?.[1] ?? null;
    this.runs?.answered(name, header("agentsafe-state"), header("agentsafe-execution"));
  }

  /** Tells the open run which intent its write was captured as. */
  public captured(request: InterceptedRequest, captured: CapturedIntent): void {
    const accepted = this.acceptanceWrites.get(request);
    if (accepted !== undefined) this.runs?.captured(accepted, captured.intent.intentId);
  }

  /** What this gateway lends a run: its routes, its reads, its chain and its key. */
  private acceptanceHost(parts: AcceptanceParts): AcceptanceHost {
    return {
      boundaryId: this.boundary.boundaryId,
      fingerprint: this.fingerprint,
      failurePolicy: this.config.authority.failurePolicy,
      coverage: coverageOf(this.routes, this.config),
      route: (write) => this.acceptanceRoute(write),
      decide: async (write) => await this.acceptanceDecide(parts.shadow, write),
      outage: async (write) => await AcceptanceDesk.acceptanceOutage(parts, write),
      settled: async () => {
        await this.observing.settled();
      },
      link: (fields) => this.recorder.link(fields),
      sign: async (report) => await signAcceptanceReport(report, parts.key),
      clock: this.clock,
    };
  }

  /** A plan's write as the listener would have handed it over. */
  private static acceptanceRequest(write: PlanWrite): InterceptedRequest {
    const { path, search } = splitTarget(write.path);
    const body = writeBody(write);
    return {
      method: write.method,
      path,
      search,
      headers: body.length === 0 ? {} : { "content-type": "application/json" },
      body,
      remoteAddress: null,
      encrypted: false,
    };
  }

  private acceptanceRoute(write: PlanWrite): RouteFacts {
    const request = AcceptanceDesk.acceptanceRequest(write);
    const plan = this.calls.plan(request.method, request.path, request.search);
    if (plan.kind !== "GOVERN") return { enforced: false, action: null, targetRead: false };
    const api = this.calls.profileRequest(request);
    return {
      enforced: this.config.authority.mode === "ENFORCEMENT",
      action: plan.action,
      targetRead: api !== null && this.calls.profile()?.stateRead(api) != null,
    };
  }

  /**
   * A plan's write decided in shadow: captured as its route captures it, with
   * no read of its target, asked of the authority in shadow, and forwarded
   * nowhere. The shadow pipeline records the decision on the evidence chain.
   */
  private async acceptanceDecide(shadow: ShadowPipeline, write: PlanWrite): Promise<ShadowOutcome> {
    const request = AcceptanceDesk.acceptanceRequest(write);
    const plan = this.calls.plan(request.method, request.path, request.search);
    const undecided = (code: string): ShadowOutcome => ({
      verdict: null,
      reason_codes: [code],
      decision_id: null,
      dossier_id: null,
    });
    if (plan.kind !== "GOVERN") return undecided("ACCEPTANCE_WRITE_NOT_GOVERNED");
    let captured: CapturedIntent;
    try {
      captured = this.binder.captureIntent(request, plan.action, null, null, null);
    } catch (error) {
      return undecided(error instanceof Error ? error.message : "INTENT_INVALID");
    }
    const observation = await RequestContext.run(
      { principal: this.callers.principalOf(captured) },
      async () => await (await shadow.observe(captured, () => Promise.resolve(null))).observation,
    );
    return {
      verdict: observation.verdict,
      reason_codes: [
        ...(observation.status === "OBSERVED" ? [] : [observation.status]),
        ...observation.reasonCodes,
      ],
      decision_id: observation.decisionId,
      dossier_id: observation.dossierId,
    };
  }

  /**
   * A plan's write through a second gateway built from this configuration,
   * its authority unreachable and its upstream recording, closed after: what
   * it answered, and how many writes reached its upstream.
   */
  private static async acceptanceOutage(
    parts: AcceptanceParts,
    write: PlanWrite,
  ): Promise<OutageOutcome> {
    let second: { readonly gateway: OutageGateway; readonly writes: () => number };
    try {
      second = await parts.outage();
    } catch {
      return {
        status: null,
        execution: null,
        reason_codes: ["ACCEPTANCE_OUTAGE_UNAVAILABLE"],
        upstreamWrites: 0,
      };
    }
    try {
      const request = AcceptanceDesk.acceptanceRequest(write);
      const plan = second.gateway.plan(request.method, request.path, request.search);
      const answer =
        plan.kind === "GOVERN"
          ? await second.gateway.govern(request, plan.action)
          : await second.gateway.passthrough(request);
      let reasonCodes: string[] = [];
      try {
        const body = JSON.parse(answer.body.toString("utf8")) as { reason_codes?: unknown };
        if (Array.isArray(body.reason_codes)) {
          reasonCodes = body.reason_codes.filter(
            (code): code is string => typeof code === "string",
          );
        }
      } catch {
        // An answer that is not the gateway's own JSON carries no reason codes.
      }
      return {
        status: answer.status,
        execution: answer.headers.find(([name]) => name === "agentsafe-execution")?.[1] ?? null,
        reason_codes: reasonCodes,
        upstreamWrites: second.writes(),
      };
    } finally {
      await second.gateway.close();
    }
  }
}
