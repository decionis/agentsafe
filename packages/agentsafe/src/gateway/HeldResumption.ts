import { RequestContext } from "../http/RequestContext.js";
import {
  AGENT_REFUSAL_STATUS,
  AGENT_TOKEN_HEADER,
  callerKey,
  type AdmittedAgent,
  type AgentRefusal,
} from "../identity/AgentIdentity.js";
import type { EscalationResolver } from "../service/EscalationResolver.js";
import type { AgentGate } from "./AgentGate.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import { AGENT_CHALLENGE, type GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { GatewayState } from "./GatewayReport.js";
import type { GrantExecution } from "./GrantExecution.js";
import type { HoldRegister } from "./HoldRegister.js";
import type { OwnPolicyApprovals } from "./OwnPolicyApprovals.js";

/** A caller coming back to a hold: whether it is theirs, and what the authority says of it now. */
export class HeldResumption {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly agentGate: AgentGate,
    private readonly callers: CapturedCaller,
    private readonly holds: HoldRegister,
    private readonly approvals: OwnPolicyApprovals,
    private readonly resolver: EscalationResolver | null,
    private readonly execution: GrantExecution,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /**
   * Whether this caller may ask after a hold: null when it may. The resume
   * token is not enough where agents are verified: another agent's hold is
   * answered as one that is not there, answered already or not. A caller with
   * no agent, asking after a hold that has none, is told as before. The listener asks
   * this before `escalation`; `resume` asks it itself.
   */
  public async holdCaller(
    intentId: string,
    headers: Readonly<Record<string, string>>,
  ): Promise<AgentRefusal | "ESCALATION_NOT_HELD" | null> {
    const asked = await this.askedAfterHold(intentId, headers);
    return "refused" in asked ? asked.refused : null;
  }

  /** `holdCaller`, with the agent that asked when it may. */
  private async askedAfterHold(
    intentId: string,
    headers: Readonly<Record<string, string>>,
  ): Promise<
    | { readonly refused: AgentRefusal | "ESCALATION_NOT_HELD" }
    | { readonly agent: AdmittedAgent | null }
  > {
    const agent = await this.agentGate.agentOf(headers);
    if (agent !== null && "refused" in agent) {
      return { refused: this.agentGate.agentRefusal(agent.refused, agent.agent) };
    }
    const held = this.holds.heldHere(intentId);
    const owner =
      held === undefined
        ? (this.approvals.answered(intentId)?.caller ?? null)
        : this.callers.callerOf(held.captured);
    const known = held !== undefined || this.approvals.answered(intentId) !== undefined;
    const caller = agent === null ? null : callerKey(agent);
    return known && owner !== caller ? { refused: "ESCALATION_NOT_HELD" } : { agent };
  }

  /**
   * Asks the authority again about a held intent. Only a fresh `ALLOW` with
   * a grant executes, once; anything else is still held or refused. The
   * gateway never turns the hold into permission on its own.
   */
  public async resume(
    intentId: string,
    resumeToken: string | null,
    headers: Readonly<Record<string, string>> = {},
  ): Promise<GatewayResponse> {
    this.metrics.requests.inc({ kind: "control" });
    const asked = await this.askedAfterHold(intentId, headers);
    if ("refused" in asked) {
      const { refused } = asked;
      const status = refused === "ESCALATION_NOT_HELD" ? 404 : AGENT_REFUSAL_STATUS[refused];
      return GatewayAnswer.own(
        status,
        {
          state: refused === "ESCALATION_NOT_HELD" ? "ERROR" : "REFUSED",
          verdict: null,
          reason_codes: [refused],
          execution: "NOT_FORWARDED",
        },
        status === 401 ? { "www-authenticate": AGENT_CHALLENGE } : {},
      );
    }
    if (this.config.authority.ownPolicy)
      return this.approvals.resumeOwnPolicy(intentId, resumeToken);
    const entry = this.holds.heldFor(intentId, resumeToken);
    if (typeof entry === "string") {
      // A wrong token leaves the hold where it is: its owner can still resume.
      return GatewayAnswer.own(entry === "ESCALATION_NOT_HELD" ? 404 : 403, {
        state: "ERROR",
        verdict: null,
        reason_codes: [entry],
        execution: "NOT_FORWARDED",
      });
    }
    if (entry.handoff === null || this.resolver === null) {
      return GatewayAnswer.own(409, {
        state: "ESCALATE",
        verdict: "ESCALATE",
        reason_codes: ["ESCALATION_NOT_RESUMABLE", "PRESENCE_NOT_CONFIGURED"],
        execution: "HELD",
        intent_id: intentId,
        decision_id: entry.decision.decisionId,
        dossier_id: entry.decision.dossierId,
      });
    }
    const startedAt = this.clock();
    const resolution = await this.resolver.resume(entry.captured, {
      ...entry.handoff,
      intent: entry.captured.intent,
    });
    if (resolution.kind === "PENDING") {
      return GatewayAnswer.own(202, {
        state: "ESCALATE",
        verdict: "ESCALATE",
        reason_codes: resolution.reasonCodes,
        execution: "HELD",
        intent_id: intentId,
        decision_id: entry.decision.decisionId,
        dossier_id: entry.decision.dossierId,
        escalation: resolution.handoff,
      });
    }
    if (resolution.kind === "REFUSED") {
      this.holds.release(intentId);
      const state: GatewayState = resolution.failClosed ? "AUTHORITY_UNAVAILABLE" : "BLOCK";
      this.recorder.link({
        event: "ESCALATION_REFUSED",
        intent_id: intentId,
        reason_codes: [...resolution.reasonCodes],
        fail_closed: resolution.failClosed,
      });
      return GatewayAnswer.own(resolution.failClosed ? 503 : 403, {
        state,
        verdict: resolution.failClosed ? null : "BLOCK",
        reason_codes: resolution.reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    // One resume runs the request: another replica, or a second call, that
    // reaches this point for the same hold finds it already taken.
    const claimed = this.holds.claim(intentId);
    this.metrics.held.set(this.holds.sweep());
    if (claimed === undefined) {
      return GatewayAnswer.own(409, {
        state: "ERROR",
        verdict: null,
        reason_codes: ["ESCALATION_ALREADY_RESUMED"],
        execution: "NOT_FORWARDED",
        intent_id: intentId,
      });
    }
    const presented = headers[AGENT_TOKEN_HEADER]?.trim();
    if (presented !== undefined && asked.agent !== null) {
      this.agentGate.resumed(claimed.request, { token: presented, agent: asked.agent });
    }
    return await RequestContext.run({ principal: this.callers.principalOf(claimed.captured) }, () =>
      this.execution.execute(
        claimed.request,
        claimed.captured,
        resolution.decision,
        startedAt,
        null,
      ),
    );
  }
}
