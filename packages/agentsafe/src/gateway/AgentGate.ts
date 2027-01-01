import type { CapturedIntent } from "@decionis/agent-safe-pipeline";
import {
  AGENT_REFUSAL_STATUS,
  AGENT_TOKEN_HEADER,
  type AdmittedAgent,
  type AgentIdentity,
  type AgentRefusal,
  type RefusedAgent,
} from "../identity/AgentIdentity.js";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import { AGENT_CHALLENGE, type GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import { RefusalSampler } from "./RefusalSampler.js";
import type { Upstream } from "./Upstream.js";

/** An agent that may no longer act, found once its request had a token and before it was sent. */
export class AgentStopped extends Error {
  public constructor(
    public readonly code: AgentRefusal,
    public readonly agent: string | null,
  ) {
    super(code);
  }
}

/**
 * The gate every request passes first: which agent is asking, whether it may
 * still act, and how a refusal of one is answered and recorded.
 */
export class AgentGate {
  /** Who resumed a hold, and the token they did it with, for its one send; the hold itself keeps no token. */
  private readonly resumedWith = new WeakMap<
    InterceptedRequest,
    { readonly token: string; readonly agent: AdmittedAgent }
  >();
  /**
   * One sampler for each code, and for each agent and code: a flood without a
   * token never uses up the lines a suspended agent's attempt is owed.
   */
  private readonly agentRefusals = new Map<string, RefusalSampler<AgentRefusal>>();

  public constructor(
    private readonly config: GatewayConfig,
    private readonly agents: AgentIdentity | null,
    private readonly callers: CapturedCaller,
    private readonly upstream: Upstream,
    private readonly recorder: GatewayRecorder,
    private readonly security: SecurityEvents,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {}

  /**
   * The upstream's token for a request, then the agent once more: minting can
   * take seconds, so who may ask is asked after it, on every path.
   */
  public async tokenFor(
    request: InterceptedRequest,
    stopped: () => Promise<AgentStopped | null>,
  ): Promise<string | null> {
    const token = await this.upstream.token(this.agentTokenOf(request));
    const found = await stopped();
    if (found !== null) throw found;
    return token;
  }

  public async agentStopped(captured: CapturedIntent): Promise<AgentStopped | null> {
    const code = await this.agentStands(captured);
    return code === null ? null : new AgentStopped(code, this.callers.agentIdOf(captured));
  }

  public async readerStopped(agent: AdmittedAgent | null): Promise<AgentStopped | null> {
    if (agent === null || this.agents === null) return null;
    const code = await this.agents.stands(agent, null);
    return code === null ? null : new AgentStopped(code, agent.id);
  }

  /** The agent's token a request is sent for, where it is exchanged: its own, or the one that resumed it. */
  public agentTokenOf(request: InterceptedRequest): string | null {
    return (
      this.resumedWith.get(request)?.token ?? request.headers[AGENT_TOKEN_HEADER]?.trim() ?? null
    );
  }

  /** The agent a request presents (ADR 0017): null when none is configured, or none is presented or required. */
  public async agentOf(
    headers: Readonly<Record<string, string>>,
    presented: string | undefined = headers[AGENT_TOKEN_HEADER],
  ): Promise<AdmittedAgent | RefusedAgent | null> {
    if (this.agents === null) return null;
    const agent = await this.agents.admit(headers, presented);
    if (agent === null) this.metrics.requests.inc({ kind: "agent_unidentified" });
    return agent;
  }

  /**
   * Counts and records a refusal of an agent. One whose token did not stand is
   * sampled on the security stream, so a flood without a token cannot grow the
   * chain with its rate; one that names an agent is a line on the chain.
   */
  public agentRefusal(code: AgentRefusal, agent: string | null): AgentRefusal {
    this.recordAgentRefusal(code, agent);
    return code;
  }

  /** As `agentRefusal`; false when the refusal was only counted, being one too many in its window. */
  private recordAgentRefusal(code: AgentRefusal, agent: string | null): boolean {
    this.metrics.requests.inc({ kind: "agent_refused" });
    this.recorder.count("agent_refused");
    const key = `${code}\n${agent ?? ""}`;
    let sampler = this.agentRefusals.get(key);
    if (sampler === undefined) {
      sampler = this.agentRefusalSampler(agent);
      this.agentRefusals.set(key, sampler);
    }
    return sampler.refuse(code);
  }

  /** Where one agent's refusals are written, by name, or those of callers nobody can name. */
  private agentRefusalSampler(agent: string | null): RefusalSampler<AgentRefusal> {
    if (agent === null) {
      return new RefusalSampler(
        (code) => this.security.emit({ event: "AUTH_FAILED", method: "agent_token", code }),
        (code, count) =>
          this.security.emit({
            event: "AUTH_FAILED_SUPPRESSED",
            method: "agent_token",
            code,
            count,
          }),
      );
    }
    return new RefusalSampler(
      (code) => this.recorder.link({ event: "AGENT_REFUSED", agent, reason_codes: [code] }),
      (code, count) =>
        this.recorder.link({
          event: "AGENT_REFUSED_SUPPRESSED",
          agent,
          reason_codes: [code],
          count,
        }),
    );
  }

  /** An agent refused before any policy was asked: the gateway's own answer, and a report line. */
  public agentRefused(
    request: InterceptedRequest,
    action: string,
    code: AgentRefusal,
    agent: string | null = null,
  ): GatewayResponse {
    const recorded = this.recordAgentRefusal(code, agent);
    const status = AGENT_REFUSAL_STATUS[code];
    // One line per request without a token would let anyone fill the log.
    if (recorded)
      this.recorder.report({
        event: "INTERCEPTED",
        at: new Date(this.clock()).toISOString(),
        method: request.method.toUpperCase(),
        path: request.path,
        action,
        state: "REFUSED",
        verdict: null,
        reason_codes: [code],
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
        ...(agent === null ? {} : { agent }),
      });
    return GatewayAnswer.own(
      status,
      { state: "REFUSED", verdict: null, reason_codes: [code], execution: "NOT_FORWARDED" },
      status === 401 ? { "www-authenticate": AGENT_CHALLENGE } : {},
    );
  }

  /** Why the agent an intent was captured for may not take its action now; null when it may, or there is none. */
  private async agentStands(captured: CapturedIntent): Promise<AgentRefusal | null> {
    const agent = this.callers.capturedAgent(captured);
    if (this.agents === null) return null;
    // Held before identity was required: nobody can say whose it is.
    if (agent === null) return this.agents.required ? "AGENT_TOKEN_REQUIRED" : null;
    return await this.agents.stands(agent, captured.intent.action);
  }

  /**
   * Whether a request may still be sent for: the agent it was captured for,
   * and the credential that resumed it, which can be another of that agent's.
   */
  public async runnerStands(
    request: InterceptedRequest,
    captured: CapturedIntent,
  ): Promise<AgentRefusal | null> {
    const refused = await this.agentStands(captured);
    const resumed = this.resumedWith.get(request);
    if (refused !== null || resumed === undefined || this.agents === null) return refused;
    return await this.agents.stands(resumed.agent, captured.intent.action);
  }

  /** Keeps who resumed a held request, and with what token, for its one send. */
  public resumed(
    request: InterceptedRequest,
    by: { readonly token: string; readonly agent: AdmittedAgent },
  ): void {
    this.resumedWith.set(request, by);
  }

  /** Writes the refusals still only counted, once the gateway stops. */
  public flush(): void {
    for (const sampler of this.agentRefusals.values()) sampler.flush();
  }
}
