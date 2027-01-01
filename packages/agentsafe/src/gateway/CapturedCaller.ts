import type { CapturedIntent } from "@decionis/agent-safe-pipeline";
import {
  callerKey,
  statedDelegators,
  type AdmittedAgent,
  type AgentIdentity,
} from "../identity/AgentIdentity.js";
import type { GatewayConfig } from "./GatewayConfig.js";

/** Who a captured intent is for, read from its own hashed context and nowhere else. */
export class CapturedCaller {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly agents: AgentIdentity | null,
  ) {}

  /** The verified agent an intent was captured for, as its hashed context names it; null for none. */
  public agentIdOf(captured: CapturedIntent): string | null {
    return this.capturedAgent(captured)?.id ?? null;
  }

  /** Whose work a captured intent is, as `callerKey` says it; null when no agent was presented. */
  public callerOf(captured: CapturedIntent): string | null {
    const agent = this.capturedAgent(captured);
    return agent === null ? null : callerKey(agent);
  }

  /** The verified agent in full, as far as the context states it. */
  public capturedAgent(
    captured: CapturedIntent,
  ): Pick<AdmittedAgent, "id" | "credential" | "delegators" | "issuer" | "onBehalfOf"> | null {
    if (this.agents === null) return null;
    const agent = captured.intent.context["agent"] as
      | Readonly<Partial<Record<"id" | "credential" | "issuer" | "on_behalf_of", unknown>>>
      | undefined;
    if (typeof agent?.id !== "string" || typeof agent.credential !== "string") return null;
    return {
      id: agent.id,
      credential: agent.credential,
      issuer: String(agent.issuer),
      onBehalfOf: typeof agent.on_behalf_of === "string" ? agent.on_behalf_of : null,
      delegators: statedDelegators(agent),
    };
  }

  /** Whom the request runs as: the verified agent, the claimed principal, or the gateway's actor. */
  public principalOf(captured: CapturedIntent): string {
    const agent = this.agentIdOf(captured);
    if (agent !== null) return agent;
    const claimed = captured.intent.context["claimed_principal"];
    return typeof claimed === "string" ? claimed : this.config.actor.id;
  }
}
