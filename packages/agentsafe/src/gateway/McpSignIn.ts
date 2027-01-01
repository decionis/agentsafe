import type { McpSession } from "../adapters/mcp/McpGuard.js";
import {
  AGENT_TOKEN_HEADER,
  type AgentIdentity,
  type AgentRefusal,
} from "../identity/AgentIdentity.js";
import type { AgentGate } from "./AgentGate.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { SessionRefusal, SubjectSessions } from "./SubjectSessions.js";

/** Who a `/mcp` request is for, and what a client is told about signing in. */
export class McpSignIn {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly agents: AgentIdentity | null,
    private readonly agentGate: AgentGate,
    private readonly sessions: SubjectSessions | null,
  ) {}

  /**
   * The caller's subject for an MCP request, as for any governed request:
   * none when the gateway pins no subjects or the request presents no
   * session, the subject when its session stands, the refusal otherwise.
   */
  public async subject(
    headers: Readonly<Record<string, string>>,
  ): Promise<McpSession | SessionRefusal | AgentRefusal> {
    const presented = this.mcpToken(headers);
    if (typeof presented === "object") return this.agentGate.agentRefusal(presented.refused, null);
    const agent = await this.agentGate.agentOf(headers, presented);
    if (agent !== null && "refused" in agent) {
      return this.agentGate.agentRefusal(agent.refused, agent.agent);
    }
    const scopes = this.config.mcp?.oauth?.scopes ?? [];
    if (agent !== null && !scopes.every((scope) => agent.scopes.includes(scope))) {
      return this.agentGate.agentRefusal("AGENT_SCOPE_INSUFFICIENT", agent.id);
    }
    const agents = this.agents;
    const verified =
      agent === null || agents === null
        ? {}
        : { agent: { ...agent, stands: (action: string) => agents.stands(agent, action) } };
    const session = this.sessions === null ? null : await this.sessions.resolve(headers);
    if (session === null) return verified;
    if (typeof session === "string") return session;
    return {
      ...verified,
      subject: session.subject,
      ...(session.actor === undefined || session.actorChain === undefined
        ? {}
        : { actor: session.actor, actorChain: session.actorChain }),
    };
  }

  /**
   * The agent's token on a `/mcp` request: `AgentSafe-Agent-Token`, or, where
   * clients sign in with OAuth, `Authorization: Bearer`. One of them: two
   * would be two answers to who is asking.
   */
  public mcpToken(
    headers: Readonly<Record<string, string>>,
  ): string | undefined | { readonly refused: AgentRefusal } {
    const own = headers[AGENT_TOKEN_HEADER];
    const authorization = headers["authorization"];
    if (this.config.mcp?.oauth == null || authorization === undefined) return own;
    if (own !== undefined) return { refused: "AGENT_TOKEN_AMBIGUOUS" };
    const bearer = /^bearer +(\S+)$/i.exec(authorization.trim())?.[1];
    return bearer ?? { refused: "AGENT_TOKEN_INVALID" };
  }

  /** `/mcp`'s Protected Resource Metadata (RFC 9728), at the one path its address gives; null anywhere else. */
  public metadata(path: string): Record<string, unknown> | null {
    const oauth = this.config.mcp?.oauth;
    if (oauth == null || path !== new URL(McpSignIn.metadataUrl(oauth.resource)).pathname)
      return null;
    return {
      resource: oauth.resource,
      authorization_servers: (this.config.identity?.issuers ?? []).map((issuer) => issuer.issuer),
      bearer_methods_supported: ["header"],
      ...(oauth.scopes.length === 0 ? {} : { scopes_supported: [...oauth.scopes] }),
    };
  }

  /** What a refused `/mcp` request is told about signing in; null when it cannot, or signing in would not help. */
  public challenge(code: string): string | null {
    const oauth = this.config.mcp?.oauth;
    if (oauth == null) return null;
    const error =
      code === "AGENT_TOKEN_REQUIRED"
        ? []
        : code === "AGENT_TOKEN_INVALID"
          ? ['error="invalid_token"']
          : code === "AGENT_SCOPE_INSUFFICIENT"
            ? ['error="insufficient_scope"']
            : null;
    if (error === null) return null;
    return `Bearer ${[
      ...error,
      ...(oauth.scopes.length === 0 ? [] : [`scope="${oauth.scopes.join(" ")}"`]),
      `resource_metadata="${McpSignIn.metadataUrl(oauth.resource)}"`,
    ].join(", ")}`;
  }

  private static metadataUrl(resource: string): string {
    const { origin, pathname } = new URL(resource);
    return `${origin}/.well-known/oauth-protected-resource${pathname}`;
  }
}
