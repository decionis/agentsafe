import { AsyncLocalStorage } from "node:async_hooks";
import type {
  AuditRecorder,
  AuthorizationVerifier,
  DecisionAuthority,
  IntentCapture,
  JsonObject,
  ShadowPipeline,
  WorkloadSignal,
} from "@decionis/agent-safe-pipeline";
import { McpGuard, type McpGuardOptions } from "../adapters/mcp/McpGuard.js";
import { McpHttpClient } from "../adapters/mcp/McpHttpClient.js";
import { McpHttpFront } from "../adapters/mcp/McpHttpFront.js";
import { McpProxy, initializeUpstream, upstreamInvoke } from "../adapters/mcp/McpProxy.js";
import type { McpSessionState } from "../adapters/mcp/McpSessionSeal.js";
import { boundarySignal, type EnforcementBoundary } from "../boundary/BoundaryIdentity.js";
import { CredentialError } from "../credential/CredentialError.js";
import type { LocalEscalation } from "../edge/LocalEscalation.js";
import type { GuardrailCheck } from "../guardrail/GuardrailCheck.js";
import {
  AGENT_TOKEN_HEADER,
  type AgentIdentity,
  type AgentRefusal,
} from "../identity/AgentIdentity.js";
import type { EscalationResolver } from "../service/EscalationResolver.js";
import {
  SESSION_HEADER,
  SUBJECT_TOKEN_HEADER,
  TENANT_KEY_HEADER,
  type GatewayConfig,
} from "./GatewayConfig.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { McpSignIn } from "./McpSignIn.js";
import type { OwnPolicyApprovals } from "./OwnPolicyApprovals.js";
import type { McpParts } from "./assembly/McpAssembly.js";

/** One `/mcp` request: its caller's token, and the upstream's minted for it. */
interface McpCall {
  readonly agentToken: string | null;
  readonly forwarded: string | null;
  readonly standing: () => Promise<AgentRefusal | null>;
  minted: Promise<string> | null;
}

/** Builds `/mcp`: an agent session over an upstream session, decided as an HTTP request is. */
export class McpSessions {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly capture: IntentCapture,
    private readonly guardrail: GuardrailCheck | null,
    private readonly boundary: EnforcementBoundary,
    private readonly workload: WorkloadSignal | null,
    private readonly shadow: ShadowPipeline | null,
    private readonly resolver: EscalationResolver | null,
    /**
     * With your own policy enforced: the calls `/mcp` holds for
     * `agentsafe approve` or `deny`, shared by every agent session; null
     * otherwise.
     */
    private readonly mcpLocal: LocalEscalation | null,
    private readonly approvals: OwnPolicyApprovals,
    private readonly agents: AgentIdentity | null,
    private readonly signIn: McpSignIn,
    private readonly recorder: GatewayRecorder,
    private readonly version: string,
    private readonly clock: () => number,
  ) {}

  /**
   * `/mcp` (ADR 0013): one agent session per `initialize`, each over an
   * upstream session of its own, decided by this gateway's authority in its
   * one mode, with its capture, boundary and evidence, as stdio is.
   */
  public front(
    settings: NonNullable<GatewayConfig["mcp"]>,
    parts: McpParts,
    deciding: {
      readonly authority: DecisionAuthority;
      readonly verifier: AuthorizationVerifier;
      readonly audit: AuditRecorder;
    },
  ): McpHttpFront {
    const reads = new Set(settings.reads);
    /** What belongs to one request and no other in its session, two of which can run at once. */
    const calls = new AsyncLocalStorage<McpCall>();
    /** One agent session over `client`, forwarding what `forwarded` holds, when it forwards. */
    const session = (client: McpHttpClient, forwarded: { value: string | null }) => {
      const guard = new McpGuard({
        tools: parts.profile.tools().map((tool) => ({
          tool,
          invoke: upstreamInvoke(client, tool) as (args: JsonObject) => Promise<unknown>,
          ready: async () => await client.ready(),
        })),
        profile: parts.profile,
        authority: deciding.authority,
        verifier: deciding.verifier,
        tenantId: this.config.authority.tenantId,
        actor: this.config.actor,
        audit: deciding.audit,
        capture: this.capture,
        // The same guardrail an HTTP request is asked about, on the tool's arguments.
        ...(this.guardrail === null ? {} : { guardrail: this.guardrail }),
        // The intent names this boundary, so the grant is presentable here and nowhere else.
        signals: {
          boundary: boundarySignal(this.boundary),
          ...(this.workload === null ? {} : { workload: this.workload }),
        },
        boundaryId: this.boundary.boundaryId,
        ...(this.workload?.digest === undefined ? {} : { workloadDigest: this.workload.digest }),
        // A held call is resumed, within its session, by the same call made again.
        ...this.mcpEscalation(),
        link: (fields) => {
          this.recorder.link(fields);
        },
        clock: this.clock,
      });
      const proxy = new McpProxy({
        mode: this.config.authority.mode,
        upstream: client,
        guard,
        reads,
        ...(this.shadow === null ? {} : { shadow: this.shadow }),
        transport: "streamable-http",
        listChanged: false,
        serverInfo: { name: "agentsafe", version: this.version },
        onCall: (event) => {
          this.recorder.report({ ...event, at: new Date(this.clock()).toISOString() });
        },
      });
      return {
        proxy,
        state: () => client.state,
        forward: (value: string | null) => {
          forwarded.value = value;
        },
        close: async (own = false) => {
          client.close(own);
          await client.ended();
        },
      };
    };
    /** A client of the MCP server: a new session, or the one `resume` names. */
    const client = (forwarded: { value: string | null }, resume?: McpSessionState) => {
      const { tokens } = parts;
      let last: string | null = null;
      const credential =
        tokens !== null
          ? {
              header: "authorization",
              // This request's own token, minted once for it, and its agent
              // asked about again after: what is checked is what is sent.
              value: async () => {
                const call = calls.getStore();
                if (call === undefined) throw new CredentialError("UPSTREAM_TOKEN_MISSING");
                call.minted ??= tokens.token(call.agentToken);
                const token = await call.minted;
                const refused = await call.standing();
                if (refused !== null) throw new CredentialError(refused);
                last = `Bearer ${token}`;
                return last;
              },
              // The session's own last token while it is good; without one, nothing is sent.
              closing: () =>
                last !== null && tokens.holds(last.slice("Bearer ".length)) ? last : undefined,
              refused: (value: string) => tokens.forget(value.slice("Bearer ".length)),
            }
          : settings.forwardHeader === null
            ? parts.credential
            : {
                header: settings.forwardHeader,
                value: () => {
                  const call = calls.getStore();
                  return call === undefined ? forwarded.value : call.forwarded;
                },
                closing: () => forwarded.value,
              };
      return new McpHttpClient({
        url: settings.upstream,
        fetch: parts.egress.fetch,
        timeoutMs: this.config.upstream.timeoutMs,
        ...(credential === null ? {} : { credential }),
        ...(resume === undefined ? {} : { resume }),
      });
    };
    return new McpHttpFront({
      allowedOrigins: new Set(settings.allowedOrigins),
      credentialHeaders: [
        TENANT_KEY_HEADER,
        SESSION_HEADER,
        SUBJECT_TOKEN_HEADER,
        ...(this.agents === null ? [] : [AGENT_TOKEN_HEADER]),
        ...(settings.oauth == null ? [] : ["authorization"]),
        ...(settings.forwardHeader === null ? [] : [settings.forwardHeader]),
      ],
      maxSessions: settings.maxSessions,
      idleMs: settings.sessionIdleMs,
      maxAgeMs: settings.sessionMaxAgeMs,
      clock: this.clock,
      ...(settings.forwardHeader === null ? {} : { forwardHeader: settings.forwardHeader }),
      scope: async (request, subject, work) => {
        const token = this.signIn.mcpToken(request.headers);
        const { agent } = subject;
        return await calls.run(
          {
            agentToken: typeof token === "string" ? token.trim() : null,
            forwarded:
              settings.forwardHeader === null
                ? null
                : (request.headers[settings.forwardHeader] ?? null),
            standing: async () =>
              agent === undefined || this.agents === null
                ? null
                : await this.agents.stands(agent, null),
            minted: null,
          },
          work,
        );
      },
      ...(parts.seal === null
        ? {}
        : {
            seal: parts.seal,
            resume: (state: McpSessionState) => {
              const forwarded = { value: null };
              return session(client(forwarded, state), forwarded);
            },
          }),
      open: async (initial) => {
        const forwarded = { value: initial };
        const opened = client(forwarded);
        try {
          await initializeUpstream(opened, this.version);
        } catch (error) {
          opened.close();
          throw error;
        }
        return session(opened, forwarded);
      },
    });
  }

  /**
   * Who answers a `/mcp` session's escalations. Decionis, through the
   * resolver that resumes the gateway's own holds, when an escalation mode is
   * configured (only enforcement has one). With your own policy, an operator
   * on this machine, once `agentsafe proxy` has opened the approval channel:
   * the hold's id is in the model's answer, and the same call made again
   * after `agentsafe approve` runs once. Without the channel, the model is
   * told plainly that nobody here can approve it.
   */
  private mcpEscalation(): Pick<McpGuardOptions, "escalation" | "approver"> {
    if (this.config.escalation.mode !== "NONE") {
      return { escalation: this.resolver as EscalationResolver };
    }
    if (this.mcpLocal === null) return {};
    return !this.approvals.approvable
      ? { approver: "none" }
      : { escalation: this.mcpLocal, approver: "local" };
  }
}
