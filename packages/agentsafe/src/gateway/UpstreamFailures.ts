import { CredentialError } from "../credential/CredentialError.js";
import { EgressError } from "../egress/EgressError.js";
import { CLIENT_CERTIFICATE_REFUSED } from "../egress/GuardedFetch.js";
import { AGENT_REFUSAL_STATUS } from "../identity/AgentIdentity.js";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import { AgentStopped, type AgentGate } from "./AgentGate.js";
import type { UpstreamFailure } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";

/**
 * The transport codes of a send that ended before a connection to the
 * upstream existed: the name did not resolve, or the connection was refused
 * or never made. Nothing of the request left this process.
 */
const BEFORE_CONNECTION: ReadonlySet<string> = new Set([
  "ENOTFOUND",
  "EAI_AGAIN",
  "EAI_FAIL",
  "ECONNREFUSED",
  "UND_ERR_CONNECT_TIMEOUT",
]);
/**
 * A transport's codes for a handshake the upstream refused: its own
 * certificate did not verify here, or it refused the gateway's, which the
 * gateway never presents (`CLIENT_CERTIFICATE_REFUSED`: TLS 1.3's
 * `certificate_required` and the alerts other servers send for it). Either
 * way the handshake never finished and nothing of the request was accepted.
 * The guarded egress says the same with its own codes.
 */
const CERTIFICATE_UNVERIFIED = /^(?:UNABLE_TO_|SELF_SIGNED|DEPTH_ZERO|CERT_|ERR_TLS_CERT_ALTNAME)/;

/** Names what a failed forward was, and whether it can have reached the upstream. */
export class UpstreamFailures {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly agentGate: AgentGate,
    private readonly security: SecurityEvents,
  ) {}

  /**
   * What a failed forward is. It is `NOT_FORWARDED` only when nothing of the
   * request can have been accepted: a public-only upstream resolved inward,
   * the upstream refused the handshake or its certificate did not verify,
   * or no connection was ever made. Anything else may have come after the
   * request was written, and the upstream may have acted on it, so it is
   * never a refusal a caller may retry. A timeout is one wherever the send
   * was when it ran out: the send cannot say whether it had written the
   * request. Too large is the relay's own bound or the guarded egress's just
   * outside it, whichever reader saw it first. A refused handshake is the
   * tenant's configuration, reported once as `UPSTREAM_TLS_REFUSED`.
   */
  public failureOf(error: unknown): UpstreamFailure {
    if (error instanceof CredentialError) return { code: error.code, execution: "NOT_FORWARDED" };
    if (error instanceof AgentStopped) {
      return {
        code: this.agentGate.agentRefusal(error.code, error.agent),
        execution: "NOT_FORWARDED",
        status: AGENT_REFUSAL_STATUS[error.code],
      };
    }
    if (error instanceof EgressError && error.code === "EGRESS_ADDRESS_REFUSED") {
      return { code: "UPSTREAM_ADDRESS_REFUSED", execution: "NOT_FORWARDED" };
    }
    const transport = UpstreamFailures.transportCode(error);
    const tls =
      transport === "EGRESS_TLS_CLIENT_CERT_REFUSED" || CLIENT_CERTIFICATE_REFUSED.test(transport)
        ? "UPSTREAM_CLIENT_CERT_REFUSED"
        : transport === "EGRESS_TLS_REJECTED" || CERTIFICATE_UNVERIFIED.test(transport)
          ? "UPSTREAM_TLS_REJECTED"
          : null;
    if (tls !== null) {
      this.security.emit({
        event: "UPSTREAM_TLS_REFUSED",
        origin: new URL(this.config.upstream.url).origin,
        code: tls,
      });
      return { code: tls, execution: "NOT_FORWARDED" };
    }
    if (BEFORE_CONNECTION.has(transport)) {
      return { code: "UPSTREAM_UNREACHABLE", execution: "NOT_FORWARDED" };
    }
    const tooLarge =
      (error instanceof Error && error.name === "UpstreamResponseTooLarge") ||
      transport === "EGRESS_BODY_TOO_LARGE";
    const timedOut =
      (error instanceof Error && error.name === "TimeoutError") || transport === "EGRESS_TIMEOUT";
    return {
      code: tooLarge
        ? "UPSTREAM_RESPONSE_TOO_LARGE"
        : timedOut
          ? "UPSTREAM_TIMEOUT"
          : "UPSTREAM_TRANSPORT_FAILED",
      execution: "INDETERMINATE",
    };
  }

  /** A failed send's transport code: its own, as `node:http` raises it, or its cause's, as `fetch` wraps it. */
  private static transportCode(error: unknown): string {
    const own = (error as { code?: unknown } | null)?.code;
    if (typeof own === "string") return own;
    const cause = (error as { cause?: { code?: unknown } | null } | null)?.cause?.code;
    return typeof cause === "string" ? cause : "";
  }
}
