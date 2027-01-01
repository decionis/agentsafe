import type { OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import type { ExposureDeclaration } from "../../exposure/ExposureDeclaration.js";
import type { ConsequentialMethod, FailurePolicy } from "./GatewayTerms.js";

/**
 * Who a session is for: the identity provider whose short-lived token names
 * the subject (the customer in context), and where in the token the subject
 * is. The gateway pins that subject for the session.
 */
export interface SubjectConfig {
  readonly issuer: string;
  readonly audience: string;
  /** A JWKS document on disk; the first key set, and the one kept when a refresh fails. */
  readonly jwksFile: string | null;
  /** Where the key set is refreshed from, through the guarded egress; fetched at start without a file. */
  readonly jwksUrl: string | null;
  /** The claim naming the subject; `sub` by default. */
  readonly claim: string;
  /** The longest a session from the token exchange lasts; never past the token's own expiry. */
  readonly sessionTtlSeconds: number;
  /**
   * Whether the issuer is trusted to say how and when a token's task was
   * created (`task_basis`, `txn`, `task_iat`); false by default.
   */
  readonly taskClaims: boolean;
}

export interface RouteConfig {
  readonly path: string;
  readonly action: string;
  readonly methods: readonly ConsequentialMethod[];
  /** A published immutable policy bundle UUID, not a workspace policy head or rule ID. */
  readonly policyId?: string;
  /** An exact published policy version; when both selectors are set, both must match. */
  readonly policyVersion?: string;
  /**
   * The route releases money: where its amount, currency and subjects are,
   * so each payment is reserved against the organisation's cumulative limits
   * before it is forwarded (docs/gateway/exposure.md). Absent, the route is
   * governed exactly as before.
   */
  readonly exposure?: ExposureDeclaration;
  /**
   * What this route does when the authority cannot be asked, over the
   * gateway's `authority.failurePolicy`. Absent, the gateway's applies. A
   * route that releases money always fails closed, and the loader refuses
   * `FAIL_OPEN` on one.
   */
  readonly failurePolicy?: FailurePolicy;
  /**
   * The route reads XML bodies (docs/gateway/xml.md): an XML body is
   * embedded for policy as its `agent-safe.xml-projection/1` projection, with
   * these prefixes, the operator's, naming the namespaces policy may see.
   * Absent, an XML body is bound by digest only, as before.
   */
  readonly xml?: { readonly namespaces: Readonly<Record<string, string>> };
}

/** A content guardrail, as the gateway is configured to ask it. */
export interface GuardrailConfig {
  readonly provider: "aws-bedrock";
  readonly guardrailId: string;
  readonly guardrailVersion: string;
  readonly region: string | null;
  /**
   * The AWS role the gateway assumes to ask the guardrail, with the token its
   * platform projects for it (an AKS workload-identity token, for example):
   * no AWS secret is stored. Null uses the SDK's default credential chain.
   */
  readonly webIdentity: { readonly roleArn: string; readonly tokenFile: string } | null;
  readonly timeoutMs: number;
  readonly maxChars: number;
}

/** `/mcp` as an OAuth protected resource (RFC 9728): its public address, and the scopes a token must have. */
export interface McpOAuthConfig {
  readonly resource: string;
  readonly scopes: readonly string[];
}

/** The `mcp` section: the upstream MCP server, its profile and reads, and the endpoint's bounds. */
export interface McpGatewayConfig {
  /** The upstream server's streamable-HTTP endpoint. */
  readonly upstream: string;
  /** The `agent-safe.profile.mcp/1` file of the governed tools: an absolute path. */
  readonly profile: string;
  /** The tools forwarded without a decision. */
  readonly reads: readonly string[];
  /** The header the gateway, never the agent, presents to the upstream server, and the file holding its value. */
  readonly credential: { readonly header: string; readonly file: string } | null;
  /** The browser origins a request may name; a request naming any other is refused. */
  readonly allowedOrigins: readonly string[];
  readonly maxSessions: number;
  readonly sessionIdleMs: number;
  /**
   * The file of the key session ids are sealed with, so every process that
   * holds it serves every session: the replicas of a hosted gateway. Null
   * keeps sessions in this process.
   */
  readonly sessionKeyFile: string | null;
  /** How long after it was opened a sealed session can be continued. */
  readonly sessionMaxAgeMs: number;
  /** In shadow, the caller's header passed on to the MCP server; null passes none. */
  readonly forwardHeader: string | null;
  /** The access token the gateway mints for the MCP server; null mints none. */
  readonly token?: OAuthTokenConfig | null;
  /** How MCP clients sign in: this endpoint as an OAuth protected resource; null when they do not. */
  readonly oauth?: McpOAuthConfig | null;
  /** The SHA-256 the profile file must have; null checks none. */
  readonly profileSha256: string | null;
}

/** The settings your own policy's bundle and JWKS were named by, for a refusal to name. */
export interface OwnPolicySettings {
  readonly bundle: string;
  readonly jwks: string;
}

/** A deprecated setting this configuration relies on, for the line the gateway prints at start. */
export interface ConfigDeprecation {
  readonly setting: "version" | "authority.kind";
  readonly detail: string;
  readonly replacement: string;
}

/** The major release that stops accepting what is deprecated here. */
export const DEPRECATIONS_REMOVED_IN = "2.0.0";
