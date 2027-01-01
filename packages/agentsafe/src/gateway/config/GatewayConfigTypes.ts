import type { EdgeConfig } from "../../config/EdgeConfigLoader.js";
import type { EscalationConfig } from "../../config/ExecutorConfig.js";
import type { ContainmentTarget } from "../../containment/ContainmentProbe.js";
import type { OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import type { SecretName } from "../../secrets/SecretStore.js";
import type { RateLimit } from "../RateLimit.js";
import type {
  AuthorityKind,
  ConfigSource,
  FailurePolicy,
  GatewayMode,
  OutputFormat,
  PrivacyMode,
  UnmatchedPolicy,
} from "./GatewayTerms.js";
import type { AgentIdentityConfig } from "./IdentitySettings.js";
import type {
  ConfigDeprecation,
  GuardrailConfig,
  McpGatewayConfig,
  OwnPolicySettings,
  RouteConfig,
  SubjectConfig,
} from "./SectionTypes.js";

/**
 * Everything the gateway runs on, resolved from flags, environment, file and
 * defaults in that order, with no secret value in it: the names of the
 * secrets it needs are in `secrets.required`, and the values are opened by a
 * store at start, the way the executor's are.
 */
export interface GatewayConfig {
  readonly listen: { readonly host: string; readonly port: number };
  /**
   * Run for a tenant by someone else, as Decionis runs hosted shadow: the
   * upstream is public-only, the mode is shadow, the gateway's own status and
   * metrics answer only the operator, a relayed cookie is host-only, and a
   * relayed response is sandboxed (no script runs in it).
   */
  readonly hosted: boolean;
  /**
   * The tenant a hosted gateway runs for, as its registry id: written into the
   * envelope of every chained line, so the tenant is covered by the hash.
   */
  readonly hostedTenant: string | null;
  /**
   * A hosted gateway that is the only gateway its process serves: a host
   * started for one tenant (`agentsafe host --tenant`), or a single hosted
   * gateway. A hosted gateway enforces nowhere else, so no other tenant's
   * process ever holds its credentials or its held requests.
   */
  readonly hostedDedicated: boolean;
  /**
   * The tenant's ingress keys, as `sha256:` digests: one, or two while a
   * rotation overlaps. When there are any, a request that is not the
   * gateway's own must carry a key in `AgentSafe-Tenant-Key` that hashes to
   * one of them. The key itself is never in the configuration.
   */
  readonly tenantKeys: readonly string[];
  /**
   * The rate this gateway admits its traffic at, after the tenant key: a
   * sustained rate and a burst, per process. A hosted gateway without one
   * gets HOSTED_DEFAULT_RATE_LIMIT; otherwise null is no limit.
   */
  readonly rateLimit: RateLimit | null;
  readonly upstream: {
    readonly url: string;
    /** A plain-HTTP upstream off loopback is refused unless this says the network protects the hop. */
    readonly insecure: boolean;
    /**
     * Connect to the upstream only at public addresses, through the guarded
     * egress. For a gateway whose upstream someone else chose, as a hosted
     * tenant does: a name that resolves to a private, shared, platform or
     * loopback address is refused before a socket exists.
     */
    readonly publicOnly: boolean;
    /**
     * Forward nothing until the upstream's origin serves a token bound to this
     * tenant, its organization and that origin, and keep checking that it
     * does (gateway/UpstreamProof.ts). Hosted only: the binding is the
     * hosted tenant and the Decionis organization it runs under.
     */
    readonly proofRequired: boolean;
    /**
     * The credential the gateway, and not its caller, presents to the
     * upstream: one header it sets on every request it forwards, whose value
     * is the secret in `file` (opened as `DOWNSTREAM_CREDENTIAL`, and followed
     * when the file is rotated). A caller's own value of that header is
     * dropped. Null forwards the caller's headers as they are.
     */
    readonly credential: { readonly header: string; readonly file: string } | null;
    /**
     * The gateway's own token: the secret in `file` (opened as
     * `AGENTSAFE_GATEWAY_TOKEN`, and followed when the file is rotated), sent
     * as `AgentSafe-Gateway-Token` on every request it forwards, so the
     * upstream can tell the request came through this gateway. It is apart
     * from `credential`, which stands in for the caller. Null sends none; a
     * caller's own value of that header is dropped either way.
     */
    readonly gatewayToken: { readonly file: string } | null;
    /** The access token the gateway mints for each request, in place of the caller's; absent mints none. */
    readonly token?: OAuthTokenConfig;
    readonly system: string;
    readonly environment: string;
    readonly timeoutMs: number;
    readonly maxResponseBytes: number;
  };
  readonly authority: {
    readonly kind: AuthorityKind;
    readonly endpoint: string;
    readonly mode: GatewayMode;
    readonly failurePolicy: FailurePolicy;
    readonly tenantId: string;
    readonly timeoutMs: number;
    readonly allowInsecureLoopback: boolean;
    /**
     * The key is a workspace an example provisioned without an account, which
     * the authority evaluates in shadow only; enforcement needs an owned key.
     */
    readonly provisional: boolean;
    /** The edge module's settings (`AGENTSAFE_EDGE_*`); present exactly when the kind is `EDGE`. */
    readonly edge: EdgeConfig | null;
    /**
     * Your own policy, with no Decionis key: the policy kernel decides on a
     * bundle you signed and trust through your own JWKS, and nothing is sent to
     * Decionis. An `ESCALATE` has no one to resolve it and is refused.
     */
    readonly ownPolicy: boolean;
    /**
     * With your own policy, the settings that named its bundle and its JWKS as
     * you gave them (`--policy-bundle`, `authority.policyBundle` or the
     * variable), so a refusal names what you set; null otherwise.
     */
    readonly ownPolicySettings: OwnPolicySettings | null;
  };
  readonly interception: {
    readonly http: boolean;
    readonly routes: readonly RouteConfig[];
    readonly unmatched: UnmatchedPolicy;
    readonly maxBodyBytes: number;
    /** The largest JSON body embedded in the intent for policy to read; 0 embeds none. */
    readonly maxEmbeddedBodyBytes: number;
    /** A request header whose value names the calling principal; carried, never verified. */
    readonly principalHeader: string | null;
    /**
     * The API intent profile (`agent-safe.profile.api/1`) the gateway governs by, after any
     * explicit route: its operations name the action and the facts. Null governs by routes only.
     */
    readonly profile: string | null;
    /** `FACTS`: the authority receives the profile's operation and facts, never the request. */
    readonly privacy: PrivacyMode;
    /**
     * Facts-only privacy: a file in the tenant's custody holding the key its
     * keyed digests (`request_hmac_sha256`, the keyed idempotency key) are
     * derived from, so every replica states the same values. Null keys them
     * with a secret each gateway process makes for itself.
     */
    readonly digestKeyFile: string | null;
    /**
     * Refuse a call the profile cannot check: a read no profile operation
     * names, a path beneath one, and a write neither a route nor an operation
     * names (a batch included), whatever `unmatched` says. On by default when
     * the gateway pins subjects with a profile.
     */
    readonly refuseUnknownReads: boolean;
    /**
     * After a BLOCK, a held ESCALATE or a fail-closed refusal of a write whose
     * profile operation names a read, read the target again and record what
     * it showed (`REFUSAL_OBSERVATION`): one more `GET` per refusal. On by
     * default; enforcement only.
     */
    readonly observeRefusals: boolean;
    /** How long after the refusal that read is made, so the window it covers is not empty. */
    readonly refusalWindowMs: number;
  };
  /** Subject-bound sessions: null when the gateway pins no subject. */
  readonly subject: SubjectConfig | null;
  /**
   * `/mcp` on this gateway (ADR 0013): an MCP server to the agent, in front
   * of one streamable-HTTP MCP server, in the gateway's own mode, its calls
   * decided by the gateway's own authority. Null serves no `/mcp`.
   */
  readonly mcp: McpGatewayConfig | null;
  /**
   * The systems of record the agent zone must not reach except through this
   * gateway, as the operator declares them. Nothing here dials them: they are
   * part of what the deployment says it is (its fingerprint), and what
   * `agentsafe probe-containment` is pointed at.
   */
  readonly containment: { readonly targets: readonly ContainmentTarget[] };
  /**
   * An acceptance run's two secrets, or null when the gateway serves no run
   * (ADR 0009): the key that signs its reports and nothing else, and the
   * bearer the operator's tool presents on `/_agentsafe/v1/acceptance`. Each
   * is a file, opened as a secret; `kid` names the key in a report's header,
   * its RFC 7638 thumbprint when null.
   */
  readonly acceptance: {
    readonly key: { readonly file: string };
    readonly operatorToken: { readonly file: string };
    readonly kid: string | null;
  } | null;
  readonly actor: { readonly id: string; readonly type: string; readonly runtime: string };
  /**
   * What the operator calls this enforcement boundary. Null leaves it to be
   * derived from the configuration, which is stable across restarts; see
   * `boundary/BoundaryIdentity.ts`.
   */
  readonly boundary: { readonly id: string | null };
  /**
   * The content guardrail the gateway asks about every governed request
   * before the authority, its verdict bound into the intent at
   * `signals.guardrail`; null when none is configured. See `guardrail/`.
   */
  readonly guardrail: GuardrailConfig | null;
  readonly intentTtlSeconds: number;
  /**
   * In shadow, how long a forwarded answer may wait, after the upstream has
   * answered, for the observation to settle so `AgentSafe-Shadow-Verdict`
   * can name it. 0, the default, never waits: the header says what had
   * settled by then, or `PENDING`.
   */
  readonly shadowVerdictWaitMs: number;
  /**
   * Where held requests are kept: a directory every replica mounts, each hold
   * sealed under the key in `keyFile`. Null keeps them in this process's
   * memory, where a restart loses them and only this replica can resume them.
   */
  readonly holds: { readonly dir: string; readonly keyFile: string } | null;
  readonly escalation: EscalationConfig;
  readonly evidence: {
    readonly enabled: boolean;
    readonly journalDir: string | null;
    /**
     * Who the gateway's effect evidence names as its observer: the identity
     * the authority's trusted-observer allowlist must list for a read-back to
     * be recorded `CONFIRMED`. Null names the boundary.
     */
    readonly observer: string | null;
  };
  readonly output: { readonly format: OutputFormat; readonly verbose: boolean };
  readonly production: boolean;
  readonly secrets: { readonly required: readonly SecretName[] };
  /** Where the value of each setting came from, for `agentsafe config`. */
  readonly sources: Readonly<Record<string, ConfigSource>>;
  /** What this configuration relies on that the next major release removes; said once at start. */
  readonly deprecations?: readonly ConfigDeprecation[];
  /** Which agents may ask, and whether every request must say (ADR 0017); absent when not configured. */
  readonly identity?: AgentIdentityConfig;
}

/** What the command line may override; every field is optional and wins over everything else. */
export interface GatewayFlags {
  readonly upstream?: string;
  readonly port?: number;
  readonly listen?: string;
  readonly mode?: string;
  readonly failurePolicy?: string;
  readonly authority?: string;
  /** `--policy-bundle`: your own signed policy, an absolute path (the CLI resolves it). */
  readonly policyBundle?: string;
  /** `--trust-jwks`: the JWKS your policy's key is trusted through, an absolute path. */
  readonly trustJwks?: string;
  readonly verbose?: boolean;
  readonly json?: boolean;
}

/** A stored login: the key, and the organization and endpoint it belongs to. */
export interface StoredCredentials {
  readonly apiKey: string;
  readonly tenantId: string | null;
  readonly endpoint: string | null;
  /** True for a workspace an example provisioned without an account; absent for a login. */
  readonly provisional?: boolean;
}

export interface GatewayConfigInput {
  readonly flags?: GatewayFlags;
  readonly env: Readonly<Record<string, string | undefined>>;
  /** The parsed file, or null when there is none. */
  readonly file?: unknown;
  /** What `agentsafe login` stored, read by the command outside production; null when absent. */
  readonly credentials?: StoredCredentials | null;
  /** This package's version, for the actor's runtime. */
  readonly version: string;
}
