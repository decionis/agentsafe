import type { AcceptanceSigningKey } from "../acceptance/AcceptanceReport.js";
import type { HashChain } from "../audit/HashChain.js";
import type { LoadPg } from "../edge/EdgeReplay.js";
import type { AddressResolver } from "../egress/GuardedFetch.js";
import type { ExposureLedger } from "../exposure/ExposureLedger.js";
import type { GuardrailCheck } from "../guardrail/GuardrailCheck.js";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import type { ActionSpaceStatus } from "../posture/ActionSpaceDrift.js";
import type { DeploymentFingerprintDocument } from "../posture/DeploymentFingerprint.js";
import type { ProvenanceProvider } from "../provenance/ProvenanceProvider.js";
import type { SecretStore } from "../secrets/SecretStore.js";
import type { EdgeRuntimeOptions } from "../service/EdgeRuntime.js";
import type { ActivationFunnel, ActivationMilestone } from "./Activation.js";
import type { DemoAuthorityHandle } from "./DemoAuthority.js";
import type { InstallSurface } from "./InstallSurface.js";
import type { ShadowSummary } from "./ShadowLedger.js";
import type { ProofSnapshot, TxtResolver } from "./UpstreamProof.js";

/**
 * When a shadow gateway prints its report unasked: as the count of settled
 * observations reaches each of these, and whenever a day has passed since
 * the last report at the moment an observation settles. A gateway that
 * observes nothing says nothing; the stop always prints one.
 */
export const SHADOW_REPORT_MILESTONES: readonly number[] = [
  10, 100, 1_000, 10_000, 100_000, 1_000_000,
];
export const SHADOW_REPORT_INTERVAL_MS = 24 * 60 * 60 * 1_000;

/** What a request your own policy escalated is told: held, and nobody can approve it here yet. */
export const OWN_POLICY_HELD =
  "Held: your own policy escalates this action, and nobody can approve it in this mode yet. Nothing was forwarded.";

/** What it is told when an operator on this machine can approve it (`agentsafe approve`). */
export const OWN_POLICY_HELD_FOR_APPROVAL =
  "Held: your own policy escalates this action. Nothing was forwarded. On the machine the gateway runs on, `agentsafe approve <hold_id>` runs it once, or `agentsafe deny <hold_id>` refuses it.";

/** A local operator's answer to a hold: who said so (as they named themselves), and when. */
export interface LocalApproval {
  readonly decision: "APPROVED" | "DENIED";
  readonly approver: string;
  readonly at: string;
  readonly expiresAt: number;
  /** Whose request it answered, agent and person; null when no agent was presented. */
  readonly caller: string | null;
}

/** The gateway's own evidence stream: what it did that the pipeline's audit contract has no event for. */
export const GATEWAY_STREAM = "agent-safe.gateway-events/1";
/** Every path under it belongs to the gateway and is never forwarded. */
export const GATEWAY_PREFIX = "/_agentsafe";
/** The version of the wire shape the gateway answers with on its own responses. */
export const GATEWAY_RESPONSE_VERSION = "agent-safe.gateway/1";
/** When a caller the authority or the ledger could not answer may try again. */
export const RETRY_AFTER_SECONDS = 5;

export interface GatewayResponse {
  readonly status: number;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: Buffer;
}

export interface GatewayIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly color: boolean;
}

export interface GatewayDependencies {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly io?: GatewayIo;
  /** The transport under the guard for the authority and Presence; `node:https` when absent. */
  readonly authorityFetch?: FetchLike;
  /** The transport to the upstream; the global fetch when absent, or the guarded egress when public-only. */
  readonly upstreamFetch?: FetchLike;
  /** Name resolution for a public-only upstream and its proof; the system resolver when absent. */
  readonly upstreamResolve?: AddressResolver;
  /** TXT lookup for the upstream's proof; the system resolver's when absent. */
  readonly upstreamResolveTxt?: TxtResolver;
  /** The transport under the guard for the identity provider's key set; `node:https` when absent. */
  readonly subjectJwksFetch?: FetchLike;
  /** The same, for the key sets of `identity.issuers`. */
  readonly agentJwksFetch?: FetchLike;
  /** The transport under the guard to the token servers of `upstreamToken`. */
  readonly tokenFetch?: FetchLike;
  /** The transport under the guard to the `mcp` section's upstream server; `node:http(s)` when absent. */
  readonly mcpUpstreamFetch?: FetchLike;
  readonly secrets?: SecretStore;
  readonly demoAuthority?: () => Promise<DemoAuthorityHandle>;
  readonly clock?: () => number;
  readonly version?: string;
  /**
   * The distribution this process was installed from, carried as `surface`
   * in the `User-Agent` of hosted calls; derived from the process when
   * absent, and `null` when it is not one of the named surfaces.
   */
  readonly surface?: InstallSurface | null;
  /** The provenance providers to ask, in order; the surface picks them when unset. */
  readonly provenance?: readonly ProvenanceProvider[];
  /**
   * What a hosted call names as the example, `agentsafe-gateway@<version>`
   * when absent; `agentsafe test --hosted` names itself, so the authority's
   * record tells a test run from a gateway in service.
   */
  readonly clientExample?: string;
  /**
   * What the gateway this one replaces hands on: its chains are continued,
   * neither restored from the journal nor started again from genesis, and
   * its funnel's milestones are not reported twice. The upstream's proof is
   * not part of it: that is taken over at the swap (`takeOver`), as it
   * stands then.
   */
  readonly continues?: GatewayContinuation;
  /**
   * The exposure ledger a route that releases money reserves against; the
   * Decionis ledger, through the authority's egress and key, when absent.
   * Asked only when a route declares `exposure`.
   */
  readonly exposureLedger?: ExposureLedger;
  /**
   * The content guardrail asked about every governed request before the
   * authority; built from `config.guardrail` when absent, and none when that
   * is null. Null turns it off whatever the configuration says.
   */
  readonly guardrail?: GuardrailCheck | null;
  /** Loads the edge module for `EDGE`; the configured file unless a test hands in its own. */
  readonly loadEdgeModule?: EdgeRuntimeOptions["loadModule"];
  /**
   * Builds the `kernel` edge engine, with the operator's trust anchors when
   * given; `@decionis/policy-kernel` unless a test hands in its own.
   */
  readonly loadEdgeKernel?: EdgeRuntimeOptions["loadKernel"];
  /** Loads `pg` for the edge's Postgres replay store; the installed package when absent. */
  readonly loadPg?: LoadPg;
}

/**
 * A gateway's chains and adoption funnel, handed to the gateway built to
 * replace it. Linking is synchronous, so the replaced gateway, finishing
 * what it has in flight, and its replacement write one sequence per stream.
 */
export interface GatewayContinuation {
  readonly evidence: HashChain;
  readonly gateway: HashChain;
  readonly security: HashChain;
  readonly activation: ActivationFunnel;
  /** The replaced gateway's fingerprint digest: the replacement records its own only when it differs. */
  readonly fingerprint?: string;
}

/** Where a hosted gateway's configuration came from, when a host built it from a tenant registry. */
export interface RegistrySource {
  /** The registry the host last loaded, as a short digest of its text. */
  readonly revision: string;
  /** The tenant's entry this gateway was built from, as a short digest of its fingerprint. */
  readonly entry: string;
}

/** What `/_agentsafe/status` reports: identifiers and counts, never a value. */
export interface GatewayStatus {
  readonly status: "ready";
  readonly version: string;
  readonly mode: "SHADOW" | "ENFORCEMENT";
  readonly authority: string;
  readonly failure_policy: "FAIL_CLOSED" | "FAIL_OPEN";
  readonly upstream: string;
  readonly routes: number;
  readonly held: number;
  readonly counts: Readonly<Record<string, number>>;
  readonly evidence: { readonly seq: number; readonly hash: string };
  /** The adoption milestones this process has reached, with when; never a payload. */
  readonly activation: Readonly<Record<ActivationMilestone, string | null>>;
  /** The distribution this process came from, as sent on hosted calls; null when unknown. */
  readonly surface: InstallSurface | null;
  /** In shadow, what the authority would have decided so far, by verdict and action; null in enforcement. */
  readonly shadow: ShadowSummary | null;
  /** What this gateway is (`agent-safe.deployment-fingerprint/1`) and its digest; absent from an older gateway. */
  readonly fingerprint?: {
    readonly digest: string;
    readonly document: DeploymentFingerprintDocument;
  };
  /** The action space it loaded against the one the deciding release was checked against; absent from an older gateway. */
  readonly action_space?: ActionSpaceStatus;
  /** The key acceptance reports are signed with, when the gateway serves runs; null when it does not; absent from an older gateway. */
  readonly acceptance?: {
    readonly kid: string;
    readonly public_jwk: AcceptanceSigningKey["publicJwk"];
  } | null;
  /**
   * A hosted gateway's tenant, the tenant keys it admits now, each as a
   * short prefix of its digest and never the digest, and the registry it was
   * built from when a host built it; null for a gateway that is not hosted,
   * whose status may answer without the operator's token.
   */
  readonly hosted: {
    readonly tenant: string | null;
    readonly tenant_keys: readonly string[];
    readonly registry: RegistrySource | null;
    /** Where the upstream's proof stands, when the gateway requires one; never its text. */
    readonly upstream_proof: ProofSnapshot | null;
    /** Whether this gateway is the only one its process serves, as an enforcing one must be. */
    readonly dedicated: boolean;
    /** The header the gateway presents its upstream credential in; never the value. */
    readonly upstream_credential: { readonly header: string } | null;
    /** Whether the gateway sends its upstream a gateway token; never the token. */
    readonly gateway_token: boolean;
  } | null;
}

/** How much of a `sha256:` digest a readback shows: enough to tell two apart, never the digest. */
export function shortDigest(digest: string): string {
  return digest.slice(0, "sha256:".length + 12);
}

/** The response header that names the dossier of the INDETERMINATE attempt a request retries. */
export const RETRY_OF_HEADER = "agentsafe-retry-of";

/** Why a caller cannot see or resume a hold: nothing is held, or the token is not the holder's. */
export type HoldRefusal = "ESCALATION_NOT_HELD" | "RESUME_TOKEN_INVALID";

/** Why a tenant key refuses a request: none was presented, or not one of the tenant's. */
export type TenantKeyRefusal = "TENANT_KEY_MISSING" | "TENANT_KEY_INVALID";

/**
 * The header a resume token travels in. Never the path or the query: those
 * are what proxies, access logs and this gateway's own report write down.
 */
export const RESUME_TOKEN_HEADER = "agentsafe-resume-token";
