import type { WorkloadSignal } from "@decionis/agent-safe-pipeline";
import type { Admission, RunAnswer } from "../acceptance/AcceptanceRun.js";
import type { McpSession } from "../adapters/mcp/McpGuard.js";
import type { McpHttpFront } from "../adapters/mcp/McpHttpFront.js";
import type { EnforcementBoundary } from "../boundary/BoundaryIdentity.js";
import type { AgentRefusal } from "../identity/AgentIdentity.js";
import type { DeploymentFingerprint } from "../posture/DeploymentFingerprint.js";
import type { DemoAuthorityHandle } from "./DemoAuthority.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import {
  shortDigest,
  type GatewayContinuation,
  type GatewayDependencies,
  type GatewayResponse,
  type GatewayStatus,
  type HoldRefusal,
  type RegistrySource,
  type TenantKeyRefusal,
} from "./GatewayContract.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import type { RateDecision } from "./RateLimit.js";
import type { RoutePlan } from "./RouteTable.js";
import { enforcementSwitch } from "./ShadowLedger.js";
import type { SessionRefusal } from "./SubjectSessions.js";
import { PROOF_PENDING_RETRY_MS, type ProofAdmission } from "./UpstreamProof.js";
import { GatewayAssembly } from "./assembly/GatewayAssembly.js";
import type { GatewayParts } from "./assembly/GatewayParts.js";
import { GatewayWiring, type GatewayServices } from "./assembly/GatewayWiring.js";

export {
  GATEWAY_PREFIX,
  GATEWAY_RESPONSE_VERSION,
  GATEWAY_STREAM,
  OWN_POLICY_HELD,
  OWN_POLICY_HELD_FOR_APPROVAL,
  RESUME_TOKEN_HEADER,
  RETRY_OF_HEADER,
  SHADOW_REPORT_INTERVAL_MS,
  SHADOW_REPORT_MILESTONES,
  shortDigest,
  type GatewayContinuation,
  type GatewayDependencies,
  type GatewayIo,
  type GatewayResponse,
  type GatewayStatus,
  type LocalApproval,
  type RegistrySource,
  type TenantKeyRefusal,
} from "./GatewayContract.js";

/**
 * The HTTP-interception ingress over the unchanged lifecycle. A request the
 * route table calls consequential becomes a captured intent; the authority
 * decides; on `ALLOW` the executor claims the grant and the forwarding
 * handler sends the exact bytes the intent bound; the outcome is finalized
 * and every step is chained evidence. In shadow the request goes through
 * unchanged while the authority is asked what it would have decided.
 * Nothing here decides ALLOW, BLOCK or ESCALATE; it asks, enforces and records.
 */
export class Gateway {
  public readonly config: GatewayConfig;
  public readonly boundary: EnforcementBoundary;
  public readonly workload: WorkloadSignal | null;
  /** What this gateway is: computed once, since nothing it is built from changes while it runs. */
  public readonly fingerprint: DeploymentFingerprint;
  /** `/mcp`, when the configuration has an `mcp` section; null otherwise. */
  public readonly mcp: McpHttpFront | null;
  private readonly services: GatewayServices;
  private registry: RegistrySource | null = null;

  private constructor(private readonly parts: GatewayParts) {
    this.config = parts.config;
    this.boundary = parts.boundary;
    this.workload = parts.workload;
    this.services = GatewayWiring.of(parts);
    this.fingerprint = this.services.fingerprint;
    this.mcp = this.services.mcp;
  }

  /**
   * Assembles the gateway: the secrets it needs opened, the demo authority
   * started when chosen, the guarded egress sealed to the authority, the
   * pipeline objects built over it, the evidence chains restored or
   * continued. Nothing listens; the listener is the caller's.
   */
  public static async create(
    config: GatewayConfig,
    dependencies: GatewayDependencies = {},
  ): Promise<Gateway> {
    const started: { demo: DemoAuthorityHandle | null } = { demo: null };
    try {
      const parts = await GatewayAssembly.parts(
        config,
        dependencies,
        started,
        async (second, lent) => await Gateway.create(second, lent),
      );
      const gateway = new Gateway(parts);
      for (const verifier of parts.keys) verifier.start();
      // The first look at the proof starts once nothing can refuse the gateway;
      // a gateway built to replace another takes the proof over at the swap.
      parts.proof.start();
      return gateway;
    } catch (error) {
      // The demo authority listens, so one started for a gateway that is then refused is stopped.
      await started.demo?.stop();
      throw error;
    }
  }

  /** The caller's subject for an MCP request: see `McpSignIn.subject`. */
  public async mcpSubject(
    headers: Readonly<Record<string, string>>,
  ): Promise<McpSession | SessionRefusal | AgentRefusal> {
    return await this.services.signIn.subject(headers);
  }

  /** `/mcp`'s Protected Resource Metadata (RFC 9728), at the one path its address gives; null anywhere else. */
  public mcpMetadata(path: string): Record<string, unknown> | null {
    return this.services.signIn.metadata(path);
  }

  /** What a refused `/mcp` request is told about signing in; null when it cannot, or signing in would not help. */
  public mcpChallenge(code: string): string | null {
    return this.services.signIn.challenge(code);
  }

  /** Whether this caller may ask after a hold, null when it may: see `HeldResumption.holdCaller`. */
  public async holdCaller(
    intentId: string,
    headers: Readonly<Record<string, string>>,
  ): Promise<AgentRefusal | "ESCALATION_NOT_HELD" | null> {
    return await this.services.resumption.holdCaller(intentId, headers);
  }

  public get authorityLabel(): string {
    return this.services.banner.authorityLabel;
  }

  public get evidenceLabel(): string {
    return this.services.banner.evidenceLabel;
  }

  /** The banner, once the listener is bound. */
  public started(gatewayUrl: string): void {
    this.services.banner.started(gatewayUrl);
  }

  public stopped(signal: string): void {
    this.services.banner.stopped(signal);
  }

  public plan(method: string, path: string, search: string = ""): RoutePlan {
    return this.services.calls.plan(method, path, search);
  }

  public readiness(): { readonly ready: boolean; readonly body: Record<string, unknown> } {
    return {
      ready: true,
      body: {
        ready: true,
        mode: this.config.authority.mode,
        authority: this.services.recorder.authorityName,
      },
    };
  }

  public status(): GatewayStatus {
    return {
      status: "ready",
      version: this.parts.version,
      mode: this.config.authority.mode,
      authority: this.services.recorder.authorityName,
      failure_policy: this.config.authority.failurePolicy,
      upstream: this.config.upstream.url,
      routes: this.config.interception.routes.length,
      held: this.services.holds.sweep(),
      counts: this.services.recorder.tallies(),
      evidence: this.parts.evidence.head,
      activation: this.services.activation.snapshot(),
      surface: this.parts.surface,
      shadow:
        this.config.authority.mode !== "SHADOW" ? null : this.services.reports.ledger.summary(),
      fingerprint: { digest: this.fingerprint.digest, document: this.fingerprint.document },
      action_space: this.services.actionSpace.status(),
      acceptance:
        this.parts.acceptance === null
          ? null
          : { kid: this.parts.acceptance.key.kid, public_jwk: this.parts.acceptance.key.publicJwk },
      hosted: this.config.hosted
        ? {
            tenant: this.config.hostedTenant,
            tenant_keys: this.tenantKeys.map(shortDigest),
            registry: this.registry,
            upstream_proof: this.parts.proof.snapshot(),
            dedicated: this.config.hostedDedicated,
            upstream_credential:
              this.config.upstream.credential === null
                ? null
                : { header: this.config.upstream.credential.header },
            gateway_token: this.config.upstream.gatewayToken !== null,
          }
        : null,
    };
  }

  /** The tenant keys the gateway admits now, as digests. */
  public get tenantKeys(): readonly string[] {
    return this.services.door.tenantKeys;
  }

  /** Replaces the tenant keys the gateway admits, at once and without a rebuild: see `TenantDoor`. */
  public admitKeys(digests: readonly string[]): void {
    this.services.door.admitKeys(digests);
  }

  /** The registry a host last loaded, and the entry this gateway was built from, for the status. */
  public builtFrom(source: RegistrySource): void {
    this.registry = source;
  }

  /** What the gateway built to replace this one takes up: its chains and its funnel. */
  public continuation(): GatewayContinuation {
    return {
      evidence: this.parts.evidence,
      gateway: this.parts.chain,
      security: this.parts.security.chain,
      activation: this.services.activation,
      fingerprint: this.fingerprint.digest,
    };
  }

  /**
   * The swap: this gateway, built to replace `from` with its continuation,
   * takes over what `from` still did itself. `from` stops persisting the
   * chains' heads and looking at the upstream's proof, a look in flight
   * included, and only finishes what it has in flight. The proof is taken as
   * it stands now, not as it stood when this one was built: a look that ended
   * while the registry was loading counts, and is reported once, by `from`;
   * the last look and the next stay when they were. When `from` was bound to
   * another tenant, organization or origin, this one looks from the start.
   */
  public takeOver(from: Gateway): void {
    from.handedOn();
    this.parts.proof.takeOver(from.parts.proof);
  }

  /**
   * Hands on what the gateway that continues this one now does itself:
   * persisting the chains' heads, and looking at the upstream's proof. This
   * one goes on finishing what it has in flight. Called again, it does nothing.
   */
  public handedOn(): void {
    this.releaseJournal();
    this.parts.proof.stop();
  }

  /**
   * What the upstream's proof lets a tenant's request do now: forwarded,
   * forwarded and marked missing, or refused. Always forwarded when the
   * gateway requires no proof.
   */
  public upstreamProof(): ProofAdmission {
    return this.parts.proof.admits();
  }

  /** Whether the first look at the upstream's proof has ended, or there is none to take. */
  public get upstreamProofSettled(): boolean {
    return this.parts.proof.settled;
  }

  /**
   * The answer to an admitted request while the upstream's proof is not
   * established: nothing forwarded, and the upstream named, since the gateway
   * only observes and calling it directly loses nothing but the observation.
   */
  public unverified(): GatewayResponse {
    this.parts.metrics.requests.inc({ kind: "upstream_unverified" });
    this.services.recorder.count("upstream_unverified");
    return GatewayAnswer.own(
      503,
      {
        state: "ERROR",
        verdict: null,
        reason_codes: ["UPSTREAM_UNVERIFIED"],
        execution: "NOT_FORWARDED",
        fallback: this.config.upstream.url,
      },
      { "retry-after": String(PROOF_PENDING_RETRY_MS / 1_000) },
    );
  }

  /**
   * Stops persisting the chains' heads, once the gateway that continues them
   * persists them itself. A replaced gateway still finishing its requests
   * links on the same chains, so its last checkpoint, at the end of its
   * drain, would otherwise land after the live one's.
   */
  public releaseJournal(): void {
    for (const stop of this.services.stopFollowing.splice(0)) stop();
  }

  /** The switch the shadow report ends with, for whoever renders the status elsewhere. */
  public get enforcementSwitch(): string {
    return enforcementSwitch(this.config);
  }

  public metricsText(): string {
    this.parts.metrics.actionSpaceDrift.set(this.services.actionSpace.state === "DRIFT" ? 1 : 0);
    return this.parts.metrics.registry.render();
  }

  /** A request that is not consequential, forwarded unchanged: see `UpstreamRelay.passthrough`. */
  public async passthrough(request: InterceptedRequest): Promise<GatewayResponse> {
    return await this.services.relay.passthrough(request);
  }

  /** A consequential request, through the whole lifecycle: see `GovernedRequests.govern`. */
  public async govern(request: InterceptedRequest, action: string): Promise<GatewayResponse> {
    return await this.services.governed.govern(request, action);
  }

  /** Why a request's tenant key refuses it, or null when it admits it: see `TenantDoor`. */
  public keyRefusal(presented: string | undefined): TenantKeyRefusal | null {
    return this.services.door.keyRefusal(presented);
  }

  /** Whether the gateway's rate admits one more request now: see `TenantDoor`. */
  public rate(): RateDecision {
    return this.services.door.rate();
  }

  /** What a held escalation looks like to the caller holding its resume token; otherwise why not. */
  public escalation(
    intentId: string,
    resumeToken: string | null,
  ): Record<string, unknown> | HoldRefusal {
    return this.services.holds.escalation(intentId, resumeToken);
  }

  /** Asks the authority again about a held intent: see `HeldResumption.resume`. */
  public async resume(
    intentId: string,
    resumeToken: string | null,
    headers: Readonly<Record<string, string>> = {},
  ): Promise<GatewayResponse> {
    return await this.services.resumption.resume(intentId, resumeToken, headers);
  }

  public async close(): Promise<void> {
    // A refusal's read finishes before what it reads with is closed.
    await this.services.observing.settled();
    this.services.door.flush();
    this.handedOn();
    this.parts.proof.close();
    this.services.agentGate.flush();
    for (const keys of this.parts.keys) keys.stop();
    this.services.holds.close();
    this.services.retries.close();
    if (this.parts.demo !== null) await this.parts.demo.stop();
    this.parts.edge?.stop();
    await this.mcp?.close();
    this.parts.mcp?.egress.close();
    this.parts.secrets?.close();
    this.parts.mcp?.tokens?.close();
    this.parts.upstream.close();
  }

  /** Whether this gateway serves acceptance runs: its configuration names their key and token. */
  public get servesAcceptance(): boolean {
    return this.services.acceptance.runs !== null;
  }

  /** Whether a bearer is the acceptance runs' operator token: see `AcceptanceDesk`. */
  public acceptanceToken(presented: string | undefined): boolean {
    return this.services.acceptance.acceptanceToken(presented);
  }

  public openAcceptance(body: unknown): RunAnswer {
    return this.services.acceptance.openAcceptance(body);
  }

  public async decideAcceptance(runId: string, write: string): Promise<RunAnswer> {
    return await this.services.acceptance.decideAcceptance(runId, write);
  }

  public async closeAcceptance(runId: string, zone: unknown): Promise<RunAnswer> {
    return await this.services.acceptance.closeAcceptance(runId, zone);
  }

  /** Whether a request carrying the run header is a write the open run names: see `AcceptanceDesk`. */
  public admitAcceptance(request: InterceptedRequest, tag: string | undefined): Admission {
    return this.services.acceptance.admitAcceptance(request, tag);
  }

  /** The answer to a write a run sent, for one the gateway refused before capturing it. */
  public answeredAcceptance(request: InterceptedRequest, answer: GatewayResponse): void {
    this.services.acceptance.answeredAcceptance(request, answer);
  }

  /** A read checked against the session's subject and never decided: see `SubjectGate.check`. */
  public async check(request: InterceptedRequest, operationId: string): Promise<GatewayResponse> {
    return await this.services.subjects.check(request, operationId);
  }

  /** RFC 8693 token exchange at the gateway: see `SubjectGate.exchange`. */
  public async exchange(form: URLSearchParams): Promise<GatewayResponse> {
    return await this.services.subjects.exchange(form);
  }

  /** Lets an operator on this machine answer your own policy's holds: see `OwnPolicyApprovals`. */
  public allowLocalApproval(token: string): void {
    this.services.approvals.allowLocalApproval(token);
  }

  /** Whether a bearer is the local approval token, compared by digest in constant time. */
  public localApprovalToken(presented: string | undefined): boolean {
    return this.services.approvals.localApprovalToken(presented);
  }

  /** An operator's answer to a hold of your own policy: see `OwnPolicyApprovals.decideLocally`. */
  public async decideLocally(
    intentId: string,
    answer: "APPROVE" | "DENY",
    approver: string,
  ): Promise<GatewayResponse> {
    return await this.services.approvals.decideLocally(intentId, answer, approver);
  }
}
