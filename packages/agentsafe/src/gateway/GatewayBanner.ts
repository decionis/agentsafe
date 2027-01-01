import { providerRules } from "../identity/providers/IdentityProviders.js";
import { join } from "node:path";
import type { WorkloadSignal } from "@decionis/agent-safe-pipeline";
import type { ChainFields } from "../audit/HashChain.js";
import type { EnforcementBoundary } from "../boundary/BoundaryIdentity.js";
import type { AgentIdentity } from "../identity/AgentIdentity.js";
import type { DeploymentFingerprint } from "../posture/DeploymentFingerprint.js";
import type { ActivationFunnel } from "./Activation.js";
import { DEPRECATIONS_REMOVED_IN, type GatewayConfig } from "./GatewayConfig.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { ShadowReports } from "./ShadowReports.js";

/** What the gateway says as it starts and stops, and how it names its authority and its evidence. */
export class GatewayBanner {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly version: string,
    private readonly demo: boolean,
    /** Whether the edge module decides here. */
    private readonly edge: boolean,
    private readonly boundary: EnforcementBoundary,
    private readonly workload: WorkloadSignal | null,
    private readonly fingerprint: DeploymentFingerprint,
    /** The digest of the gateway this one replaces, when it replaces one. */
    private readonly replaced: string | null,
    private readonly agents: AgentIdentity | null,
    private readonly activation: ActivationFunnel,
    private readonly reports: ShadowReports,
    private readonly recorder: GatewayRecorder,
    private readonly clock: () => number,
  ) {}

  public get authorityLabel(): string {
    if (this.demo) return "local/demo (synthetic policy on loopback; not Decionis)";
    if (this.config.authority.ownPolicy) {
      return "local/policy (your signed policy, decided here by the policy kernel; nothing sent to Decionis)";
    }
    return this.edge
      ? `edge (decides here; escalations to decionis ${this.config.authority.endpoint})`
      : `decionis ${this.config.authority.endpoint}`;
  }

  public get evidenceLabel(): string {
    if (this.config.evidence.journalDir !== null) {
      return join(this.config.evidence.journalDir, "evidence.jsonl");
    }
    if (this.config.output.format === "JSON" || this.config.output.verbose) return "terminal";
    return "chained in memory only; keep it with AGENTSAFE_EVIDENCE_DIR or evidence.journalDir";
  }

  /** The banner, once the listener is bound. */
  public started(gatewayUrl: string): void {
    this.recorder.report({
      event: "GATEWAY_STARTED",
      at: new Date(this.clock()).toISOString(),
      gateway: gatewayUrl,
      upstream: this.config.upstream.url,
      mode: this.config.authority.mode,
      authority: this.authorityLabel,
      failure_policy: this.config.authority.failurePolicy,
      routes: this.config.interception.routes.length,
      evidence: this.evidenceLabel,
      version: this.version,
    });
    this.recorder.report({
      event: "BOUNDARY_IDENTIFIED",
      at: new Date(this.clock()).toISOString(),
      boundary_id: this.boundary.boundaryId,
      boundary_source: this.boundary.boundarySource,
      deployment_type: this.boundary.deploymentType,
      environment: this.boundary.environment,
      protocol_version: this.boundary.protocolVersion,
      conformance_version: this.boundary.conformanceVersion,
    });
    for (const deprecation of this.config.deprecations ?? []) {
      this.recorder.report({
        event: "DEPRECATED",
        at: new Date(this.clock()).toISOString(),
        ...deprecation,
        removed_in: DEPRECATIONS_REMOVED_IN,
      });
    }
    if (this.workload !== null) {
      this.recorder.report({
        event: "WORKLOAD_RESOLVED",
        at: new Date(this.clock()).toISOString(),
        runtime: this.workload.runtime ?? null,
        artifact_type: this.workload.artifact_type ?? null,
        image: this.workload.image ?? null,
        digest: this.workload.digest ?? null,
        publisher: this.workload.publisher ?? null,
        source: this.workload.provenance.source,
        trust_level: this.workload.provenance.trust_level,
      });
    }
    const oauth = this.config.mcp?.oauth;
    if (
      oauth != null &&
      !(this.config.identity?.issuers ?? []).some(
        // Entra's aud is the gateway's client id, whatever address a client asks for.
        ({ audience, provider }) =>
          audience === oauth.resource ||
          (provider !== null && !providerRules(provider).audienceIsResource),
      )
    ) {
      this.recorder.report({
        event: "NOTE",
        at: new Date(this.clock()).toISOString(),
        level: "warn",
        code: "MCP_OAUTH_AUDIENCE",
        message:
          "no identity.issuers audience is mcp.oauth.resource: a provider that puts the address a client asks for in aud issues tokens this gateway refuses",
      });
    }
    if (this.agents !== null && !this.agents.required) {
      this.recorder.report({
        event: "NOTE",
        at: new Date(this.clock()).toISOString(),
        level: "warn",
        code: "AGENT_IDENTITY_OPTIONAL",
        message:
          "identity.required is false: an agent can leave its token out, so suspension and allowed_actions bind only agents that present one",
      });
    }
    this.recorder.link({
      event: "GATEWAY_STARTED",
      mode: this.config.authority.mode,
      authority: this.recorder.authorityName,
    });
    // On start, and on a reload only when the deployment changed.
    if (this.fingerprint.digest !== this.replaced) {
      this.recorder.link({
        event: "DEPLOYMENT_FINGERPRINT",
        digest: this.fingerprint.digest,
        document: this.fingerprint.document as unknown as ChainFields,
      });
    }
    this.activation.started({
      mode: this.config.authority.mode,
      // Your own policy connects to nothing: Decionis is not reached.
      authority: this.config.authority.ownPolicy ? "LOCAL" : this.config.authority.kind,
      production: this.config.production,
    });
  }

  public stopped(signal: string): void {
    const at = new Date(this.clock()).toISOString();
    // A shadow run ends with its report: what enforcement would have changed,
    // and the one switch that turns it on for this configuration.
    if (this.config.authority.mode === "SHADOW") this.reports.shadowReport(at);
    this.recorder.report({ event: "GATEWAY_STOPPED", at, signal });
  }
}
