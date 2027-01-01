import type {
  AuditRecorder,
  AuthorizationVerifier,
  DecionisGate,
  DecisionAuthority,
  WorkloadSignal,
} from "@decionis/agent-safe-pipeline";
import type { EffectEvidenceRegister } from "../../adapters/EffectEvidenceRegister.js";
import type { ChainJournal } from "../../audit/ChainJournal.js";
import type { HashChain } from "../../audit/HashChain.js";
import type { LineWriter } from "../../audit/LineAuditSink.js";
import type { EnforcementBoundary } from "../../boundary/BoundaryIdentity.js";
import type { ExposureLedger } from "../../exposure/ExposureLedger.js";
import type { GuardrailCheck } from "../../guardrail/GuardrailCheck.js";
import type { AgentIdentity } from "../../identity/AgentIdentity.js";
import type { WorkloadJwtVerifier } from "../../identity/WorkloadJwtVerifier.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import type { SecretStore } from "../../secrets/SecretStore.js";
import type { EdgeRuntime } from "../../service/EdgeRuntime.js";
import type { AcceptanceParts } from "../AcceptanceDesk.js";
import type { ActivationFunnel } from "../Activation.js";
import type { DemoAuthorityHandle } from "../DemoAuthority.js";
import type { GatewayConfig } from "../GatewayConfig.js";
import type { GatewayIo } from "../GatewayContract.js";
import type { GatewayMetrics } from "../GatewayMetrics.js";
import type { InstallSurface } from "../InstallSurface.js";
import type { ProofGate } from "../ProofGate.js";
import type { RouteTable } from "../RouteTable.js";
import type { SubjectSessions } from "../SubjectSessions.js";
import type { Upstream } from "../Upstream.js";
import type { McpParts } from "./McpAssembly.js";

/** What a gateway is wired from once everything outside it has been opened: `GatewayAssembly` makes it, `GatewayWiring` reads it. */
export interface GatewayParts {
  readonly config: GatewayConfig;
  readonly upstream: Upstream;
  readonly routes: RouteTable;
  readonly audit: AuditRecorder;
  readonly gate: DecionisGate;
  /** What makes the first decision: the gate, or the edge authority in front of it. */
  readonly decider: DecisionAuthority;
  readonly verifier: AuthorizationVerifier;
  /** The edge module's runtime, for `EDGE`; stopped when the gateway closes. */
  readonly edge: EdgeRuntime | null;
  readonly metrics: GatewayMetrics;
  readonly emitLine: LineWriter;
  readonly io: GatewayIo;
  readonly security: SecurityEvents;
  readonly secrets: SecretStore | null;
  readonly demo: DemoAuthorityHandle | null;
  readonly journal: ChainJournal | null;
  readonly evidence: HashChain;
  readonly chain: HashChain;
  readonly clock: () => number;
  readonly version: string;
  readonly surface: InstallSurface | null;
  readonly boundary: EnforcementBoundary;
  readonly workload: WorkloadSignal | null;
  readonly activation: ActivationFunnel | null;
  readonly proof: ProofGate;
  readonly sessions: SubjectSessions | null;
  readonly keys: readonly WorkloadJwtVerifier[];
  readonly agents: AgentIdentity | null;
  readonly effects: EffectEvidenceRegister;
  /** The digest of the gateway this one replaces, when it replaces one. */
  readonly replaced: string | null;
  readonly acceptance: AcceptanceParts | null;
  readonly exposureLedger: ExposureLedger | null;
  readonly mcp: McpParts | null;
  readonly guardrail: GuardrailCheck | null;
}
