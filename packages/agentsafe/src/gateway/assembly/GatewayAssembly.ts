import type { StartedResources } from "./StartedResources.js";
import { appendFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  AuditRecorder,
  DecionisGrantVerifier,
  type DecionisGate,
} from "@decionis/agent-safe-pipeline";
import { EffectAwareGrantVerifier } from "../../adapters/EffectAwareGrantVerifier.js";
import { EffectEvidenceRegister } from "../../adapters/EffectEvidenceRegister.js";
import { ChainJournal } from "../../audit/ChainJournal.js";
import { HashChain } from "../../audit/HashChain.js";
import { EVIDENCE_STREAM, HashChainedAuditSink } from "../../audit/HashChainedAuditSink.js";
import type { LineWriter } from "../../audit/LineAuditSink.js";
import { resolveBoundary } from "../../boundary/BoundaryIdentity.js";
import { configuredGuardrail } from "../../guardrail/ConfiguredGuardrail.js";
import type { GuardrailCheck } from "../../guardrail/GuardrailCheck.js";
import { SECURITY_STREAM, SecurityEvents } from "../../incident/SecurityEvents.js";
import { LineEmitter } from "../../logging/LineEmitter.js";
import { DockerProvenanceProvider } from "../../provenance/DockerProvenanceProvider.js";
import { KubernetesProvenanceProvider } from "../../provenance/KubernetesProvenanceProvider.js";
import { NoneProvenanceProvider } from "../../provenance/NoneProvenanceProvider.js";
import { resolveWorkload, type ProvenanceProvider } from "../../provenance/ProvenanceProvider.js";
import { CompositeSecretStore } from "../../secrets/CompositeSecretStore.js";
import { Redactor } from "../../secrets/Redactor.js";
import type { SecretStore } from "../../secrets/SecretStore.js";
import { startDemoAuthority } from "../DemoAuthority.js";
import type { GatewayConfig } from "../GatewayConfig.js";
import { GATEWAY_STREAM, type GatewayDependencies, type GatewayIo } from "../GatewayContract.js";
import { gatewayMetrics } from "../GatewayMetrics.js";
import { processSurface } from "../InstallSurface.js";
import { ProofGate } from "../ProofGate.js";
import { RouteTable } from "../RouteTable.js";
import { AcceptanceAssembly, type AcceptanceSources } from "./AcceptanceAssembly.js";
import { AuthorityAssembly } from "./AuthorityAssembly.js";
import type { GatewayParts } from "./GatewayParts.js";
import { IdentityAssembly } from "./IdentityAssembly.js";
import { McpAssembly } from "./McpAssembly.js";
import { SecretAssembly } from "./SecretAssembly.js";
import { TokenAssembly } from "./TokenAssembly.js";
import { UpstreamAssembly } from "./UpstreamAssembly.js";

/**
 * Opens everything a gateway needs from outside it: the secrets, the demo
 * authority when chosen, the guarded egress sealed to the authority, the
 * pipeline objects built over it, and the evidence chains restored or
 * continued.
 */
export class GatewayAssembly {
  public static async parts(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    started: StartedResources,
    create: AcceptanceSources["create"],
  ): Promise<GatewayParts> {
    const env = dependencies.env ?? process.env;
    const clock = dependencies.clock ?? (() => Date.now());
    const version = dependencies.version ?? "0.0.0";
    const surface = dependencies.surface === undefined ? processSurface(env) : dependencies.surface;
    const io: GatewayIo = dependencies.io ?? {
      stdout: (line) => {
        process.stdout.write(`${line}\n`);
      },
      stderr: (line) => {
        process.stderr.write(`${line}\n`);
      },
      color: process.stdout.isTTY === true && env["NO_COLOR"] === undefined,
    };
    let store: SecretStore | null = dependencies.secrets ?? null;
    const emitter = new LineEmitter(
      { stdout: io.stdout, stderr: io.stderr },
      new Redactor(() =>
        store === null || !(store instanceof CompositeSecretStore)
          ? []
          : store.names().map((name) => store?.get(name).digest() ?? ""),
      ),
    );
    let journal: ChainJournal | null = null;
    if (config.evidence.enabled && config.evidence.journalDir !== null) {
      mkdirSync(config.evidence.journalDir, { recursive: true });
      journal = new ChainJournal(config.evidence.journalDir, { checkpointLines: 100 });
    }
    // Each chain goes on from the gateway this one replaces, else from the
    // head the journal last persisted, else from genesis.
    const continues = dependencies.continues ?? null;
    const takeUp = (stream: string, handed: HashChain | undefined): HashChain =>
      handed ?? new HashChain(stream, journal?.restore(stream) ?? null, config.hostedTenant);
    const security = new SecurityEvents(emitter.security, {
      chain: takeUp(SECURITY_STREAM, continues?.security),
    });
    const securityHead = security.chain.head.seq;
    emitter.reportRedactions((patterns) =>
      security.emit({ event: "LEAK_SUSPECTED", patterns: [...patterns] }),
    );
    if (store === null && config.secrets.required.length > 0) {
      const opened = SecretAssembly.open(config, env, security);
      store = opened;
      started.add(() => opened.close());
    }
    const secrets = store;
    SecretAssembly.check(config, secrets);
    const tokens = await TokenAssembly.sources(config, dependencies, security, secrets, clock);
    started.add(() => tokens.upstream?.close());
    started.add(() => tokens.mcp?.close());
    const mcp = McpAssembly.parts(config, dependencies, security, secrets, tokens.mcp);
    started.add(() => mcp?.egress.close());
    const demo =
      config.authority.kind === "LOCAL"
        ? await (dependencies.demoAuthority ?? startDemoAuthority)()
        : null;
    if (demo !== null) started.add(async () => await demo.stop());
    const connection = AuthorityAssembly.connection(config, dependencies, security, secrets, demo);
    const gateIn = (mode: GatewayConfig["authority"]["mode"]): DecionisGate =>
      AuthorityAssembly.gate(connection, dependencies, version, surface, mode);
    const gate = gateIn(config.authority.mode);
    const metrics = gatewayMetrics();
    security.subscribe((event) => metrics.observeSecurity(event));
    const exposureLedger = AuthorityAssembly.exposureLedger(config, dependencies, connection);
    // Evidence lines: always in JSON mode; in human mode to the terminal only
    // when asked, and to the journal directory's file whenever there is one.
    const evidenceFile =
      config.evidence.enabled && config.evidence.journalDir !== null
        ? join(config.evidence.journalDir, "evidence.jsonl")
        : null;
    const toTerminal = config.output.format === "JSON" || config.output.verbose;
    const emitLine: LineWriter = (line) => {
      if (evidenceFile !== null) appendFileSync(evidenceFile, `${line}\n`);
      if (toTerminal) emitter.audit(line);
    };
    const upstream = UpstreamAssembly.of(config, dependencies, security, secrets, tokens.upstream);
    started.add(() => upstream.close());
    const routes = RouteTable.of(config);
    const evidence = takeUp(EVIDENCE_STREAM, continues?.evidence);
    const chain = takeUp(GATEWAY_STREAM, continues?.gateway);
    const audit = new AuditRecorder({
      sink: new HashChainedAuditSink(emitLine, evidence),
      failurePolicy: config.evidence.enabled ? "REQUIRE_BEFORE_EXECUTION" : "BEST_EFFORT",
    });
    const boundary = resolveBoundary({
      env,
      version,
      deploymentType: surface,
      environment: config.upstream.environment,
      upstreamOrigin: new URL(config.upstream.url).origin,
      configuredId: config.boundary.id,
    });
    // The providers this runtime can honestly ask, in order. A surface that
    // describes no artifact reaches `NoneProvenanceProvider` and the intent
    // carries no workload at all, which is the answer a policy needs.
    const providers: readonly ProvenanceProvider[] = [
      ...(surface === "docker" ? [new DockerProvenanceProvider()] : []),
      ...(surface === "kubernetes" ? [new KubernetesProvenanceProvider()] : []),
      new NoneProvenanceProvider(),
    ];
    const workload = resolveWorkload(dependencies.provenance ?? providers, { env });
    // What the gateway reads back of a write rides on the attempt's
    // finalization, under the verifier's own drop rule; it names the
    // configured observer, or the boundary.
    const effects = new EffectEvidenceRegister();
    const verifier = new EffectAwareGrantVerifier({
      verifier: new DecionisGrantVerifier(connection),
      register: effects,
      observer: { id: config.evidence.observer ?? boundary.boundaryId, version },
    });
    const edge = AuthorityAssembly.edgeRuntime(config, dependencies, {
      secrets,
      apiKey: connection.apiKey,
      fetch: connection.fetch,
      security,
      evidence,
      emitLine,
      clock,
    });
    started.add(() => edge?.stop());
    const decider = AuthorityAssembly.decider(config, edge, gate);
    const authorizer = AuthorityAssembly.authorizer(edge, verifier);
    const proof = ProofGate.of(config, dependencies, security, clock, continues !== null);
    started.add(() => proof.close());
    const { agents, sessions, keys } = await IdentityAssembly.parts(
      config,
      dependencies,
      security,
      clock,
    );
    // A chain that does not start at genesis says where it was taken up, once
    // nothing is left that can refuse the gateway.
    for (const [stream, head] of [
      [SECURITY_STREAM, securityHead],
      [EVIDENCE_STREAM, evidence.head.seq],
      [GATEWAY_STREAM, chain.head.seq],
    ] as const) {
      if (head > 0) security.emit({ event: "CHAIN_RESUMED", chain: stream, head });
    }
    const acceptance = AcceptanceAssembly.parts(config, secrets, {
      env,
      clock,
      version,
      surface,
      audit,
      routes,
      observer: () => gateIn("SHADOW"),
      create,
    });
    // Started last, once nothing else can refuse the gateway: the replay
    // store is checked, the first bundle fetched, and the hourly round begins.
    await edge?.start();
    return {
      config,
      upstream,
      routes,
      audit,
      gate,
      decider,
      verifier: authorizer,
      edge,
      metrics,
      emitLine,
      io,
      security,
      secrets,
      demo,
      journal,
      evidence,
      chain,
      clock,
      version,
      surface,
      boundary,
      workload,
      activation: continues?.activation ?? null,
      proof,
      sessions,
      keys,
      agents,
      effects,
      replaced: continues?.fingerprint ?? null,
      acceptance,
      exposureLedger,
      mcp,
      guardrail:
        dependencies.guardrail === undefined
          ? GatewayAssembly.guardrailOf(config)
          : dependencies.guardrail,
    };
  }

  /** The guardrail the configuration names, or none. */
  private static guardrailOf(config: GatewayConfig): GuardrailCheck | null {
    return config.guardrail === null ? null : configuredGuardrail(config.guardrail);
  }
}
