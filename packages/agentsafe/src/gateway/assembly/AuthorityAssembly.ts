import {
  DecionisGate,
  EdgeDecisionAuthority,
  LocalAuthorizationVerifier,
  type AuthorizationVerifier,
  type DecisionAuthority,
} from "@decionis/agent-safe-pipeline";
import type { HashChain } from "../../audit/HashChain.js";
import type { LineWriter } from "../../audit/LineAuditSink.js";
import { DecionisExposureLedger } from "../../decionis/exposure/DecionisExposureLedger.js";
import { NoHostedAuthority } from "../../edge/NoHostedAuthority.js";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GuardedFetch } from "../../egress/GuardedFetch.js";
import type { ExposureLedger } from "../../exposure/ExposureLedger.js";
import type { FetchLike } from "../../handlers/HandlerRegistration.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import { SecretError, type SecretStore } from "../../secrets/SecretStore.js";
import { EdgeRuntime } from "../../service/EdgeRuntime.js";
import type { DemoAuthorityHandle } from "../DemoAuthority.js";
import type { GatewayConfig } from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";
import type { InstallSurface } from "../InstallSurface.js";

/** Where the never-called gate of your own policy points: the discard port, on loopback. */
const NO_AUTHORITY_URL = "http://127.0.0.1:9";

/** The secrets of your own policy when it names none: the edge runtime reads none. */
const NO_SECRETS: SecretStore = {
  has: () => false,
  get: (name) => {
    throw new SecretError("CONFIG_SECRET_MISSING", name);
  },
  onRotate: () => () => undefined,
  reload: (reason) => Promise.resolve({ reason, rotated: [], refused: [] }),
  close: () => undefined,
};

/** How the authority is reached: the same address, key and egress for everything that asks it. */
export interface AuthorityConnection {
  readonly baseUrl: string;
  readonly apiKey: string | (() => string);
  readonly allowInsecureLoopback: boolean;
  readonly timeoutMs: number;
  readonly fetch: FetchLike;
}

/** Builds what decides and what verifies: the authority's clients, the edge module, the ledger. */
export class AuthorityAssembly {
  public static connection(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    secrets: SecretStore | null,
    demo: DemoAuthorityHandle | null,
  ): AuthorityConnection {
    // Your own policy asks no one: the gate it never calls points at a port
    // nothing listens on, so even a fault would not reach Decionis.
    const ownPolicy = config.authority.ownPolicy;
    const authorityUrl =
      demo !== null ? demo.baseUrl : ownPolicy ? NO_AUTHORITY_URL : config.authority.endpoint;
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(authorityUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: security,
      maxResponseBytes: 1024 * 1024,
      ...(dependencies.authorityFetch === undefined
        ? {}
        : { transport: dependencies.authorityFetch }),
    });
    const apiKey =
      demo !== null
        ? demo.apiKey
        : ownPolicy
          ? ""
          : (): string =>
              secrets === null
                ? ""
                : secrets.get("DECIONIS_API_KEY").use((value) => value.toString("utf8"));
    return {
      baseUrl: authorityUrl,
      apiKey,
      allowInsecureLoopback: demo !== null || ownPolicy || config.authority.allowInsecureLoopback,
      timeoutMs: config.authority.timeoutMs,
      fetch: egress.fetch,
    };
  }

  /**
   * A client of the authority in one mode. What a hosted call says about
   * where it came from: the runtime and its version, and the surface it was
   * installed from; never the machine.
   */
  public static gate(
    connection: AuthorityConnection,
    dependencies: GatewayDependencies,
    version: string,
    surface: InstallSurface | null,
    mode: GatewayConfig["authority"]["mode"],
  ): DecionisGate {
    return new DecionisGate({
      ...connection,
      mode,
      source: {
        example: dependencies.clientExample ?? `agentsafe-gateway@${version}`,
        ...(surface === null ? {} : { surface }),
      },
    });
  }

  /**
   * The ledger is asked only for a route that releases money, through the
   * same egress and with the same key as the authority itself.
   */
  public static exposureLedger(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    connection: AuthorityConnection,
  ): ExposureLedger | null {
    const { apiKey } = connection;
    return !config.interception.routes.some((route) => route.exposure !== undefined)
      ? null
      : (dependencies.exposureLedger ??
          new DecionisExposureLedger({
            baseUrl: connection.baseUrl,
            apiKey: typeof apiKey === "string" ? () => apiKey : apiKey,
            fetch: connection.fetch,
            timeoutMs: config.authority.timeoutMs,
          }));
  }

  /**
   * The edge module's runtime, for `EDGE`, or null. It links its records on
   * the gateway's evidence chain and writes them through the same writer.
   * A module that cannot be loaded, or a key that cannot be read, is a
   * refusal to start that names the variable.
   */
  public static edgeRuntime(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    parts: {
      readonly secrets: SecretStore | null;
      readonly apiKey: string | (() => string);
      readonly fetch: FetchLike;
      readonly security: SecurityEvents;
      readonly evidence: HashChain;
      readonly emitLine: LineWriter;
      readonly clock: () => number;
    },
  ): EdgeRuntime | null {
    const edge = config.authority.edge;
    if (config.authority.kind !== "EDGE" || edge === null) return null;
    const ownPolicy = config.authority.ownPolicy;
    if (parts.secrets === null && !ownPolicy) {
      throw new SecretError("CONFIG_SECRET_MISSING", "DECIONIS_API_KEY");
    }
    const { apiKey } = parts;
    return EdgeRuntime.create({
      config: {
        edge,
        authority: {
          baseUrl: config.authority.endpoint,
          allowInsecureLoopback: config.authority.allowInsecureLoopback,
        },
        evidence: { journalDir: config.evidence.journalDir, checkpointLines: 100 },
      },
      prefix: "AGENTSAFE_EDGE",
      journalSetting: "AGENTSAFE_EVIDENCE_DIR",
      secrets: parts.secrets ?? NO_SECRETS,
      ...(config.authority.ownPolicySettings === null
        ? {}
        : { ownPolicy: config.authority.ownPolicySettings }),
      apiKey: typeof apiKey === "string" ? () => apiKey : apiKey,
      fetch: parts.fetch,
      events: parts.security,
      chain: parts.evidence,
      write: parts.emitLine,
      clock: parts.clock,
      ...(dependencies.loadEdgeModule === undefined
        ? {}
        : { loadModule: dependencies.loadEdgeModule }),
      ...(dependencies.loadEdgeKernel === undefined
        ? {}
        : { loadKernel: dependencies.loadEdgeKernel }),
      ...(dependencies.loadPg === undefined ? {} : { loadPg: dependencies.loadPg }),
    });
  }

  /**
   * What makes the first decision: the gate, or the edge authority in front
   * of it. At the edge, an intent is decided by the module first and handed to
   * the gate only for an escalation, or when the module cannot decide it
   * (`AGENTSAFE_EDGE_ON_UNAVAILABLE`). A local ALLOW is a single-use grant
   * this process holds and consumes once; a hosted one goes through the
   * hosted verifier, its effects included; either way the intent runs once.
   */
  public static decider(
    config: GatewayConfig,
    edge: EdgeRuntime | null,
    gate: DecionisGate,
  ): DecisionAuthority {
    return edge === null
      ? gate
      : new EdgeDecisionAuthority({
          module: edge.module,
          bundles: edge.bundles,
          // Your own policy has no hosted authority: what only Decionis could
          // resolve is refused, and nothing is sent anywhere.
          hosted: config.authority.ownPolicy ? new NoHostedAuthority(config.authority.mode) : gate,
          ...(config.authority.ownPolicy ? { escalation: "local" as const } : {}),
          grants: edge.grants,
          replay: edge.replay,
          mode: config.authority.mode,
          onUnavailable: edge.onUnavailable,
          clock: edge.clock,
          // Edge decisions are linked on this gateway's evidence chain,
          // counted for the signed usage report and, with
          // `AGENTSAFE_EDGE_RECORDS=federate`, queued as signed native
          // records that Decionis seals into Decision Dossiers.
          record: (record) => edge.record(record),
        });
  }

  /** What claims a grant: the hosted verifier, behind the local one at the edge. */
  public static authorizer(
    edge: EdgeRuntime | null,
    verifier: AuthorizationVerifier,
  ): AuthorizationVerifier {
    return edge === null
      ? verifier
      : new LocalAuthorizationVerifier({
          grants: edge.grants,
          replay: edge.replay,
          delegate: verifier,
          clock: edge.clock,
          record: (record) => edge.record(record),
        });
  }
}
