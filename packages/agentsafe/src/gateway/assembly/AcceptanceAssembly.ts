import {
  ShadowPipeline,
  type AuditRecorder,
  type DecionisGate,
} from "@decionis/agent-safe-pipeline";
import {
  acceptanceSigningKey,
  type AcceptanceSigningKey,
} from "../../acceptance/AcceptanceReport.js";
import { AUTHORITY_UNREACHABLE, recordingUpstream } from "../../acceptance/OutageDoubles.js";
import { NoneProvenanceProvider } from "../../provenance/NoneProvenanceProvider.js";
import { SecretError, type SecretStore } from "../../secrets/SecretStore.js";
import type { AcceptanceParts, OutageGateway } from "../AcceptanceDesk.js";
import {
  ACCEPTANCE_KEY_SECRET,
  ACCEPTANCE_TOKEN_SECRET,
  type GatewayConfig,
} from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";
import type { InstallSurface } from "../InstallSurface.js";
import type { RouteTable } from "../RouteTable.js";

/** What an acceptance run's parts are built from, beside the configuration. */
export interface AcceptanceSources {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly clock: () => number;
  readonly version: string;
  readonly surface: InstallSurface | null;
  readonly audit: AuditRecorder;
  readonly routes: RouteTable;
  /** A client of the same authority in shadow. */
  readonly observer: () => DecionisGate;
  /** Builds the second gateway the outage case runs on. */
  readonly create: (
    config: GatewayConfig,
    dependencies: GatewayDependencies,
  ) => Promise<OutageGateway>;
}

/** Builds an acceptance run's parts (ADR 0009), when the configuration names them. */
export class AcceptanceAssembly {
  /**
   * Its key, a client of the same authority in shadow, which decides a plan's
   * write without forwarding it, and the second gateway its outage case runs
   * on.
   */
  public static parts(
    config: GatewayConfig,
    secrets: SecretStore | null,
    sources: AcceptanceSources,
  ): AcceptanceParts | null {
    const { env, clock, version, surface, audit, routes } = sources;
    let acceptance: AcceptanceParts | null = null;
    if (config.acceptance !== null) {
      for (const name of [ACCEPTANCE_KEY_SECRET, ACCEPTANCE_TOKEN_SECRET] as const) {
        if (secrets === null || !secrets.has(name)) {
          throw new SecretError("CONFIG_SECRET_MISSING", name);
        }
      }
      const shared = secrets as SecretStore;
      const { kid } = config.acceptance;
      let key: AcceptanceSigningKey;
      try {
        key = shared
          .get(ACCEPTANCE_KEY_SECRET)
          .use((value) => acceptanceSigningKey(value.toString("utf8"), kid));
      } catch {
        throw new SecretError("CONFIG_SECRET_INVALID", ACCEPTANCE_KEY_SECRET);
      }
      const observer = sources.observer();
      acceptance = {
        key,
        shadow: new ShadowPipeline(observer, { audit, timeoutMs: config.authority.timeoutMs }),
        outage: async () => {
          const recorder = recordingUpstream(routes.profile);
          const second = await sources.create(AcceptanceAssembly.outageConfig(config), {
            env,
            io: { stdout: () => undefined, stderr: () => undefined, color: false },
            authorityFetch: AUTHORITY_UNREACHABLE,
            upstreamFetch: recorder.fetch,
            secrets: AcceptanceAssembly.borrowed(shared),
            demoAuthority: () =>
              Promise.resolve({
                baseUrl: "http://127.0.0.1:9",
                apiKey: "",
                stop: () => Promise.resolve(),
              }),
            clock,
            version,
            surface,
            provenance: [new NoneProvenanceProvider()],
          });
          return { gateway: second, writes: recorder.writes };
        },
      };
    }
    return acceptance;
  }

  private static outageUpstream(upstream: GatewayConfig["upstream"]): GatewayConfig["upstream"] {
    const { token: _token, ...rest } = upstream;
    void _token;
    return { ...rest, proofRequired: false, publicOnly: false };
  }

  /**
   * The configuration the outage case's second gateway is built from: this
   * one, with nothing it could write to or wait on outside the process. No
   * evidence file or journal (the deployed gateway's chains are its own), no
   * upstream proof or public-only resolution, no subject keys to fetch, no
   * reads after a refusal, and no acceptance runs of its own.
   */
  private static outageConfig(config: GatewayConfig): GatewayConfig {
    return {
      ...config,
      upstream: AcceptanceAssembly.outageUpstream(config.upstream),
      interception: { ...config.interception, observeRefusals: false },
      subject: null,
      mcp: null,
      evidence: { ...config.evidence, enabled: false, journalDir: null },
      output: { format: "JSON", verbose: false },
      acceptance: null,
      // The outage case is the hosted authority's: an edge gateway's run
      // checks that the gate it falls back to fails as configured.
      authority:
        config.authority.kind === "EDGE"
          ? { ...config.authority, kind: "DECIONIS", edge: null }
          : config.authority,
    };
  }

  /** The deployed gateway's secrets, lent: the second gateway reads them and never closes them. */
  private static borrowed(store: SecretStore): SecretStore {
    return {
      has: (name) => store.has(name),
      get: (name) => store.get(name),
      onRotate: (name, listener) => store.onRotate(name, listener),
      reload: async (reason) => await store.reload(reason),
      close: () => undefined,
    };
  }
}
