import type { EdgeConfig } from "../../config/EdgeConfigLoader.js";
import type { EscalationConfig } from "../../config/ExecutorConfig.js";
import type { GatewayFlags } from "./GatewayConfigTypes.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { OwnPolicySettings } from "./SectionTypes.js";

/** Your own policy's files as one layer named them: the command line (`flag`) or the file. */
export interface OwnPolicyLayer {
  readonly bundle: string;
  readonly jwks: string;
  readonly flag: boolean;
}

/**
 * Your own policy, decided by the kernel with no Decionis key: what names it,
 * the edge settings it runs on, and what it cannot be combined with.
 */
export class OwnPolicy {
  /**
   * Your own policy (`--policy-bundle` and `--trust-jwks`, or the file's
   * `authority.policyBundle` and `authority.trustJwks`) is the edge
   * authority on the kernel with a file bundle and your keys as its trust
   * anchors. A flag outranks the environment; the file fills what the
   * environment leaves unset.
   */
  public static layer(
    flags: GatewayFlags,
    authoritySection: GatewayFile["authority"],
  ): OwnPolicyLayer | null {
    const policyFromFlags = OwnPolicy.fromFlags(flags);
    const policyFromFile = OwnPolicy.fromFile(authoritySection);
    const policyLayer = policyFromFlags
      ? { bundle: flags.policyBundle, jwks: flags.trustJwks, flag: true }
      : policyFromFile
        ? { bundle: authoritySection?.policyBundle, jwks: authoritySection?.trustJwks, flag: false }
        : null;
    if (
      policyLayer !== null &&
      (policyLayer.bundle === undefined || policyLayer.jwks === undefined)
    ) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        policyLayer.bundle === undefined
          ? policyLayer.flag
            ? "--policy-bundle"
            : "authority.policyBundle"
          : policyLayer.flag
            ? "--trust-jwks"
            : "authority.trustJwks",
        "your own policy needs its signed bundle and the JWKS that trusts its key",
      );
    }
    return policyLayer as OwnPolicyLayer | null;
  }

  public static fromFlags(flags: GatewayFlags): boolean {
    return flags.policyBundle !== undefined || flags.trustJwks !== undefined;
  }

  public static fromFile(authoritySection: GatewayFile["authority"]): boolean {
    return (
      authoritySection?.policyBundle !== undefined || authoritySection?.trustJwks !== undefined
    );
  }

  /** The environment the edge settings are read from, with what the policy's layer names filled in. */
  public static edgeEnvironment(
    env: Readonly<Record<string, string | undefined>>,
    policyLayer: OwnPolicyLayer | null,
  ): Readonly<Record<string, string | undefined>> {
    const edgeEnv: Record<string, string | undefined> = { ...env };
    if (policyLayer !== null) {
      const set = (name: string, value: string): void => {
        if (policyLayer.flag || edgeEnv[name] === undefined) edgeEnv[name] = value;
      };
      set("AGENTSAFE_EDGE_BUNDLE_SOURCE", "file");
      set("AGENTSAFE_EDGE_BUNDLE_FILE", policyLayer.bundle);
      set("AGENTSAFE_EDGE_BUNDLE_JWKS_PATH", policyLayer.jwks);
      if (edgeEnv["AGENTSAFE_EDGE_ENGINE"] === undefined)
        edgeEnv["AGENTSAFE_EDGE_ENGINE"] = "kernel";
      if (
        (edgeEnv["AGENTSAFE_EDGE_REPLAY_STORE"] ?? "memory") === "memory" &&
        edgeEnv["AGENTSAFE_EDGE_SINGLE_REPLICA"] === undefined
      ) {
        edgeEnv["AGENTSAFE_EDGE_SINGLE_REPLICA"] = "true";
      }
    }
    return edgeEnv;
  }

  /** The settings that named the policy's files, for a refusal to name. */
  public static settings(
    env: Readonly<Record<string, string | undefined>>,
    policyLayer: OwnPolicyLayer | null,
  ): OwnPolicySettings {
    // What named each file: a flag, the file's key when the environment left
    // the variable unset, or the variable itself.
    const named = (flag: string, key: string, variable: string): string =>
      policyLayer?.flag === true
        ? flag
        : policyLayer !== null && env[variable] === undefined
          ? key
          : variable;
    return {
      bundle: named("--policy-bundle", "authority.policyBundle", "AGENTSAFE_EDGE_BUNDLE_FILE"),
      jwks: named("--trust-jwks", "authority.trustJwks", "AGENTSAFE_EDGE_BUNDLE_JWKS_PATH"),
    };
  }

  /**
   * The edge settings of your own policy: nothing in them may reach for
   * Decionis. With no key there is no hosted authority to fall back to, so a
   * bundle that cannot be used refuses (`block`); usage reports and the
   * entitlement belong to a Decionis licence, which a policy you signed
   * yourself does not involve, so naming them is refused rather than ignored.
   */
  public static edge(
    edge: EdgeConfig | null,
    env: Readonly<Record<string, string | undefined>>,
  ): EdgeConfig | null {
    if (edge === null) return null;
    const refuse = (setting: string, detail: string): never => {
      throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
    };
    if (env["AGENTSAFE_EDGE_ON_UNAVAILABLE"] === "hosted") {
      refuse("AGENTSAFE_EDGE_ON_UNAVAILABLE", "your own policy has no hosted authority: block");
    }
    if (edge.usage.signing || edge.usage.reportDir !== null) {
      refuse(
        edge.usage.signing ? "AGENTSAFE_EDGE_USAGE_SIGNING_KEY" : "AGENTSAFE_EDGE_USAGE_REPORT_DIR",
        "usage reports are for a Decionis licence; your own policy reports nothing",
      );
    }
    if (edge.entitlement.file !== null) {
      refuse(
        "AGENTSAFE_EDGE_ENTITLEMENT_FILE",
        "an entitlement is for a Decionis licence; your own policy reads none",
      );
    }
    return { ...edge, onUnavailable: "block" };
  }

  /**
   * What a deployment of your own policy cannot do, because each asks
   * Decionis: a route that releases money (the exposure ledger), an
   * acceptance run (the shadow observer) and Presence escalation.
   */
  public static refuseNeeds(parts: {
    readonly exposureRoutes: readonly number[];
    readonly acceptance: boolean;
    readonly escalation: EscalationConfig;
  }): void {
    const first = parts.exposureRoutes[0];
    if (first !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        `interception.routes[${String(first)}].exposure`,
        "a route that releases money asks the Decionis ledger; your own policy has no key",
      );
    }
    if (parts.acceptance) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "acceptance",
        "an acceptance run is observed by Decionis; your own policy has no key",
      );
    }
    if (parts.escalation.mode !== "NONE") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "presence",
        "Presence escalation is resolved by Decionis; your own policy has no key",
      );
    }
  }
}
