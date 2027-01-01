import { HOSTED_DEFAULT_RATE_LIMIT, type RateLimit } from "../RateLimit.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { AuthorityKind, FailurePolicy } from "./GatewayTerms.js";
import { parseBoolean, type Resolve } from "./SettingLayers.js";

const TENANT_KEY_DIGEST = /^sha256:[0-9a-f]{64}$/;
/** A tenant's registry id: the DNS label it is served under. */
const HOSTED_TENANT = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Whom a gateway run for someone else is run for, and what it asks of their upstream. */
export interface HostedTenancy {
  readonly tenantKeys: readonly string[];
  readonly hostedTenant: string | null;
  readonly hostedDedicated: boolean;
  readonly proofRequired: boolean;
}

/** A gateway run for a tenant: its keys, its tenant, its rate, and what enforcing there needs. */
export class HostedSettings {
  public static tenancy(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    hosted: boolean,
    kind: AuthorityKind,
    resolve: Resolve,
  ): HostedTenancy {
    const tenantKeys = HostedSettings.tenantKeys(
      resolve<readonly string[] | null>(
        "tenantKeyDigests",
        [
          {
            source: "environment",
            raw: env[ENVIRONMENT.tenantKeyDigests]
              ?.split(",")
              .map((value) => value.trim())
              .filter((value) => value !== ""),
          },
          { source: "file", raw: file?.gateway?.tenantKeyDigests },
        ],
        null,
      ) ?? [],
    );
    const hostedTenant = env[ENVIRONMENT.hostedTenant]?.trim() || null;
    if (hostedTenant !== null && (!hosted || !HOSTED_TENANT.test(hostedTenant))) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedTenant,
        "a lower-case DNS label, on a hosted gateway",
      );
    }
    HostedSettings.requireTenantKey(tenantKeys, hosted);
    const hostedDedicated = resolve(
      "hostedDedicated",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.hostedDedicated], ENVIRONMENT.hostedDedicated),
        },
      ],
      false,
    );
    if (hostedDedicated && !hosted) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedDedicated,
        "on a hosted gateway",
      );
    }
    // The proof binds the hosted tenant and the organization its key belongs
    // to, so it means nothing on a gateway that has neither.
    const proofRequired = resolve(
      "upstream.proofRequired",
      [
        {
          source: "environment",
          raw: parseBoolean(
            env[ENVIRONMENT.upstreamProofRequired],
            ENVIRONMENT.upstreamProofRequired,
          ),
        },
      ],
      false,
    );
    if (proofRequired && (!hosted || hostedTenant === null || kind !== "DECIONIS")) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.upstreamProofRequired,
        `a hosted gateway with ${ENVIRONMENT.hostedTenant} and a Decionis organization in ${ENVIRONMENT.tenantId}`,
      );
    }
    return { tenantKeys, hostedTenant, hostedDedicated, proofRequired };
  }

  public static rateLimit(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    hosted: boolean,
    resolve: Resolve,
  ): RateLimit | null {
    return (
      resolve<RateLimit | null>(
        "rateLimit",
        [
          { source: "environment", raw: HostedSettings.rateLimitFromEnvironment(env) },
          { source: "file", raw: file?.gateway?.rateLimit },
        ],
        null,
      ) ?? (hosted ? HOSTED_DEFAULT_RATE_LIMIT : null)
    );
  }

  /** Both rate variables or neither: a rate without a burst, or the reverse, is refused by name. */
  private static rateLimitFromEnvironment(
    env: Readonly<Record<string, string | undefined>>,
  ): RateLimit | undefined {
    const rps = env[ENVIRONMENT.rateLimitRps]?.trim();
    const burst = env[ENVIRONMENT.rateLimitBurst]?.trim();
    if (rps === undefined && burst === undefined) return undefined;
    const rate = Number(rps);
    if (rps === undefined || rps === "" || !Number.isFinite(rate) || rate <= 0 || rate > 10_000) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.rateLimitRps,
        "requests per second, above 0 and at most 10000, with AGENTSAFE_RATE_LIMIT_BURST",
      );
    }
    if (
      burst === undefined ||
      !/^\d{1,6}$/.test(burst) ||
      Number(burst) < 1 ||
      Number(burst) > 100_000
    ) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.rateLimitBurst,
        "a whole number from 1 to 100000, with AGENTSAFE_RATE_LIMIT_RPS",
      );
    }
    return { requestsPerSecond: rate, burst: Number(burst) };
  }

  /**
   * The tenant keys a running gateway may be given in place of its own: held
   * to the same rule as the configuration's, one or two distinct digests,
   * and at least one when it is hosted.
   */
  public static admittedKeys(digests: readonly string[], hosted: boolean): readonly string[] {
    const keys = HostedSettings.tenantKeys(digests);
    HostedSettings.requireTenantKey(keys, hosted);
    return keys;
  }

  /** Every control hosted enforcement needs, refused by the first one missing, by name. */
  public static requireEnforcement(facts: {
    readonly dedicated: boolean;
    readonly tenant: string | null;
    readonly kind: AuthorityKind;
    readonly failurePolicy: FailurePolicy;
    /** The routes whose own failure policy is `FAIL_OPEN`, by index. */
    readonly routesFailingOpen: readonly number[];
    readonly proofRequired: boolean;
    readonly credential: { readonly header: string; readonly file: string } | null;
    readonly evidence: boolean;
  }): void {
    if (!facts.dedicated) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.hostedDedicated,
        "a hosted gateway enforces only in a process of its own: agentsafe host --tenant",
      );
    }
    if (facts.tenant === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.hostedTenant,
        "the tenant a hosted gateway enforces for",
      );
    }
    if (facts.kind !== "DECIONIS") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority",
        "a hosted gateway enforces against a Decionis organization",
      );
    }
    if (facts.failurePolicy !== "FAIL_CLOSED") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "authority.failurePolicy",
        "a hosted gateway enforces fail-closed",
      );
    }
    const open = facts.routesFailingOpen[0];
    if (open !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        `interception.routes[${open}].failurePolicy`,
        "a hosted gateway enforces fail-closed, on every route",
      );
    }
    if (!facts.proofRequired) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        ENVIRONMENT.upstreamProofRequired,
        "a hosted gateway enforces only for an upstream that proves it is the tenant's",
      );
    }
    if (facts.credential === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "upstream.credential",
        "a hosted gateway that enforces holds the upstream credential, so the agent cannot go around it",
      );
    }
    if (!facts.evidence) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "evidence.enabled",
        "a hosted gateway that enforces writes evidence before execution",
      );
    }
  }

  /** Hosted, the tenant is the only caller the gateway admits, from day one. */
  private static requireTenantKey(keys: readonly string[], hosted: boolean): void {
    if (hosted && keys.length === 0) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "tenantKeyDigests",
        `${ENVIRONMENT.tenantKeyDigests} or gateway.tenantKeyDigests: a hosted gateway admits only its tenant`,
      );
    }
  }

  /** One or two distinct `sha256:` digests, lower-case hex; anything else is refused by name. */
  private static tenantKeys(digests: readonly string[]): readonly string[] {
    if (
      digests.length > 2 ||
      new Set(digests).size !== digests.length ||
      !digests.every((digest) => TENANT_KEY_DIGEST.test(digest))
    ) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "tenantKeyDigests",
        "one or two distinct sha256:<64 hex> digests",
      );
    }
    return digests;
  }
}
