import { createHash, timingSafeEqual } from "node:crypto";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import { GatewayConfigLoader, type GatewayConfig } from "./GatewayConfig.js";
import type { TenantKeyRefusal } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import { TokenBucket, type RateDecision } from "./RateLimit.js";
import { RefusalSampler } from "./RefusalSampler.js";

/** Who a hosted tenant's gateway lets in, and how fast: its keys and its rate. */
export class TenantDoor {
  /** The tenant keys admitted now: the configuration's, until a host replaces them in place. */
  private admitted: readonly string[];
  private readonly bucket: TokenBucket | null;
  /** The tenant key's refusals on the security stream, bounded per window. */
  private readonly refusals: RefusalSampler<TenantKeyRefusal>;

  public constructor(
    private readonly config: GatewayConfig,
    private readonly metrics: GatewayMetrics,
    security: SecurityEvents,
    clock: () => number,
  ) {
    this.admitted = config.tenantKeys;
    this.bucket = config.rateLimit === null ? null : new TokenBucket(config.rateLimit, clock);
    this.refusals = new RefusalSampler(
      (code) => security.emit({ event: "AUTH_FAILED", method: "tenant_key", code }),
      (code, count) =>
        security.emit({ event: "AUTH_FAILED_SUPPRESSED", method: "tenant_key", code, count }),
    );
  }

  /** The tenant keys the gateway admits now, as digests. */
  public get tenantKeys(): readonly string[] {
    return this.admitted;
  }

  /**
   * Replaces the tenant keys the gateway admits, at once and without a
   * rebuild, so a rotation or a revocation changes nothing else: not the
   * chains, the rate, the counts or what is in flight. The digests are held
   * to the configuration's rule; digests that break it are refused whole,
   * and the keys admitted stay as they were.
   */
  public admitKeys(digests: readonly string[]): void {
    this.admitted = GatewayConfigLoader.admittedKeys(digests, this.config.hosted);
  }

  /**
   * Why a request's tenant key refuses it, or null when it admits it: always
   * admitted when the gateway has no keys; otherwise only a key that hashes
   * to one of them. Every configured digest is compared, in constant time,
   * whether or not an earlier one matched. A refusal is counted and put on
   * the security stream with its reason, never with the value presented:
   * one line each up to a bound per window, and a count of the rest, so a
   * flood without the key cannot grow the chained stream with its rate.
   */
  public keyRefusal(presented: string | undefined): TenantKeyRefusal | null {
    if (this.admitted.length === 0) return null;
    const candidate =
      presented === undefined || presented === ""
        ? null
        : createHash("sha256").update(presented, "utf8").digest();
    let admitted = false;
    for (const digest of this.admitted) {
      const expected = Buffer.from(digest.slice("sha256:".length), "hex");
      if (candidate !== null && timingSafeEqual(candidate, expected)) admitted = true;
    }
    if (admitted) return null;
    const refusal = candidate === null ? "TENANT_KEY_MISSING" : "TENANT_KEY_INVALID";
    this.metrics.requests.inc({ kind: "tenant_key_refused" });
    this.refusals.refuse(refusal);
    return refusal;
  }

  /**
   * Whether the gateway's rate admits one more request now. Taken after the
   * tenant key, so only the tenant's own traffic spends the tenant's rate; a
   * refusal is counted, and says when to try again.
   */
  public rate(): RateDecision {
    if (this.bucket === null) return { admitted: true };
    const decision = this.bucket.take();
    if (!decision.admitted) this.metrics.requests.inc({ kind: "rate_limited" });
    return decision;
  }

  /** Writes the refusals still only counted, once the gateway stops. */
  public flush(): void {
    this.refusals.flush();
  }
}
