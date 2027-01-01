import { Resolver } from "node:dns/promises";
import type { SecurityEvents } from "../incident/SecurityEvents.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { GatewayDependencies } from "./GatewayContract.js";
import {
  UpstreamProofCheck,
  UpstreamProofMonitor,
  sameBinding,
  type ProofAdmission,
  type ProofBinding,
  type ProofSnapshot,
  type TxtResolver,
} from "./UpstreamProof.js";

/** A hosted gateway's upstream proof: whom it binds, the check, and the state kept from it. */
export interface UpstreamProof {
  readonly binding: ProofBinding;
  readonly check: UpstreamProofCheck;
  readonly monitor: UpstreamProofMonitor;
  /** Built to replace another gateway: its first look waits for the swap (`takeOver`). */
  readonly takesOver: boolean;
}

/** Whether the upstream is proven to be the tenant's own, for a gateway that requires it. */
export class ProofGate {
  public constructor(private readonly proof: UpstreamProof | null) {}

  /**
   * The upstream's proof, when the configuration requires one: a check of its
   * own and a monitor, pending until it looks or takes over from the gateway
   * this one replaces (`takeOver`).
   */
  public static of(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    clock: () => number,
    takesOver: boolean,
  ): ProofGate {
    if (!config.upstream.proofRequired || config.hostedTenant === null) return new ProofGate(null);
    const binding: ProofBinding = {
      tenant: config.hostedTenant,
      org: config.authority.tenantId,
      origin: new URL(config.upstream.url).origin,
    };
    const check = new UpstreamProofCheck(binding, {
      resolveTxt: dependencies.upstreamResolveTxt ?? ProofGate.systemTxt(),
      ...(dependencies.upstreamFetch === undefined
        ? {}
        : { transport: dependencies.upstreamFetch }),
      ...(dependencies.upstreamResolve === undefined
        ? {}
        : { resolve: dependencies.upstreamResolve }),
    });
    const monitor = new UpstreamProofMonitor({
      origin: binding.origin,
      check: () => check.check(),
      report: (event) => security.emit(event),
      clock,
      random: Math.random,
    });
    return new ProofGate({ binding, check, monitor, takesOver });
  }

  /** TXT through the system's resolver, bounded, so a check never waits on DNS for long. */
  private static systemTxt(): TxtResolver {
    const resolver = new Resolver({ timeout: 2_000, tries: 2 });
    return (name) => resolver.resolveTxt(name);
  }

  /** The first look, unless this gateway takes the proof over from another at the swap. */
  public start(): void {
    const { proof } = this;
    if (proof !== null && !proof.takesOver) proof.monitor.start();
  }

  /**
   * The proof as `from` left it, taken as it stands now, not as it stood when
   * this one was built: a look that ended while the registry was loading
   * counts, and is reported once, by `from`; the last look and the next stay
   * when they were. When `from` was bound to another tenant, organization or
   * origin, this one looks from the start.
   */
  public takeOver(from: ProofGate): void {
    const proof = this.proof;
    if (proof === null || !proof.takesOver) return;
    const kept = from.proof;
    if (kept !== null && sameBinding(kept.binding, proof.binding)) {
      proof.monitor.resume(kept.monitor.standing());
    } else {
      proof.monitor.start();
    }
  }

  /** No further look: the gateway that continues this one looks now. */
  public stop(): void {
    this.proof?.monitor.stop();
  }

  public close(): void {
    this.proof?.check.close();
  }

  /**
   * What the upstream's proof lets a tenant's request do now: forwarded,
   * forwarded and marked missing, or refused. Always forwarded when the
   * gateway requires no proof.
   */
  public admits(): ProofAdmission {
    return this.proof?.monitor.admits() ?? "FORWARD";
  }

  /** Whether the first look at the upstream's proof has ended, or there is none to take. */
  public get settled(): boolean {
    return this.proof?.monitor.settled ?? true;
  }

  /** Where the proof stands, for the status; null when none is required. */
  public snapshot(): ProofSnapshot | null {
    return this.proof?.monitor.snapshot() ?? null;
  }
}
