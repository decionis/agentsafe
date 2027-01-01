import type { CapturedIntent, DecisionGate } from "@decionis/agent-safe-pipeline";
import {
  ATTEMPT_TTL_MS,
  FileAttemptStore,
  MemoryAttemptStore,
  type AttemptStore,
  type IndeterminateAttempt,
} from "./AttemptStore.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import type { GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import { idempotencyKeyOf, retryDigest, type InterceptedRequest } from "./InterceptedRequest.js";

/**
 * A governed request's place among its idempotency key's attempts: the
 * earlier INDETERMINATE attempt it retries, if any. Null when the request
 * has no key, or when the gateway links nothing (shadow).
 */
export interface RetryLink {
  readonly key: string;
  readonly digest: string;
  readonly retryOf: IndeterminateAttempt | null;
}

/** What each idempotency key remembers of an attempt whose outcome is unknown. */
export class RetryRecords {
  /** The INDETERMINATE attempts a retry with the same idempotency key is linked to: kept where the holds are. */
  private readonly attempts: AttemptStore;

  public constructor(
    private readonly config: GatewayConfig,
    private readonly callers: CapturedCaller,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    private readonly clock: () => number,
  ) {
    this.attempts =
      config.holds === null
        ? new MemoryAttemptStore(clock)
        : new FileAttemptStore(
            config.holds.dir,
            config.holds.keyFile,
            config.authority.tenantId,
            clock,
          );
  }

  /**
   * An idempotency key as attempts are kept under it: each upstream's keys
   * are its own, for a directory of attempts can be shared, and so are each
   * verified caller's.
   */
  private attemptKey(key: string, caller: string | null): string {
    const { url, system } = this.config.upstream;
    return JSON.stringify([url, system, caller, key]);
  }

  /**
   * Where an enforced request stands among its idempotency key's attempts:
   * null without a key, or in shadow, which forwards every request as it
   * came and so links none.
   */
  public retryLink(request: InterceptedRequest, caller: string | null): RetryLink | null {
    if (this.config.authority.mode !== "ENFORCEMENT") return null;
    const presented = idempotencyKeyOf(request);
    if (presented === null) return null;
    const key = this.attemptKey(presented, caller);
    return { key, digest: retryDigest(request), retryOf: this.attempts.find(key) ?? null };
  }

  /**
   * The same idempotency key with another request, while the key's last
   * attempt is INDETERMINATE: the key promised one operation, which may
   * already have happened, so this one is refused and never forwarded.
   */
  public keyReused(
    request: InterceptedRequest,
    action: string,
    earlier: IndeterminateAttempt,
  ): GatewayResponse {
    this.metrics.requests.inc({ kind: "idempotency_key_reused" });
    this.recorder.count("idempotency_key_reused");
    this.recorder.link({
      event: "IDEMPOTENCY_KEY_REUSED",
      method: request.method.toUpperCase(),
      path: request.path,
      action,
      retry_of_intent_id: earlier.intentId,
      retry_of_dossier_id: earlier.dossierId,
    });
    return GatewayAnswer.own(409, {
      state: "ERROR",
      verdict: null,
      reason_codes: ["IDEMPOTENCY_KEY_REUSED"],
      execution: "NOT_FORWARDED",
    });
  }

  /**
   * The reservation key of the INDETERMINATE attempt this request retries:
   * the same idempotency key and the same request, so the same payment.
   * Undefined when it retries none, or none that reserved.
   */
  public retriedReservation(
    request: InterceptedRequest,
    caller: string | null,
  ): string | undefined {
    const key = idempotencyKeyOf(request);
    if (key === null) return undefined;
    const earlier = this.attempts.find(this.attemptKey(key, caller));
    if (earlier === undefined || earlier.requestDigest !== retryDigest(request)) return undefined;
    return earlier.reservationKey;
  }

  /**
   * After an enforced execution, what its idempotency key remembers: an
   * INDETERMINATE attempt is recorded for a retry to be linked to; a
   * definite outcome (forwarded and answered, or answered with a refusal)
   * settles the key, so a later request is not linked to an attempt that
   * is no longer unknown. Anything that sent nothing leaves the record.
   */
  public settleAttempt(
    request: InterceptedRequest,
    captured: CapturedIntent,
    decision: DecisionGate,
    outcome: "INDETERMINATE" | "DEFINITE",
    reservationKey?: string,
  ): void {
    const presented = idempotencyKeyOf(request);
    if (presented === null) return;
    const key = this.attemptKey(presented, this.callers.callerOf(captured));
    const digest = retryDigest(request);
    if (outcome === "DEFINITE") {
      this.attempts.forget(key, digest);
      return;
    }
    const now = this.clock();
    this.attempts.record(key, {
      requestDigest: digest,
      intentId: captured.intent.intentId,
      decisionId: decision.decisionId,
      dossierId: decision.dossierId,
      ...(reservationKey === undefined ? {} : { reservationKey }),
      recordedAt: new Date(now).toISOString(),
      expiresAt: now + ATTEMPT_TTL_MS,
    });
  }

  public close(): void {
    this.attempts.close();
  }
}
