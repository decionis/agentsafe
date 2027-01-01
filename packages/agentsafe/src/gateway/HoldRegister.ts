import { createHash, timingSafeEqual } from "node:crypto";
import type { CapturedIntent } from "@decionis/agent-safe-pipeline";
import type { EscalationHandoff } from "../service/EscalationResolver.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import { GATEWAY_RESPONSE_VERSION, type HoldRefusal } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import {
  FileHoldStore,
  MemoryHoldStore,
  type HeldEscalation,
  type HoldStore,
} from "./HoldStore.js";

/** The requests held for a person's decision, and who may ask after each. */
export class HoldRegister {
  /** In memory, or in a directory every replica shares. */
  private readonly store: HoldStore;

  public constructor(
    private readonly config: GatewayConfig,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
    clock: () => number,
  ) {
    this.store =
      config.holds === null
        ? new MemoryHoldStore(clock)
        : new FileHoldStore(
            config.holds.dir,
            config.holds.keyFile,
            config.authority.tenantId,
            clock,
          );
  }

  /** Keeps a hold under its intent id; false when there is no room for another. */
  public hold(intentId: string, entry: HeldEscalation): boolean {
    const held = this.store.put(intentId, entry);
    this.metrics.held.set(this.store.sweep());
    return held;
  }

  /** Takes the hold, so one caller and no other runs or refuses it; undefined when it is gone. */
  public claim(intentId: string): HeldEscalation | undefined {
    return this.store.claim(intentId);
  }

  /** Drops what has lapsed, and says how many are left. */
  public sweep(): number {
    return this.store.sweep();
  }

  /**
   * What a held escalation looks like from outside, to the caller holding its
   * resume token; otherwise why not. The intent id is a correlation id, written
   * to stdout and to evidence, so it is never enough on its own.
   */
  public escalation(
    intentId: string,
    resumeToken: string | null,
  ): Record<string, unknown> | HoldRefusal {
    const entry = this.heldFor(intentId, resumeToken);
    return typeof entry === "string" ? entry : this.holdBody(entry);
  }

  /**
   * The hold under an id, when it was made for this gateway's upstream. A
   * directory of holds can be shared, and what was approved for one upstream
   * is never run at another: it is answered as one that is not there.
   */
  public heldHere(intentId: string): HeldEscalation | undefined {
    const entry = this.store.get(intentId);
    const target = entry?.captured.intent.downstreamTarget;
    const { url, system } = this.config.upstream;
    return target?.endpoint === url && target.system === system ? entry : undefined;
  }

  /**
   * The hold under an id, for the caller presenting its token. A refusal is
   * linked to the evidence stream, because a wrong token for a live hold is
   * someone who read an intent id and is not its caller.
   */
  public heldFor(intentId: string, resumeToken: string | null): HeldEscalation | HoldRefusal {
    const entry = this.heldHere(intentId);
    if (entry === undefined) return "ESCALATION_NOT_HELD";
    if (
      resumeToken === null ||
      !timingSafeEqual(HoldRegister.resumeDigest(resumeToken), entry.resumeDigest)
    ) {
      this.recorder.link({
        event: "ESCALATION_RESUME_REFUSED",
        intent_id: intentId,
        reason_codes: ["RESUME_TOKEN_INVALID"],
      });
      return "RESUME_TOKEN_INVALID";
    }
    return entry;
  }

  /** The digest a hold keeps of its resume token; the token itself is never kept. */
  public static resumeDigest(resumeToken: string): Buffer {
    return createHash("sha256").update(resumeToken, "utf8").digest();
  }

  /**
   * How long a hold stands: until the intent expires, or until the session
   * that admitted the request does, whichever is first. The token is checked
   * when the call arrives and is not kept, so an approval cannot check it
   * again; ending the hold with it means an approval never runs a call whose
   * subject token, or session, has run out
   * (draft-jejelowo-oauth-delegated-grant-chains §7: an earlier admission
   * alone does not establish current authority).
   */
  public static holdUntil(
    captured: CapturedIntent,
    admittedUntil: number | null,
  ): { readonly at: number; readonly iso: string } {
    const intentUntil = Date.parse(captured.intent.expiresAt);
    return admittedUntil !== null && admittedUntil < intentUntil
      ? { at: admittedUntil, iso: new Date(admittedUntil).toISOString() }
      : { at: intentUntil, iso: captured.intent.expiresAt };
  }

  /** Ends a hold that was answered without running. */
  public release(intentId: string): void {
    this.store.delete(intentId);
    this.metrics.held.set(this.store.sweep());
  }

  private holdBody(entry: HeldEscalation): Record<string, unknown> {
    return {
      version: GATEWAY_RESPONSE_VERSION,
      state: "ESCALATE",
      verdict: "ESCALATE",
      execution: "HELD",
      intent_id: entry.captured.intent.intentId,
      intent_hash: entry.captured.intentHash,
      decision_id: entry.decision.decisionId,
      dossier_id: entry.decision.dossierId,
      reason_codes: entry.decision.reasonCodes,
      held_at: entry.heldAt,
      // The hold's own end, which can come before its intent's.
      expires_at: new Date(entry.expiresAt).toISOString(),
      resumable: entry.handoff !== null,
      escalation: entry.handoff === null ? null : this.handoffBody(entry.handoff),
    };
  }

  /** The handoff without the intent, which the gateway holds itself. */
  public handoffBody(handoff: EscalationHandoff): Record<string, unknown> {
    const { intent: _intent, ...rest } = handoff;
    void _intent;
    return rest;
  }

  public close(): void {
    this.store.close();
  }
}
