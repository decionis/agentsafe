import type { JsonObject } from "@decionis/agent-safe-pipeline";

/** One answer: the status and the JSON body, in the hosted route's shape. */
export interface AuthorityAnswer {
  readonly status: number;
  readonly body: JsonObject;
}

/** A decision, kept until its intent lapses, so a retried request gets the same answer. */
export interface DecisionRecord {
  readonly intentHash: string;
  readonly expiresAtMs: number;
  readonly answer: AuthorityAnswer;
}

/** What a grant was issued for: everything a claim is checked against. */
export interface GrantRecord {
  readonly jti: string;
  readonly intentId: string;
  readonly intentHash: string;
  readonly decisionId: string;
  readonly dossierId: string;
  readonly actorId: string;
  readonly action: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

/** The one claim a grant takes. The claim token is kept only as its digest. */
export interface GrantClaim {
  readonly tokenDigest: string;
  readonly correlationId: string;
  readonly leaseExpiresAtMs: number;
}

export interface StoredGrant extends GrantRecord {
  readonly claim: GrantClaim | null;
  readonly outcome: string | null;
}

/** An escalation held for a person on this side to answer with `agentsafe approve` or `deny`. */
export interface HoldRecord {
  readonly escalationId: string;
  readonly intentId: string;
  readonly intentHash: string;
  readonly decisionId: string;
  readonly dossierId: string;
  readonly policyVersion: string | null;
  readonly actorId: string;
  readonly action: string;
  readonly expiresAtMs: number;
}

/** How a hold was answered and, for an approval, the decision that carries its grant. */
export interface HoldAnswer {
  readonly decision: "APPROVE" | "DENY";
  readonly approver: string;
  readonly atMs: number;
  readonly granted: JsonObject | null;
}

export interface StoredHold extends HoldRecord {
  readonly answer: HoldAnswer | null;
}

/**
 * Where `agentsafe authority` keeps what must hold across requests and
 * replicas: decisions by intent, grants by the digest of their token, and
 * held escalations. Single use rests on the conditional writes: a grant is
 * claimed only while unclaimed and unexpired, finalized only by its claim's
 * token while its lease lasts, and a hold is answered only once. Every
 * replica that shares the store shares those guarantees.
 */
export interface AuthorityStore {
  readonly kind: "memory" | "postgres";
  /** Throws unless the store can be used. */
  ready(): Promise<void>;
  decision(key: string): Promise<DecisionRecord | null>;
  /** Keeps `record` unless one is already kept for `key`; returns the one that holds. */
  recordDecision(key: string, record: DecisionRecord): Promise<DecisionRecord>;
  /** Keeps a grant under the digest of its token. */
  issueGrant(tokenDigest: string, grant: GrantRecord): Promise<void>;
  grant(tokenDigest: string): Promise<StoredGrant | null>;
  /** Takes the grant's one claim: true only if it was unclaimed and unexpired at `nowMs`. */
  claimGrant(tokenDigest: string, claim: GrantClaim, nowMs: number): Promise<boolean>;
  /** Records the outcome: true only for this claim token, no outcome yet, and a live lease. */
  finalizeGrant(
    tokenDigest: string,
    claimTokenDigest: string,
    outcome: string,
    nowMs: number,
  ): Promise<boolean>;
  openHold(hold: HoldRecord): Promise<void>;
  hold(escalationId: string): Promise<StoredHold | null>;
  /** Answers the hold: true only if it was unanswered and unexpired at `nowMs`. */
  answerHold(escalationId: string, answer: HoldAnswer, nowMs: number): Promise<boolean>;
  /** Removes everything that lapsed more than `retainMs` before `nowMs`. */
  prune(nowMs: number, retainMs: number): Promise<void>;
  close(): Promise<void>;
}

/** Thrown when the memory store is full of live entries. */
export const AUTHORITY_STORE_FULL = "AUTHORITY_STORE_FULL";

/**
 * The store for one process: everything in its memory, gone when it stops.
 * Run one replica on it, or share a Postgres store between several.
 */
export class MemoryAuthorityStore implements AuthorityStore {
  public readonly kind = "memory";
  private readonly decisions = new Map<string, DecisionRecord>();
  private readonly grants = new Map<string, StoredGrant>();
  private readonly holds = new Map<string, StoredHold>();

  public constructor(private readonly maxEntries = 10_000) {}

  public async ready(): Promise<void> {
    // Nothing to reach.
  }

  public async decision(key: string): Promise<DecisionRecord | null> {
    return this.decisions.get(key) ?? null;
  }

  public async recordDecision(key: string, record: DecisionRecord): Promise<DecisionRecord> {
    const kept = this.decisions.get(key);
    if (kept !== undefined) return kept;
    this.room(this.decisions);
    this.decisions.set(key, record);
    return record;
  }

  public async issueGrant(tokenDigest: string, grant: GrantRecord): Promise<void> {
    this.room(this.grants);
    this.grants.set(tokenDigest, { ...grant, claim: null, outcome: null });
  }

  public async grant(tokenDigest: string): Promise<StoredGrant | null> {
    return this.grants.get(tokenDigest) ?? null;
  }

  public async claimGrant(tokenDigest: string, claim: GrantClaim, nowMs: number): Promise<boolean> {
    const grant = this.grants.get(tokenDigest);
    if (grant === undefined || grant.claim !== null || grant.expiresAtMs <= nowMs) return false;
    this.grants.set(tokenDigest, { ...grant, claim });
    return true;
  }

  public async finalizeGrant(
    tokenDigest: string,
    claimTokenDigest: string,
    outcome: string,
    nowMs: number,
  ): Promise<boolean> {
    const grant = this.grants.get(tokenDigest);
    if (
      grant?.claim?.tokenDigest !== claimTokenDigest ||
      grant.outcome !== null ||
      grant.claim.leaseExpiresAtMs <= nowMs
    ) {
      return false;
    }
    this.grants.set(tokenDigest, { ...grant, outcome });
    return true;
  }

  public async openHold(hold: HoldRecord): Promise<void> {
    this.room(this.holds);
    this.holds.set(hold.escalationId, { ...hold, answer: null });
  }

  public async hold(escalationId: string): Promise<StoredHold | null> {
    return this.holds.get(escalationId) ?? null;
  }

  public async answerHold(
    escalationId: string,
    answer: HoldAnswer,
    nowMs: number,
  ): Promise<boolean> {
    const hold = this.holds.get(escalationId);
    if (hold === undefined || hold.answer !== null || hold.expiresAtMs <= nowMs) return false;
    this.holds.set(escalationId, { ...hold, answer });
    return true;
  }

  public async prune(nowMs: number, retainMs: number): Promise<void> {
    const cutoff = nowMs - retainMs;
    for (const [key, record] of this.decisions) {
      if (record.expiresAtMs <= cutoff) this.decisions.delete(key);
    }
    for (const [key, grant] of this.grants) {
      if (Math.max(grant.expiresAtMs, grant.claim?.leaseExpiresAtMs ?? 0) <= cutoff) {
        this.grants.delete(key);
      }
    }
    for (const [key, hold] of this.holds) {
      if (hold.expiresAtMs <= cutoff) this.holds.delete(key);
    }
  }

  public async close(): Promise<void> {
    this.decisions.clear();
    this.grants.clear();
    this.holds.clear();
  }

  private room(map: Map<string, unknown>): void {
    if (map.size >= this.maxEntries) throw new Error(AUTHORITY_STORE_FULL);
  }
}
