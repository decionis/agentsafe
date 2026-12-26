import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import {
  CanonicalIntentHasher,
  type CapturedIntent,
  type DecisionEvaluationMode,
  type DecisionGate,
  type EdgeDecisionRecord,
  type JsonObject,
  type JsonValue,
  type LocalFinalizationRecord,
  type VerifiedAuthorization,
} from "@decionis/agent-safe-pipeline";
import type { OwnPolicyAuthority } from "../edge/OwnPolicy.js";
import {
  ClaimRequestSchema,
  GrantRequestSchema,
  ReceiptRequestSchema,
  bindingOf,
  intentOfBinding,
  type GrantRequest,
  type WireBinding,
} from "./AuthorityWire.js";

/** One answer: the status and the JSON body, in the hosted route's shape. */
export interface AuthorityAnswer {
  readonly status: number;
  readonly body: JsonObject;
}

export interface AuthorityServiceOptions {
  /** Your own policy: the kernel that decides, the grants it issues, the verifier that consumes them. */
  readonly own: Pick<OwnPolicyAuthority, "authority" | "verifier" | "grants">;
  /** The mode this process runs in; a request asks for its own, and the weaker of the two holds. */
  readonly mode: DecisionEvaluationMode;
  /** The organisation the bundle was signed for; every intent must name it. */
  readonly orgId: string;
  /** A line on the evidence chain: a grant claimed, beside the kernel's own decision and outcome lines. */
  readonly link: (fields: Readonly<Record<string, JsonValue>>) => void;
  readonly clock?: () => number;
  /** How many grants and decisions this process holds at once. */
  readonly maxEntries?: number;
}

/** How long a claim lease lasts, as the hosted authority grants it. */
export const CLAIM_LEASE_MS = 30_000;
/** How long an intent may live, captured to expiry, on this path. */
export const MAX_INTENT_LIFETIME_MS = 300_000;
/** How far ahead of this clock an intent may say it was captured. */
const CAPTURE_SKEW_MS = 5_000;
/** How long a finished grant is kept after its lease or expiry, for a late receipt to be told why. */
const RETAIN_MS = 60_000;

const ISSUER = "agentsafe";

interface Claim {
  readonly token: string;
  readonly correlationId: string;
  readonly leaseExpiresAtMs: number;
  readonly authorization: VerifiedAuthorization;
}

interface IssuedGrant {
  readonly jti: string;
  readonly captured: CapturedIntent;
  readonly gate: DecisionGate;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  claim: Claim | null;
  finalized: string | null;
}

interface Decided {
  readonly intentHash: string;
  readonly expiresAtMs: number;
  readonly answer: AuthorityAnswer;
}

/**
 * The bound path of the Decionis execution-authority API, answered on your
 * own signed policy: a grant for one exact intent, its single claim, and the
 * receipt of what became of it. The policy kernel decides; this process holds
 * the grant, so a token names nothing a caller could edit, and it is taken at
 * most once. Nothing is sent to Decionis.
 */
export class AuthorityService {
  private readonly clock: () => number;
  private readonly maxEntries: number;
  private readonly hasher = new CanonicalIntentHasher();
  private readonly issued = new Map<string, IssuedGrant>();
  private readonly decided = new Map<string, Decided>();
  private readonly deciding = new Map<string, Promise<AuthorityAnswer>>();
  private readonly policyVersions = new Map<string, string>();

  public constructor(private readonly options: AuthorityServiceOptions) {
    this.clock = options.clock ?? Date.now;
    this.maxEntries = options.maxEntries ?? 10_000;
  }

  /**
   * What the kernel recorded for a decision, read for the policy version the
   * answer names. The caller hands every record here as it chains it.
   */
  public observe(record: EdgeDecisionRecord | LocalFinalizationRecord): void {
    if (record.event !== "EDGE_DECISION") return;
    if (this.policyVersions.size >= this.maxEntries) this.policyVersions.clear();
    this.policyVersions.set(record.intent_id, record.policy_version);
  }

  /** `POST /v1/authority/grants`: decide one intent and, on an enforced ALLOW, issue its grant. */
  public async grant(body: unknown, idempotencyKey: string | null): Promise<AuthorityAnswer> {
    const parsed = GrantRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    if (request.tenant_id !== this.options.orgId) return forbidden();
    // A person's proof or a producer's signal is verified against keys
    // Decionis holds; this process holds none, so it cannot accept them.
    if (request.evidence !== undefined)
      return errorDecision(request, 503, "AUTHORITY_EVIDENCE_INVALID");
    if (idempotencyKey !== null && idempotencyKey !== request.intent_id) {
      return error(400, "AUTHORITY_IDEMPOTENCY_KEY_MISMATCH");
    }
    const captured = this.capture(request, request.intent_hash);
    if (typeof captured === "string") return error(400, captured);

    const previous = this.decided.get(request.intent_id);
    if (previous !== undefined) {
      return previous.intentHash === captured.intentHash
        ? previous.answer
        : errorDecision(request, 409, "AUTHORITY_IDEMPOTENCY_CONFLICT");
    }
    const pending = this.deciding.get(request.intent_id);
    if (pending !== undefined) {
      const answer = await pending;
      return this.decided.get(request.intent_id)?.intentHash === captured.intentHash
        ? answer
        : errorDecision(request, 409, "AUTHORITY_IDEMPOTENCY_CONFLICT");
    }
    const deciding = this.decide(request, captured);
    this.deciding.set(request.intent_id, deciding);
    try {
      return await deciding;
    } finally {
      this.deciding.delete(request.intent_id);
    }
  }

  /** `POST /v1/authority/grants/{grantId}/claims`: take a grant, once, for the intent it was issued for. */
  public async claim(body: unknown, grantId: string | null): Promise<AuthorityAnswer> {
    const parsed = ClaimRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    const binding = bindingOf(request.intent);
    if (binding === null) return badRequest();
    if (binding.tenant_id !== this.options.orgId) return forbidden();
    const grant = this.issued.get(request.execution_token);
    // Hosted, a token that is not a grant fails its verification with this code.
    if (grant === undefined) return notClaimed("invalid_token");
    if (grantId !== null && grantId !== grant.jti) return notClaimed("GRANT_ID_MISMATCH");
    const now = this.clock();
    if (grant.expiresAtMs <= now) return notClaimed("ERR_JWT_EXPIRED");
    if (
      grant.captured.intentHash !== request.intent_hash ||
      grant.captured.intent.intentId !== binding.intent_id ||
      grant.captured.intent.actor.id !== binding.actor.id ||
      grant.captured.intent.action !== binding.action.type
    ) {
      return notClaimed("GRANT_BINDING_MISMATCH");
    }
    const captured = this.capture(binding, request.intent_hash);
    if (typeof captured === "string") return notClaimed(captured);
    if (grant.claim !== null) return notClaimed("NONCE_REPLAY_DETECTED");
    const authorization = await this.options.own.verifier.verifyAndConsume(captured, grant.gate);
    if (authorization === null) return notClaimed("NONCE_REPLAY_DETECTED");

    const correlationId = request.commit_correlation_id ?? binding.intent_id;
    const claim: Claim = {
      token: randomBytes(32).toString("base64url"),
      correlationId,
      leaseExpiresAtMs: Math.min(now + CLAIM_LEASE_MS, grant.expiresAtMs),
      authorization,
    };
    grant.claim = claim;
    this.options.link({
      event: "AUTHORITY_GRANT_CLAIMED",
      intent_id: binding.intent_id,
      intent_hash: captured.intentHash,
      decision_id: grant.gate.decisionId,
      grant_id: grant.jti,
      ...(request.consumed_by === undefined ? {} : { consumed_by: request.consumed_by }),
    });
    const seconds = (ms: number): number => Math.floor(ms / 1_000);
    return {
      status: 200,
      body: {
        valid: true,
        should_execute: true,
        would_block: false,
        verdict: "APPROVE",
        reason_codes: ["EXECUTION_BINDING_VALID"],
        claims: {
          iss: ISSUER,
          sub: binding.actor.id,
          aud: `${binding.downstream_target.system}:${binding.downstream_target.operation}`,
          org_id: binding.tenant_id,
          dossier_id: grant.gate.dossierId,
          decision_id: grant.gate.decisionId,
          action: binding.action.type,
          decision: "allow",
          scope: "execute",
          binding: {
            intent_hash: captured.intentHash,
            execution_correlation_id: correlationId,
            ...(binding.expected_effect_digest === undefined
              ? {}
              : { expected_effect_digest: binding.expected_effect_digest }),
          },
          jti: grant.jti,
          iat: seconds(grant.issuedAtMs),
          nbf: seconds(grant.issuedAtMs),
          exp: seconds(grant.expiresAtMs),
        },
        claim_token: claim.token,
        claim_validated_at: new Date(now).toISOString(),
        claim_lease_expires_at: new Date(claim.leaseExpiresAtMs).toISOString(),
        evidence: { nonce_claim_state: "CLAIMED", commit_correlation_id: correlationId },
        evidence_durably_queued: true,
        decision_chain_evidence_recorded: false,
      },
    };
  }

  /** `POST /v1/authority/grants/{grantId}/receipts`: record what became of a claimed attempt. */
  public async receipt(body: unknown, grantId: string | null): Promise<AuthorityAnswer> {
    const parsed = ReceiptRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    const grant = this.issued.get(request.execution_token);
    if (grant === undefined) return notFinalized("invalid_token");
    if (grantId !== null && grantId !== grant.jti) return notFinalized("GRANT_ID_MISMATCH");
    const claim = grant.claim;
    if (claim === null || !sameText(claim.token, request.claim_token)) {
      return notFinalized("NONCE_REPLAY_DETECTED");
    }
    if (claim.correlationId !== request.commit_correlation_id) {
      return notFinalized("EXECUTION_CORRELATION_MISMATCH");
    }
    if (grant.finalized !== null) return notFinalized("NONCE_REPLAY_DETECTED");
    if (claim.leaseExpiresAtMs <= this.clock()) {
      return {
        status: 409,
        body: { finalized: false, outcome: "INDETERMINATE", reason_codes: ["CLAIM_LEASE_EXPIRED"] },
      };
    }
    // Observed effects are verified against keys Decionis holds; this
    // process has none, so it confirms nothing and records only the outcome.
    if (request.effect_evidence !== undefined || request.effect_receipt !== undefined) {
      return notFinalized("EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE");
    }
    const recorded = await this.options.own.verifier.finalize({
      captured: grant.captured,
      decision: grant.gate,
      authorization: claim.authorization,
      outcome: request.outcome,
    });
    if (recorded !== "RECORDED") return error(503, "EXECUTION_AUTHORITY_UNAVAILABLE");
    grant.finalized = request.outcome;
    return {
      status: 200,
      body: {
        finalized: true,
        outcome: request.outcome,
        evidence_durably_queued: true,
        decision_chain_evidence_recorded: false,
        evidence_recorded: true,
        effect_evidence_recorded: false,
        effect_confirmation: "UNCONFIRMED",
        reason_codes: [],
      },
    };
  }

  private async decide(request: GrantRequest, captured: CapturedIntent): Promise<AuthorityAnswer> {
    const now = this.clock();
    this.prune(now);
    if (this.issued.size >= this.maxEntries || this.decided.size >= this.maxEntries) {
      return error(503, "EXECUTION_GRANTS_UNAVAILABLE");
    }
    const gate = await this.options.own.authority.evaluate(captured);
    const policyVersion = this.policyVersions.get(request.intent_id) ?? null;
    this.policyVersions.delete(request.intent_id);
    // No verdict was reached: the policy could not be asked, so nothing is decided.
    if (gate.failClosed && gate.verdictReached !== true) {
      return error(503, "EXECUTION_AUTHORITY_UNAVAILABLE");
    }
    const enforced = request.mode === "ENFORCEMENT" && this.options.mode === "ENFORCEMENT";
    let authorization = gate.authorization;
    if (authorization !== null && !enforced) {
      // A shadow request is never authority: the grant the kernel issued is dropped unused.
      this.options.own.grants.take(authorization.token);
      authorization = null;
    }
    if (gate.verdict === "ESCALATE" && request.escalation !== undefined) {
      // A managed escalation is held by Decionis; on your own policy, use agentsafe approve.
      return error(503, "MANAGED_ESCALATION_UNAVAILABLE");
    }
    const jti = authorization === null ? null : randomUUID();
    const decision: JsonObject = {
      decision_id: gate.decisionId,
      chain_id: null,
      status: gate.verdict,
      should_execute: authorization !== null,
      reason_codes: [...gate.reasonCodes],
      action_hash: captured.intentHash,
      ...(policyVersion === null ? {} : { policy_version: policyVersion }),
      mode: enforced ? "ENFORCEMENT" : "SHADOW",
      authority_classification: enforced ? "AUTHORITATIVE" : "OBSERVATIONAL",
      execution_eligible: authorization !== null,
      execution_binding_digest: null,
      execution_token: authorization?.token ?? null,
      execution_token_jti: jti,
      execution_token_key_id: null,
      execution_token_expires_at: authorization?.expiresAt ?? null,
      dossier_id: gate.dossierId,
      dossier_url: null,
      approval_request_id: gate.verdict === "ESCALATE" ? gate.decisionId : null,
      ledger_entry_id: null,
    };
    if (authorization !== null && jti !== null) {
      this.issued.set(authorization.token, {
        jti,
        captured,
        gate,
        issuedAtMs: now,
        expiresAtMs: Date.parse(authorization.expiresAt),
        claim: null,
        finalized: null,
      });
    }
    const answer: AuthorityAnswer = { status: 200, body: decision };
    this.decided.set(request.intent_id, {
      intentHash: captured.intentHash,
      expiresAtMs: Date.parse(request.expires_at),
      answer,
    });
    return answer;
  }

  /**
   * The intent the binding states, captured as the caller captured it, and
   * held to the contract's time rules; or the code that refuses it.
   */
  private capture(binding: WireBinding, intentHash: string): CapturedIntent | string {
    let captured: CapturedIntent;
    try {
      captured = this.hasher.capture(intentOfBinding(binding));
    } catch (failure) {
      return failure instanceof Error && /^INTENT_[A-Z_]+$/.test(failure.message)
        ? failure.message
        : "INTENT_VALUE_INVALID";
    }
    if (captured.intentHash !== intentHash) return "INTENT_HASH_MISMATCH";
    const capturedAt = Date.parse(binding.captured_at);
    const expiresAt = Date.parse(binding.expires_at);
    const now = this.clock();
    if (capturedAt > now + CAPTURE_SKEW_MS) return "INTENT_CAPTURED_IN_FUTURE";
    if (expiresAt <= now) return "INTENT_EXPIRED";
    if (expiresAt <= capturedAt) return "INTENT_TIME_ORDER_INVALID";
    if (expiresAt - capturedAt > MAX_INTENT_LIFETIME_MS) return "INTENT_LIFETIME_TOO_LONG";
    return captured;
  }

  /** Drops what no caller can use any more: lapsed decisions, and grants past their lease or expiry. */
  private prune(now: number): void {
    for (const [intentId, decided] of this.decided) {
      if (decided.expiresAtMs + RETAIN_MS <= now) this.decided.delete(intentId);
    }
    for (const [token, grant] of this.issued) {
      const end = Math.max(grant.expiresAtMs, grant.claim?.leaseExpiresAtMs ?? 0);
      if (end + RETAIN_MS <= now) this.issued.delete(token);
    }
  }
}

function error(status: number, code: string): AuthorityAnswer {
  return { status, body: { error: code } };
}

function notClaimed(reasonCode: string): AuthorityAnswer {
  return { status: 409, body: { valid: false, reason_codes: [reasonCode], claims: null } };
}

function notFinalized(reasonCode: string): AuthorityAnswer {
  return { status: 409, body: { finalized: false, reason_codes: [reasonCode] } };
}

function badRequest(): AuthorityAnswer {
  return { status: 400, body: { error: "BAD_REQUEST", message: "Invalid request body" } };
}

function forbidden(): AuthorityAnswer {
  return {
    status: 403,
    body: { error: "FORBIDDEN", message: "API key is not authorized for this organization" },
  };
}

/** A decision that could not be made, in the decision's own shape, as the hosted route answers one. */
function errorDecision(request: GrantRequest, status: number, reasonCode: string): AuthorityAnswer {
  return {
    status,
    body: {
      decision_id: `error:${request.intent_id}`,
      chain_id: null,
      status: "ERROR",
      should_execute: false,
      authority_classification: request.mode === "ENFORCEMENT" ? "AUTHORITATIVE" : "OBSERVATIONAL",
      execution_eligible: false,
      execution_binding_digest: null,
      reason_codes: [reasonCode],
      action_hash: request.intent_hash,
      mode: request.mode,
      execution_token: null,
      execution_token_jti: null,
      execution_token_key_id: null,
      execution_token_expires_at: null,
      dossier_id: null,
      dossier_url: null,
      approval_request_id: null,
      ledger_entry_id: null,
    },
  };
}

function sameText(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}
