import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import {
  CanonicalIntentHasher,
  type CapturedIntent,
  type DecisionEvaluationMode,
  type DecisionGate,
  type EdgeDecisionRecord,
  type ExecutionIntent,
  type JsonObject,
  type JsonValue,
  type LocalFinalizationRecord,
} from "@decionis/agent-safe-pipeline";
import type { OwnPolicyAuthority } from "../edge/OwnPolicy.js";
import type {
  AuthorityAnswer,
  AuthorityStore,
  DecisionRecord,
  GrantRecord,
  StoredHold,
} from "./AuthorityStore.js";
import {
  ClaimRequestSchema,
  EvaluateDecisionRequestSchema,
  GrantRequestSchema,
  ReceiptRequestSchema,
  bindingOf,
  intentOfBinding,
  type GrantRequest,
  type WireBinding,
} from "./AuthorityWire.js";

export type { AuthorityAnswer } from "./AuthorityStore.js";

/** An answer to `agentsafe approve` or `deny`, with the headers the command reads. */
export interface LocalAnswer extends AuthorityAnswer {
  readonly headers: Readonly<Record<string, string>>;
}

export interface AuthorityServiceOptions {
  /** Your own policy: the kernel that decides, and the grants it issues (dropped: this service issues its own). */
  readonly own: Pick<OwnPolicyAuthority, "authority" | "grants">;
  /** The mode this process runs in; a request asks for its own, and the weaker of the two holds. */
  readonly mode: DecisionEvaluationMode;
  /** The organisation the bundle was signed for; every intent must name it. */
  readonly orgId: string;
  /** Where grants, decisions and holds are kept: this process's memory, or a database replicas share. */
  readonly store: AuthorityStore;
  /** A line on the evidence chain, beside the kernel's own decision lines. */
  readonly link: (fields: Readonly<Record<string, JsonValue>>) => void;
  readonly clock?: () => number;
}

/** How long a claim lease lasts, as the hosted authority grants it. */
export const CLAIM_LEASE_MS = 30_000;
/** How long an intent may live, captured to expiry, on this path. */
export const MAX_INTENT_LIFETIME_MS = 300_000;
/** How long the gate's decision answers a retried idempotency key. */
const EVALUATION_RETAIN_MS = 300_000;
/** How far ahead of this clock an intent may say it was captured. */
const CAPTURE_SKEW_MS = 5_000;
/** How long a finished entry is kept after its lease or expiry, for a late caller to be told why. */
const RETAIN_MS = 60_000;
/** How often lapsed entries are swept. */
const PRUNE_EVERY_MS = 30_000;

const ISSUER = "agentsafe";
const UNAVAILABLE = "EXECUTION_GRANTS_UNAVAILABLE";

function digest(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function newToken(): string {
  return randomBytes(32).toString("base64url");
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

/**
 * The Decionis execution-authority API, answered on your own signed policy:
 * a grant for one exact intent, its single claim and the receipt of what
 * became of it; a managed escalation held for `agentsafe approve`; and the
 * gate's plain decision. The policy kernel decides. This service issues the
 * grants and keeps them in its store, so a token names nothing a caller
 * could edit and is taken at most once, by whichever replica sees it first.
 * Nothing is sent to Decionis.
 */
export class AuthorityService {
  private readonly clock: () => number;
  private readonly hasher = new CanonicalIntentHasher();
  private readonly deciding = new Map<string, Promise<AuthorityAnswer>>();
  private readonly policyVersions = new Map<string, string>();
  private prunedAtMs = Number.NEGATIVE_INFINITY;

  public constructor(private readonly options: AuthorityServiceOptions) {
    this.clock = options.clock ?? Date.now;
  }

  /**
   * What the kernel recorded for a decision, read for the policy version the
   * answer names. The caller hands every record here as it chains it.
   */
  public observe(record: EdgeDecisionRecord | LocalFinalizationRecord): void {
    if (record.event !== "EDGE_DECISION") return;
    if (this.policyVersions.size >= 1_000) this.policyVersions.clear();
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
    // Hosted, a managed escalation may wait up to seven days; the policy
    // kernel decides no intent that lives past five minutes, so neither does this.
    const captured = this.capture(request, request.intent_hash);
    if (typeof captured === "string") return error(400, captured);

    return await this.available(async () => {
      const previous = await this.options.store.decision(request.intent_id);
      if (previous !== null) return this.replayed(request, previous, captured.intentHash);
      const pending = this.deciding.get(request.intent_id);
      if (pending !== undefined) {
        await pending;
        const settled = await this.options.store.decision(request.intent_id);
        return settled === null
          ? error(503, UNAVAILABLE)
          : this.replayed(request, settled, captured.intentHash);
      }
      const deciding = this.decide(request, captured);
      this.deciding.set(request.intent_id, deciding);
      try {
        return await deciding;
      } finally {
        this.deciding.delete(request.intent_id);
      }
    });
  }

  /** `POST /v1/authority/grants/{grantId}/claims`: take a grant, once, for the intent it was issued for. */
  public async claim(body: unknown, grantId: string | null): Promise<AuthorityAnswer> {
    const parsed = ClaimRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    const binding = bindingOf(request.intent);
    if (binding === null) return badRequest();
    if (binding.tenant_id !== this.options.orgId) return forbidden();
    return await this.available(async () => {
      const tokenDigest = digest(request.execution_token);
      const grant = await this.options.store.grant(tokenDigest);
      // Hosted, a token that is not a grant fails its verification with this code.
      if (grant === null) return notClaimed("invalid_token");
      if (grantId !== null && grantId !== grant.jti) return notClaimed("GRANT_ID_MISMATCH");
      const now = this.clock();
      if (grant.expiresAtMs <= now) return notClaimed("ERR_JWT_EXPIRED");
      if (
        grant.intentHash !== request.intent_hash ||
        grant.intentId !== binding.intent_id ||
        grant.actorId !== binding.actor.id ||
        grant.action !== binding.action.type
      ) {
        return notClaimed("GRANT_BINDING_MISMATCH");
      }
      const captured = this.capture(binding, request.intent_hash);
      if (typeof captured === "string") return notClaimed(captured);
      if (grant.claim !== null) return notClaimed("NONCE_REPLAY_DETECTED");

      const claimToken = newToken();
      const correlationId = request.commit_correlation_id ?? binding.intent_id;
      const leaseExpiresAtMs = Math.min(now + CLAIM_LEASE_MS, grant.expiresAtMs);
      const claimed = await this.options.store.claimGrant(
        tokenDigest,
        { tokenDigest: digest(claimToken), correlationId, leaseExpiresAtMs },
        now,
      );
      if (!claimed) return notClaimed("NONCE_REPLAY_DETECTED");
      this.options.link({
        event: "AUTHORITY_GRANT_CLAIMED",
        intent_id: binding.intent_id,
        intent_hash: captured.intentHash,
        decision_id: grant.decisionId,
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
            dossier_id: grant.dossierId,
            decision_id: grant.decisionId,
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
          claim_token: claimToken,
          claim_validated_at: iso(now),
          claim_lease_expires_at: iso(leaseExpiresAtMs),
          evidence: { nonce_claim_state: "CLAIMED", commit_correlation_id: correlationId },
          evidence_durably_queued: true,
          decision_chain_evidence_recorded: false,
        },
      };
    });
  }

  /** `POST /v1/authority/grants/{grantId}/receipts`: record what became of a claimed attempt. */
  public async receipt(body: unknown, grantId: string | null): Promise<AuthorityAnswer> {
    const parsed = ReceiptRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    return await this.available(async () => {
      const tokenDigest = digest(request.execution_token);
      const grant = await this.options.store.grant(tokenDigest);
      if (grant === null) return notFinalized("invalid_token");
      if (grantId !== null && grantId !== grant.jti) return notFinalized("GRANT_ID_MISMATCH");
      const claim = grant.claim;
      const claimDigest = digest(request.claim_token);
      if (claim === null || !sameText(claim.tokenDigest, claimDigest)) {
        return notFinalized("NONCE_REPLAY_DETECTED");
      }
      if (claim.correlationId !== request.commit_correlation_id) {
        return notFinalized("EXECUTION_CORRELATION_MISMATCH");
      }
      if (grant.outcome !== null) return notFinalized("NONCE_REPLAY_DETECTED");
      const now = this.clock();
      if (claim.leaseExpiresAtMs <= now) {
        return {
          status: 409,
          body: {
            finalized: false,
            outcome: "INDETERMINATE",
            reason_codes: ["CLAIM_LEASE_EXPIRED"],
          },
        };
      }
      // Observed effects are verified against keys Decionis holds; this
      // process has none, so it confirms nothing and records only the outcome.
      if (request.effect_evidence !== undefined || request.effect_receipt !== undefined) {
        return notFinalized("EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE");
      }
      // The chain is the outcome's only record: it is written first, and a
      // receipt it could not be written for is refused, to be sent again.
      try {
        this.options.link({
          event: "EDGE_EXECUTION_FINALIZED",
          intent_id: grant.intentId,
          intent_hash: grant.intentHash,
          decision_id: grant.decisionId,
          outcome: request.outcome,
        });
      } catch {
        return error(503, "EXECUTION_AUTHORITY_UNAVAILABLE");
      }
      const finalized = await this.options.store.finalizeGrant(
        tokenDigest,
        claimDigest,
        request.outcome,
        now,
      );
      if (!finalized) {
        // Another receipt for this claim was recorded first: the line above
        // is not this attempt's outcome, and the chain says so.
        this.options.link({
          event: "AUTHORITY_RECEIPT_REFUSED",
          intent_id: grant.intentId,
          intent_hash: grant.intentHash,
          decision_id: grant.decisionId,
          outcome: request.outcome,
          reason_codes: ["NONCE_REPLAY_DETECTED"],
        });
        return notFinalized("NONCE_REPLAY_DETECTED");
      }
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
    });
  }

  /** `GET /v1/authority/escalations/{id}`: a held escalation as it stands, with its grant once approved. */
  public async escalation(escalationId: string): Promise<AuthorityAnswer> {
    return await this.available(async () => {
      const hold = await this.options.store.hold(escalationId);
      if (hold === null) return error(404, "MANAGED_ESCALATION_NOT_FOUND");
      return { status: 200, body: this.view(hold) };
    });
  }

  /**
   * `agentsafe approve` or `deny` on a held escalation. An approval issues
   * the grant the waiting application then claims; nothing runs here. Either
   * answer is chained as a local approval naming who gave it: the operator's
   * word, not a verified person.
   */
  public async answer(
    escalationId: string,
    decision: "APPROVE" | "DENY",
    approver: string,
  ): Promise<LocalAnswer> {
    const refused = (status: number, code: string, intent?: StoredHold): LocalAnswer => ({
      status,
      headers: { "agentsafe-state": "ERROR", "agentsafe-execution": "NOT_FORWARDED" },
      body: {
        state: "ERROR",
        verdict: null,
        reason_codes: [code],
        execution: "NOT_FORWARDED",
        escalation_id: escalationId,
        ...(intent === undefined ? {} : { intent_id: intent.intentId }),
      },
    });
    try {
      const now = this.clock();
      const hold = await this.options.store.hold(escalationId);
      // A lapsed hold is no longer held, as on the gateway.
      if (hold === null || (hold.answer === null && hold.expiresAtMs <= now)) {
        return refused(404, "ESCALATION_NOT_HELD");
      }
      if (hold.answer !== null) return refused(409, "LOCAL_APPROVAL_ALREADY_DECIDED", hold);
      const at = iso(now);
      let granted: JsonObject | null = null;
      if (decision === "APPROVE") {
        const token = newToken();
        const jti = randomUUID();
        const decisionId = `local-approval:${digest(`${hold.intentHash}\n${at}\n${approver}`).slice(0, 40)}`;
        const expiresAtMs = hold.expiresAtMs;
        await this.options.store.issueGrant(digest(token), {
          jti,
          intentId: hold.intentId,
          intentHash: hold.intentHash,
          decisionId,
          dossierId: hold.dossierId,
          actorId: hold.actorId,
          action: hold.action,
          issuedAtMs: now,
          expiresAtMs,
        });
        granted = decisionBody({
          decisionId,
          verdict: "ALLOW",
          reasonCodes: ["LOCAL_APPROVAL_GRANTED"],
          intentHash: hold.intentHash,
          policyVersion: hold.policyVersion,
          enforced: true,
          token,
          jti,
          expiresAtMs,
          dossierId: hold.dossierId,
          approvalRequestId: hold.escalationId,
        });
      }
      const answered = await this.options.store.answerHold(
        escalationId,
        { decision, approver, atMs: now, granted },
        now,
      );
      if (!answered) return refused(409, "LOCAL_APPROVAL_ALREADY_DECIDED", hold);
      this.options.link({
        event: "LOCAL_APPROVAL",
        hold_id: escalationId,
        intent_id: hold.intentId,
        intent_hash: hold.intentHash,
        escalation_decision_id: hold.decisionId,
        decision: decision === "APPROVE" ? "APPROVED" : "DENIED",
        approver,
        approver_kind: "LOCAL_OPERATOR",
        verified: false,
        decided_at: at,
      });
      const state = decision === "APPROVE" ? "ALLOW" : "BLOCK";
      const execution = decision === "APPROVE" ? "GRANT_READY" : "NOT_FORWARDED";
      return {
        status: decision === "APPROVE" ? 200 : 403,
        headers: { "agentsafe-state": state, "agentsafe-execution": execution },
        body: {
          state,
          verdict: state,
          reason_codes: [
            decision === "APPROVE" ? "LOCAL_APPROVAL_GRANTED" : "LOCAL_APPROVAL_DENIED",
          ],
          execution,
          escalation_id: escalationId,
          intent_id: hold.intentId,
          intent_hash: hold.intentHash,
        },
      };
    } catch {
      return refused(503, "LOCAL_APPROVAL_UNAVAILABLE");
    }
  }

  /**
   * `POST /v1/protocol/evaluate-decision`: the gate's plain decision on your
   * own policy, as `@DecionisGate` and the SDKs' `enforce` ask it. A
   * decision only: no grant is issued, so nothing here is single use.
   */
  public async evaluate(body: unknown, idempotencyKey: string | null): Promise<AuthorityAnswer> {
    const parsed = EvaluateDecisionRequestSchema.safeParse(body);
    if (!parsed.success) return badRequest();
    const request = parsed.data;
    if (request.org_id !== this.options.orgId) return forbidden();
    const key = request.idempotency_key ?? idempotencyKey;
    const requestHash = digest(CanonicalIntentHasher.stringify(body as JsonValue));
    return await this.available(async () => {
      const stored = key === null ? null : await this.options.store.decision(`evaluate:${key}`);
      if (stored !== null) {
        return stored.intentHash === requestHash
          ? stored.answer
          : error(409, "AUTHORITY_IDEMPOTENCY_CONFLICT");
      }
      const now = this.clock();
      const intentId = randomUUID();
      const { actor, action = {}, ...rest } = request.context;
      const parameters: JsonObject = {};
      for (const [name, value] of Object.entries(action)) {
        if (name !== "type") parameters[name] = value;
      }
      const resource = action["resource"];
      const intent = {
        version: "agent-safe.intent/1",
        intentId,
        tenantId: request.org_id,
        capturedAt: iso(now),
        expiresAt: iso(now + 60_000),
        actor: { id: actor.id, type: actor.type ?? "agent" },
        action: request.decision_type,
        target:
          typeof resource === "string" && resource.length > 0 ? resource : request.decision_type,
        parameters,
        downstreamTarget: { system: request.channel ?? "sdk", operation: request.decision_type },
        context: { ...rest, actor, action } as JsonObject,
        idempotencyKey: key ?? intentId,
        policyProjection: {
          decisionType: request.decision_type,
          transactionType: request.transaction_type ?? null,
          workflowKey: request.workflow_key ?? null,
          channel: request.channel ?? null,
        },
      } as ExecutionIntent;
      let captured: CapturedIntent;
      try {
        captured = this.hasher.capture(intent);
      } catch (failure) {
        return error(400, failure instanceof Error ? failure.message : "INTENT_VALUE_INVALID");
      }
      const gate = await this.options.own.authority.evaluate(captured);
      const policyVersion = this.policyVersions.get(intentId) ?? null;
      this.policyVersions.delete(intentId);
      // The gate answers with a decision, never a grant.
      if (gate.authorization !== null) this.options.own.grants.take(gate.authorization.token);
      if (gate.failClosed && gate.verdictReached !== true) {
        return error(503, "EXECUTION_AUTHORITY_UNAVAILABLE");
      }
      const requested = request.mode ?? this.options.mode;
      const mode =
        requested === "ENFORCEMENT" && this.options.mode === "ENFORCEMENT"
          ? "ENFORCEMENT"
          : requested === "PARALLEL"
            ? "PARALLEL"
            : "SHADOW";
      const answer: AuthorityAnswer = {
        status: 200,
        body: {
          evaluation_id: gate.decisionId,
          outcome:
            gate.verdict === "ALLOW" ? "APPROVE" : gate.verdict === "BLOCK" ? "REJECT" : "ESCALATE",
          mode,
          reason_codes: [...gate.reasonCodes],
          action_hash: captured.intentHash,
          ...(policyVersion === null ? {} : { policy_version: policyVersion }),
        },
      };
      if (key === null) return answer;
      const kept = await this.options.store.recordDecision(`evaluate:${key}`, {
        intentHash: requestHash,
        expiresAtMs: now + EVALUATION_RETAIN_MS,
        answer,
      });
      return kept.intentHash === requestHash
        ? kept.answer
        : error(409, "AUTHORITY_IDEMPOTENCY_CONFLICT");
    });
  }

  private async decide(request: GrantRequest, captured: CapturedIntent): Promise<AuthorityAnswer> {
    const now = this.clock();
    await this.prune(now);
    const gate = await this.options.own.authority.evaluate(captured);
    const policyVersion = this.policyVersions.get(request.intent_id) ?? null;
    this.policyVersions.delete(request.intent_id);
    // This service issues its own grants, kept where every replica can claim them.
    if (gate.authorization !== null) this.options.own.grants.take(gate.authorization.token);
    // No verdict was reached: the policy could not be asked, so nothing is decided.
    if (gate.failClosed && gate.verdictReached !== true) {
      return error(503, "EXECUTION_AUTHORITY_UNAVAILABLE");
    }
    const enforced = request.mode === "ENFORCEMENT" && this.options.mode === "ENFORCEMENT";
    if (gate.verdict === "ESCALATE" && request.escalation !== undefined) {
      // A shadow decision asks nobody: holds are for an authority that enforces.
      if (!enforced) return error(503, "MANAGED_ESCALATION_UNAVAILABLE");
      return await this.hold(request, captured, gate, policyVersion);
    }
    let token: string | null = null;
    let jti: string | null = null;
    let expiresAtMs: number | null = null;
    if (enforced && gate.authorization !== null) {
      token = newToken();
      jti = randomUUID();
      expiresAtMs = Date.parse(gate.authorization.expiresAt);
      const grant: GrantRecord = {
        jti,
        intentId: request.intent_id,
        intentHash: captured.intentHash,
        decisionId: gate.decisionId,
        dossierId: gate.dossierId ?? gate.decisionId,
        actorId: request.actor.id,
        action: request.action.type,
        issuedAtMs: now,
        expiresAtMs,
      };
      // Kept before the decision that names it: a replica that loses the race leaves only an unreachable grant.
      await this.options.store.issueGrant(digest(token), grant);
    }
    const body = decisionBody({
      decisionId: gate.decisionId,
      verdict: gate.verdict,
      reasonCodes: gate.reasonCodes,
      intentHash: captured.intentHash,
      policyVersion,
      enforced,
      token,
      jti,
      expiresAtMs,
      dossierId: gate.dossierId ?? gate.decisionId,
      approvalRequestId: gate.verdict === "ESCALATE" ? gate.decisionId : null,
    });
    const record: DecisionRecord = {
      intentHash: captured.intentHash,
      expiresAtMs: Date.parse(request.expires_at),
      answer: { status: 200, body },
    };
    const kept = await this.options.store.recordDecision(request.intent_id, record);
    return this.replayed(request, kept, captured.intentHash);
  }

  /** Holds an enforced ESCALATE for a person here to answer, and answers with its locator. */
  private async hold(
    request: GrantRequest,
    captured: CapturedIntent,
    gate: DecisionGate,
    policyVersion: string | null,
  ): Promise<AuthorityAnswer> {
    const escalationId = randomUUID();
    const expiresAtMs = Date.parse(request.expires_at);
    await this.options.store.openHold({
      escalationId,
      intentId: request.intent_id,
      intentHash: captured.intentHash,
      decisionId: gate.decisionId,
      dossierId: gate.dossierId ?? gate.decisionId,
      policyVersion,
      actorId: request.actor.id,
      action: request.action.type,
      expiresAtMs,
    });
    const body: JsonObject = {
      ...decisionBody({
        decisionId: gate.decisionId,
        verdict: "ESCALATE",
        reasonCodes: gate.reasonCodes,
        intentHash: captured.intentHash,
        policyVersion,
        enforced: true,
        token: null,
        jti: null,
        expiresAtMs: null,
        dossierId: gate.dossierId ?? gate.decisionId,
        approvalRequestId: escalationId,
      }),
      managed_escalation: {
        outcome: "ESCALATE_PENDING",
        escalation_id: escalationId,
        intent_id: request.intent_id,
        status: "AWAITING_APPROVER",
        expires_at: request.expires_at,
        reason_codes: ["LOCAL_APPROVAL_PENDING"],
      },
    };
    const record: DecisionRecord = {
      intentHash: captured.intentHash,
      expiresAtMs,
      answer: { status: 200, body },
    };
    const kept = await this.options.store.recordDecision(request.intent_id, record);
    if (kept === record) {
      const { approver, verification_requirements: verification } = request.escalation ?? {};
      this.options.link({
        event: "AUTHORITY_ESCALATION_HELD",
        escalation_id: escalationId,
        intent_id: request.intent_id,
        intent_hash: captured.intentHash,
        decision_id: gate.decisionId,
        expires_at: request.expires_at,
        // What the caller asked of the approver; a local approval verifies none of it.
        ...(approver?.principal_id === undefined
          ? {}
          : { requested_approver: approver.principal_id }),
        ...(approver?.role_id === undefined ? {} : { requested_role: approver.role_id }),
        ...(verification === undefined
          ? {}
          : { requested_verification: verification as JsonObject }),
      });
    }
    return this.replayed(request, kept, captured.intentHash);
  }

  /** A held escalation in the hosted view's shape. */
  private view(hold: StoredHold): JsonObject {
    const base = {
      escalation_id: hold.escalationId,
      intent_id: hold.intentId,
      action_hash: hold.intentHash,
      expires_at: iso(hold.expiresAtMs),
      approval_tier: null,
      approval_chain: null,
    };
    if (hold.answer?.decision === "APPROVE") {
      return {
        ...base,
        status: "GRANT_READY",
        outcome: "ALLOW",
        reason_codes: ["LOCAL_APPROVAL_GRANTED"],
        decision: hold.answer.granted,
      };
    }
    if (hold.answer?.decision === "DENY") {
      return {
        ...base,
        status: "REJECTED",
        outcome: "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_DENIED"],
        decision: null,
      };
    }
    if (hold.expiresAtMs <= this.clock()) {
      return {
        ...base,
        status: "EXPIRED",
        outcome: "BLOCK",
        reason_codes: ["INTENT_EXPIRED"],
        decision: null,
      };
    }
    return {
      ...base,
      status: "AWAITING_APPROVER",
      outcome: "ESCALATE_PENDING",
      reason_codes: ["LOCAL_APPROVAL_PENDING"],
      decision: null,
    };
  }

  /** The kept answer for an intent, if the request states the same intent; otherwise the conflict. */
  private replayed(
    request: GrantRequest,
    kept: DecisionRecord,
    intentHash: string,
  ): AuthorityAnswer {
    return kept.intentHash === intentHash
      ? kept.answer
      : errorDecision(request, 409, "AUTHORITY_IDEMPOTENCY_CONFLICT");
  }

  /** A store that cannot be reached, or is full, is an authority that cannot answer. */
  private async available(work: () => Promise<AuthorityAnswer>): Promise<AuthorityAnswer> {
    try {
      return await work();
    } catch {
      return error(503, UNAVAILABLE);
    }
  }

  private async prune(now: number): Promise<void> {
    if (now - this.prunedAtMs < PRUNE_EVERY_MS) return;
    this.prunedAtMs = now;
    await this.options.store.prune(now, RETAIN_MS);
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
}

interface DecisionFields {
  readonly decisionId: string;
  readonly verdict: string;
  readonly reasonCodes: readonly string[];
  readonly intentHash: string;
  readonly policyVersion: string | null;
  readonly enforced: boolean;
  readonly token: string | null;
  readonly jti: string | null;
  readonly expiresAtMs: number | null;
  readonly dossierId: string;
  readonly approvalRequestId: string | null;
}

/** A decision in the hosted `ExecutionAuthorityDecision` shape. */
function decisionBody(fields: DecisionFields): JsonObject {
  const granted = fields.token !== null;
  return {
    decision_id: fields.decisionId,
    chain_id: null,
    status: fields.verdict,
    should_execute: granted,
    reason_codes: [...fields.reasonCodes],
    action_hash: fields.intentHash,
    ...(fields.policyVersion === null ? {} : { policy_version: fields.policyVersion }),
    mode: fields.enforced ? "ENFORCEMENT" : "SHADOW",
    authority_classification: fields.enforced ? "AUTHORITATIVE" : "OBSERVATIONAL",
    execution_eligible: granted,
    execution_binding_digest: null,
    execution_token: fields.token,
    execution_token_jti: fields.jti,
    execution_token_key_id: null,
    execution_token_expires_at: fields.expiresAtMs === null ? null : iso(fields.expiresAtMs),
    dossier_id: fields.dossierId,
    dossier_url: null,
    approval_request_id: fields.approvalRequestId,
    ledger_entry_id: null,
  };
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
