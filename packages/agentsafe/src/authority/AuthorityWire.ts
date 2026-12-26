import {
  AuthorityIntentBindingSchema,
  JsonValueSchema,
  RESERVED_CONTEXT_IDEMPOTENCY_KEY,
  type ExecutionIntent,
  type JsonObject,
} from "@decionis/agent-safe-pipeline";
import { z } from "zod";

/**
 * The subset of the Decionis execution-authority API that `agentsafe
 * authority` answers, as the hosted routes take it. The Decionis OpenAPI is
 * the contract; these schemas hold this process to the part of it the SDKs
 * call on the bound path: a grant, its claim, and its receipt.
 */

const sha256Digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const boundedId = z.string().min(1).max(200);
const executionToken = z.string().min(1).max(20_000);
const claimToken = z.string().regex(/^[\w-]{43,128}$/);

/**
 * The binding as the hosted route takes it. An SDK may leave the context
 * empty: the idempotency key AgentSafe's own capture puts there is the
 * runtime's, not the contract's, so it is read when present and never required.
 */
const WireBindingSchema = AuthorityIntentBindingSchema.extend({
  context: z.record(z.string(), JsonValueSchema),
}).strict();

/** A binding as the wire carries it. */
export type WireBinding = z.infer<typeof WireBindingSchema>;

/** `ExecutionAuthorityRequest`: the binding, its hash, the mode, and what this process does not take. */
export const GrantRequestSchema = WireBindingSchema.extend({
  intent_hash: sha256Digest,
  mode: z.enum(["SHADOW", "ENFORCEMENT"]),
  // A person's proof and producers' signals are verified by Decionis, and a
  // managed escalation is orchestrated by it; their shape is read only so the
  // answer can say which of them this process cannot take.
  evidence: z.record(z.string(), z.unknown()).optional(),
  escalation: z.record(z.string(), z.unknown()).optional(),
}).strict();

export type GrantRequest = z.infer<typeof GrantRequestSchema>;

/** `ExecutionTokenRequest`: the claim of one grant for the exact intent it was issued for. */
export const ClaimRequestSchema = z
  .object({
    execution_token: executionToken,
    intent_hash: sha256Digest,
    intent: z.record(z.string(), z.unknown()),
    evidence: z.record(z.string(), z.unknown()).optional(),
    consumed_by: boundedId.optional(),
    commit_correlation_id: boundedId.optional(),
  })
  .strict();

export type ClaimRequest = z.infer<typeof ClaimRequestSchema>;

/** `ExecutionFinalizeRequest`: what became of a claimed attempt. */
export const ReceiptRequestSchema = z
  .object({
    execution_token: executionToken,
    claim_token: claimToken,
    outcome: z.enum(["COMMITTED", "FAILED", "INDETERMINATE"]),
    commit_correlation_id: boundedId,
    downstream_evidence: z.record(z.string(), z.unknown()).optional(),
    effect_evidence: z.unknown().optional(),
    effect_receipt: z.string().min(1).max(20_000).optional(),
  })
  .strict();

export type ReceiptRequest = z.infer<typeof ReceiptRequestSchema>;

/** The binding a claim restates, checked as strictly as the grant request's. */
export function bindingOf(value: unknown): WireBinding | null {
  const parsed = WireBindingSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/**
 * The execution intent a binding states: the inverse of
 * `CanonicalIntentHasher.bindingOf`, so capturing it reproduces the very
 * bytes the caller hashed. The idempotency key rides in the hashed context
 * and comes back out of it; a context without one captures without one,
 * since an absent key is absent from the canonical text. Nothing is trimmed
 * or coerced.
 */
export function intentOfBinding(binding: WireBinding): ExecutionIntent {
  const context: JsonObject = {};
  for (const [key, value] of Object.entries(binding.context)) {
    if (key !== RESERVED_CONTEXT_IDEMPOTENCY_KEY) context[key] = value;
  }
  const { actor, downstream_target: target, policy_projection: projection } = binding;
  return {
    version: binding.protocol_version,
    intentId: binding.intent_id,
    tenantId: binding.tenant_id,
    capturedAt: binding.captured_at,
    expiresAt: binding.expires_at,
    actor: {
      id: actor.id,
      type: actor.type,
      ...(actor.runtime === undefined ? {} : { runtime: actor.runtime }),
      ...(actor.trust_level === undefined ? {} : { trustLevel: actor.trust_level }),
    },
    action: binding.action.type,
    target: binding.action.resource,
    parameters: binding.action.parameters,
    downstreamTarget: {
      system: target.system,
      operation: target.operation,
      ...(target.environment === undefined ? {} : { environment: target.environment }),
      ...(target.endpoint === undefined ? {} : { endpoint: target.endpoint }),
    },
    context,
    idempotencyKey: binding.context[RESERVED_CONTEXT_IDEMPOTENCY_KEY],
    ...(projection === undefined
      ? {}
      : {
          policyProjection: {
            decisionType: projection.decision_type,
            transactionType: projection.transaction_type,
            workflowKey: projection.workflow_key,
            channel: projection.channel,
          },
        }),
    ...(binding.expected_effect_digest === undefined
      ? {}
      : { expectedEffectDigest: binding.expected_effect_digest }),
  } as ExecutionIntent;
}
