import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CanonicalIntentHasher,
  type ExecutionIntent,
  type JsonObject,
  type JsonValue,
} from "@decionis/agent-safe-pipeline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  AuthorityService,
  CLAIM_LEASE_MS,
  type AuthorityAnswer,
} from "../../src/authority/AuthorityService.js";
import { MemoryAuthorityStore, type AuthorityStore } from "../../src/authority/AuthorityStore.js";
import { startOwnPolicy, type OwnPolicyAuthority } from "../../src/edge/OwnPolicy.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";

/**
 * The bound path of the execution-authority API on your own policy: what an
 * SDK asks, and what it is answered, as the hosted routes answer it. The
 * real policy kernel decides on the starter policy: an amount over 10,000
 * waits for a person, one over 100,000 is refused, the rest is allowed.
 */
const OTHER_TENANT = "00000000-0000-4000-8000-000000000001";

let directory = "";
let bundleFile = "";
let jwksFile = "";

beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), "agentsafe-authority-"));
  const operator = policySigningKey(newPolicyKeyPem());
  jwksFile = join(directory, "policy.jwks.json");
  writeFileSync(jwksFile, JSON.stringify(policyJwks(operator)));
  bundleFile = join(directory, "policy.jws");
  writeFileSync(
    bundleFile,
    signPolicy({
      policy: readPolicyFile(starterPolicy()),
      key: operator,
      orgId: LOCAL_TENANT_ID,
      issuedAt: Date.now() / 1_000 - 60,
      days: 1,
    }).token,
  );
});
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

interface Harness {
  readonly service: AuthorityService;
  readonly own: OwnPolicyAuthority;
  readonly lines: Record<string, JsonValue>[];
  readonly clock: { now: number };
  readonly store: AuthorityStore;
  failRecords: boolean;
}

async function harness(
  options: { mode?: "SHADOW" | "ENFORCEMENT"; maxEntries?: number; store?: AuthorityStore } = {},
): Promise<Harness> {
  const lines: Record<string, JsonValue>[] = [];
  const clock = { now: Date.now() };
  let service: AuthorityService | null = null;
  const state = { failRecords: false };
  const own = await startOwnPolicy({
    bundleFile,
    jwksFile,
    mode: options.mode ?? "ENFORCEMENT",
    orgId: LOCAL_TENANT_ID,
    clock: () => clock.now,
    record: (record) => {
      lines.push(JSON.parse(JSON.stringify(record)) as Record<string, JsonValue>);
      service?.observe(record);
    },
  });
  const store = options.store ?? new MemoryAuthorityStore(options.maxEntries);
  service = new AuthorityService({
    own,
    mode: options.mode ?? "ENFORCEMENT",
    orgId: LOCAL_TENANT_ID,
    store,
    clock: () => clock.now,
    link: (fields) => {
      if (state.failRecords && fields["event"] === "EDGE_EXECUTION_FINALIZED") {
        throw new Error("synthetic disk full");
      }
      lines.push({ ...fields });
    },
  });
  return Object.assign(state, { service, own, lines, clock, store });
}

let sequence = 0;

/** An intent as an SDK binds it: captured now, for five minutes, with its hash. */
function request(
  clock: { now: number },
  parameters: JsonObject,
  overrides: { mode?: string; capturedAt?: number; expiresAt?: number; tenant?: string } = {},
): Record<string, JsonValue> {
  sequence += 1;
  const id = `00000000-0000-4000-8000-${String(100_000_000_000 + sequence).slice(-12)}`;
  const capturedAt = overrides.capturedAt ?? clock.now;
  const intent: ExecutionIntent = {
    version: "agent-safe.intent/1",
    intentId: id,
    tenantId: overrides.tenant ?? LOCAL_TENANT_ID,
    capturedAt: new Date(capturedAt).toISOString(),
    expiresAt: new Date(overrides.expiresAt ?? capturedAt + 120_000).toISOString(),
    actor: { id: "synthetic-payments-agent", type: "agent", runtime: "spring" },
    action: "payment.create",
    target: "payments:ledger",
    parameters,
    downstreamTarget: { system: "payments.example", operation: "payments.create" },
    context: { channel: "api" },
    idempotencyKey: `payment-${String(sequence)}`,
  };
  const captured = new CanonicalIntentHasher().capture(intent);
  return {
    ...(CanonicalIntentHasher.bindingOf(intent) as unknown as Record<string, JsonValue>),
    intent_hash: captured.intentHash,
    mode: overrides.mode ?? "ENFORCEMENT",
  };
}

/** The binding alone, as a claim restates it. */
function bindingOf(grant: Record<string, JsonValue>): Record<string, JsonValue> {
  const binding: Record<string, JsonValue> = {};
  for (const [key, value] of Object.entries(grant)) {
    if (!["intent_hash", "mode", "evidence", "escalation"].includes(key)) binding[key] = value;
  }
  return binding;
}

function body(answer: AuthorityAnswer): Record<string, JsonValue> {
  return answer.body as Record<string, JsonValue>;
}

async function granted(h: Harness, parameters: JsonObject = { amount_minor: 5_000 }) {
  const grant = request(h.clock, parameters);
  const decision = body(await h.service.grant(grant, grant["intent_id"] as string));
  const claim = {
    execution_token: decision["execution_token"] as string,
    intent_hash: grant["intent_hash"] as string,
    intent: bindingOf(grant),
    consumed_by: "synthetic-payments-agent",
    commit_correlation_id: grant["intent_id"] as string,
  };
  return { grant, decision, claim };
}

describe("a grant", () => {
  it("is issued for an ALLOW in enforcement, claimed once, and its outcome recorded on the chain", async () => {
    const h = await harness();
    const { grant, decision, claim } = await granted(h);
    expect(decision).toMatchObject({
      status: "ALLOW",
      should_execute: true,
      execution_eligible: true,
      mode: "ENFORCEMENT",
      authority_classification: "AUTHORITATIVE",
      action_hash: grant["intent_hash"],
      reason_codes: expect.arrayContaining(["PROTOCOL_OUTCOME_APPROVE"]) as string[],
      policy_version: expect.any(String) as string,
      approval_request_id: null,
      execution_token_key_id: null,
    });
    expect(decision["execution_token_jti"]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    const jti = decision["execution_token_jti"] as string;

    const claimed = await h.service.claim(claim, jti);
    expect(claimed.status).toBe(200);
    const redemption = body(claimed);
    expect(redemption).toMatchObject({
      valid: true,
      should_execute: true,
      verdict: "APPROVE",
      reason_codes: ["EXECUTION_BINDING_VALID"],
      claims: {
        jti,
        org_id: LOCAL_TENANT_ID,
        sub: "synthetic-payments-agent",
        action: "payment.create",
        aud: "payments.example:payments.create",
        decision_id: decision["decision_id"],
        dossier_id: decision["dossier_id"],
        binding: {
          intent_hash: grant["intent_hash"],
          execution_correlation_id: grant["intent_id"],
        },
      },
    });
    expect(redemption["claim_token"]).toMatch(/^[\w-]{43}$/);
    const validated = Date.parse(redemption["claim_validated_at"] as string);
    const lease = Date.parse(redemption["claim_lease_expires_at"] as string);
    expect(validated).toBe(h.clock.now);
    expect(lease).toBe(h.clock.now + CLAIM_LEASE_MS);

    const receipt = {
      execution_token: claim.execution_token,
      claim_token: redemption["claim_token"] as string,
      outcome: "COMMITTED",
      commit_correlation_id: claim.commit_correlation_id,
    };
    const finalized = await h.service.receipt(receipt, jti);
    expect(finalized).toEqual({
      status: 200,
      body: {
        finalized: true,
        outcome: "COMMITTED",
        evidence_durably_queued: true,
        decision_chain_evidence_recorded: false,
        evidence_recorded: true,
        effect_evidence_recorded: false,
        effect_confirmation: "UNCONFIRMED",
        reason_codes: [],
      },
    });
    expect(h.lines.map((line) => line["event"])).toEqual([
      "EDGE_DECISION",
      "AUTHORITY_GRANT_CLAIMED",
      "EDGE_EXECUTION_FINALIZED",
    ]);
    expect(h.lines[1]).toEqual({
      event: "AUTHORITY_GRANT_CLAIMED",
      intent_id: grant["intent_id"],
      intent_hash: grant["intent_hash"],
      decision_id: decision["decision_id"],
      grant_id: jti,
      consumed_by: "synthetic-payments-agent",
    });
    expect(h.lines[2]).toMatchObject({
      outcome: "COMMITTED",
      intent_id: grant["intent_id"] as string,
    });

    // Once: a second claim, and a second receipt, are replays.
    expect(await h.service.claim(claim, jti)).toEqual({
      status: 409,
      body: { valid: false, reason_codes: ["NONCE_REPLAY_DETECTED"], claims: null },
    });
    expect(await h.service.receipt(receipt, jti)).toEqual({
      status: 409,
      body: { finalized: false, reason_codes: ["NONCE_REPLAY_DETECTED"] },
    });
    h.own.stop();
  });

  it("claims on the legacy route, correlated by the intent id when no correlation is named", async () => {
    const h = await harness();
    const { grant, claim } = await granted(h);
    const bare = {
      execution_token: claim.execution_token,
      intent_hash: claim.intent_hash,
      intent: claim.intent,
    };
    const redemption = body(await h.service.claim(bare, null));
    expect(redemption["claims"]).toMatchObject({
      binding: { execution_correlation_id: grant["intent_id"] },
    });
    expect(h.lines[1]).not.toHaveProperty("consumed_by");
    const finalized = await h.service.receipt(
      {
        execution_token: claim.execution_token,
        claim_token: redemption["claim_token"] as JsonValue,
        outcome: "FAILED",
        commit_correlation_id: grant["intent_id"] as string,
      },
      null,
    );
    expect(body(finalized)).toMatchObject({ finalized: true, outcome: "FAILED" });
    h.own.stop();
  });

  it("names the expected effect the intent bound", async () => {
    const h = await harness();
    const digest = `sha256:${"a".repeat(64)}`;
    const grant = request(h.clock, { amount_minor: 10 });
    const intent = { ...bindingOf(grant), expected_effect_digest: digest };
    // Rebound with the digest inside the hash, as an SDK binds it.
    const rebound = new CanonicalIntentHasher().capture({
      version: "agent-safe.intent/1",
      intentId: grant["intent_id"] as string,
      tenantId: LOCAL_TENANT_ID,
      capturedAt: grant["captured_at"] as string,
      expiresAt: grant["expires_at"] as string,
      actor: { id: "synthetic-payments-agent", type: "agent", runtime: "spring" },
      action: "payment.create",
      target: "payments:ledger",
      parameters: { amount_minor: 10 },
      downstreamTarget: { system: "payments.example", operation: "payments.create" },
      context: { channel: "api" },
      idempotencyKey: (grant["context"] as Record<string, string>)["idempotency_key"] as string,
      expectedEffectDigest: digest,
    });
    const decision = body(
      await h.service.grant(
        { ...intent, intent_hash: rebound.intentHash, mode: "ENFORCEMENT" },
        null,
      ),
    );
    const redemption = body(
      await h.service.claim(
        {
          execution_token: decision["execution_token"] as string,
          intent_hash: rebound.intentHash,
          intent,
        },
        null,
      ),
    );
    expect(redemption["claims"]).toMatchObject({ binding: { expected_effect_digest: digest } });
    h.own.stop();
  });
});

describe("a decision without a grant", () => {
  it("answers ESCALATE with the approval request and no token", async () => {
    const h = await harness();
    const grant = request(h.clock, { amount_minor: 50_000 });
    const decision = body(await h.service.grant(grant, null));
    expect(decision).toMatchObject({
      status: "ESCALATE",
      should_execute: false,
      execution_eligible: false,
      execution_token: null,
      execution_token_jti: null,
      execution_token_expires_at: null,
      approval_request_id: decision["decision_id"],
    });
    h.own.stop();
  });

  it("answers BLOCK with no token", async () => {
    const h = await harness();
    const decision = body(await h.service.grant(request(h.clock, { amount_minor: 500_000 }), null));
    expect(decision).toMatchObject({
      status: "BLOCK",
      should_execute: false,
      execution_token: null,
    });
    h.own.stop();
  });

  it("never grants a shadow request, and drops the grant the kernel issued", async () => {
    const h = await harness();
    const taken: string[] = [];
    const take = h.own.grants.take.bind(h.own.grants);
    h.own.grants.take = (token) => {
      taken.push(token);
      return take(token);
    };
    const grant = request(h.clock, { amount_minor: 5 }, { mode: "SHADOW" });
    const decision = body(await h.service.grant(grant, null));
    expect(decision).toMatchObject({
      status: "ALLOW",
      should_execute: false,
      mode: "SHADOW",
      authority_classification: "OBSERVATIONAL",
      execution_token: null,
    });
    // The kernel issued a grant for the ALLOW; it was taken at once, so it
    // can be taken no more, and it was never a grant this service would claim.
    expect(taken).toHaveLength(1);
    const kernelToken = taken[0] as string;
    expect(take(kernelToken)).toBeUndefined();
    expect(
      await h.service.claim(
        {
          execution_token: kernelToken,
          intent_hash: grant["intent_hash"],
          intent: bindingOf(grant),
        },
        null,
      ),
    ).toEqual({
      status: 409,
      body: { valid: false, reason_codes: ["invalid_token"], claims: null },
    });
    h.own.stop();
  });

  it("never grants on an authority running in shadow", async () => {
    const h = await harness({ mode: "SHADOW" });
    const decision = body(await h.service.grant(request(h.clock, { amount_minor: 5 }), null));
    expect(decision).toMatchObject({ status: "ALLOW", should_execute: false, mode: "SHADOW" });
    h.own.stop();
  });
});

describe("the same intent asked again", () => {
  it("is answered with the decision already made", async () => {
    const h = await harness();
    const grant = request(h.clock, { amount_minor: 5 });
    const first = await h.service.grant(grant, null);
    expect(await h.service.grant(grant, null)).toBe(first);
    expect(h.lines.filter((line) => line["event"] === "EDGE_DECISION")).toHaveLength(1);
    h.own.stop();
  });

  it("is answered once when asked twice at the same moment", async () => {
    const h = await harness();
    const grant = request(h.clock, { amount_minor: 5 });
    const [first, second] = await Promise.all([
      h.service.grant(grant, null),
      h.service.grant(grant, null),
    ]);
    expect(second).toBe(first);
    h.own.stop();
  });

  it("with another intent under its id is a conflict, decided once, never twice", async () => {
    const h = await harness();
    const grant = request(h.clock, { amount_minor: 5 });
    await h.service.grant(grant, null);
    const other = request(h.clock, { amount_minor: 6 });
    const reused = { ...other, intent_id: grant["intent_id"] as string };
    const conflict = await h.service.grant(rehash(reused), null);
    expect(conflict.status).toBe(409);
    expect(body(conflict)).toMatchObject({
      status: "ERROR",
      should_execute: false,
      reason_codes: ["AUTHORITY_IDEMPOTENCY_CONFLICT"],
    });
    h.own.stop();
  });

  it("with another intent while the first is being decided is a conflict too", async () => {
    const h = await harness();
    const grant = request(h.clock, { amount_minor: 5 });
    const reused = rehash({
      ...request(h.clock, { amount_minor: 6 }),
      intent_id: grant["intent_id"] as string,
    });
    const [, conflict] = await Promise.all([
      h.service.grant(grant, null),
      h.service.grant(reused, null),
    ]);
    expect(conflict.status).toBe(409);
    h.own.stop();
  });
});

/** A request whose parameters were swapped for more than an intent may carry. */
function tooLarge(grant: Record<string, JsonValue>): Record<string, JsonValue> {
  const action = grant["action"] as JsonObject;
  return { ...grant, action: { ...action, parameters: { notes: "x".repeat(110_000) } } };
}

/** The request's hash recomputed after a field changed, so only the field differs. */
function rehash(grant: Record<string, JsonValue>): Record<string, JsonValue> {
  const binding = bindingOf(grant) as unknown as Parameters<typeof intentFor>[0];
  return {
    ...grant,
    intent_hash: new CanonicalIntentHasher().capture(intentFor(binding)).intentHash,
  };
}

function intentFor(binding: {
  intent_id: string;
  tenant_id: string;
  captured_at: string;
  expires_at: string;
  action: { parameters: JsonObject };
  context: { idempotency_key: string };
}): ExecutionIntent {
  return {
    version: "agent-safe.intent/1",
    intentId: binding.intent_id,
    tenantId: binding.tenant_id,
    capturedAt: binding.captured_at,
    expiresAt: binding.expires_at,
    actor: { id: "synthetic-payments-agent", type: "agent", runtime: "spring" },
    action: "payment.create",
    target: "payments:ledger",
    parameters: binding.action.parameters,
    downstreamTarget: { system: "payments.example", operation: "payments.create" },
    context: { channel: "api" },
    idempotencyKey: binding.context.idempotency_key,
  };
}

describe("a grant request refused", () => {
  it.each([["a body that is not the contract", { mode: "ENFORCEMENT" }, 400, "BAD_REQUEST"]])(
    "%s",
    async (_name, value, status, code) => {
      const h = await harness();
      const answer = await h.service.grant(value, null);
      expect(answer.status).toBe(status);
      expect(body(answer)["error"]).toBe(code);
      h.own.stop();
    },
  );

  it("for another organisation", async () => {
    const h = await harness();
    const answer = await h.service.grant(
      request(h.clock, { amount_minor: 5 }, { tenant: OTHER_TENANT }),
      null,
    );
    expect(answer).toEqual({
      status: 403,
      body: { error: "FORBIDDEN", message: "API key is not authorized for this organization" },
    });
    h.own.stop();
  });

  it("with an idempotency key that is not the intent id", async () => {
    const h = await harness();
    const answer = await h.service.grant(request(h.clock, { amount_minor: 5 }), "another-key");
    expect(answer).toEqual({ status: 400, body: { error: "AUTHORITY_IDEMPOTENCY_KEY_MISMATCH" } });
    h.own.stop();
  });

  it("with evidence only Decionis can verify", async () => {
    const h = await harness();
    const answer = await h.service.grant(
      { ...request(h.clock, { amount_minor: 5 }), evidence: { signals: [] } },
      null,
    );
    expect(answer.status).toBe(503);
    expect(body(answer)).toMatchObject({
      status: "ERROR",
      reason_codes: ["AUTHORITY_EVIDENCE_INVALID"],
      mode: "ENFORCEMENT",
      authority_classification: "AUTHORITATIVE",
    });
    const shadow = await h.service.grant(
      { ...request(h.clock, { amount_minor: 5 }, { mode: "SHADOW" }), evidence: {} },
      null,
    );
    expect(body(shadow)).toMatchObject({ authority_classification: "OBSERVATIONAL" });
    h.own.stop();
  });

  it("asking for a held escalation from an authority in shadow, which asks nobody", async () => {
    const h = await harness({ mode: "SHADOW" });
    const held = await h.service.grant(
      { ...request(h.clock, { amount_minor: 50_000 }), escalation: { mode: "MANAGED" } },
      null,
    );
    expect(held).toEqual({ status: 503, body: { error: "MANAGED_ESCALATION_UNAVAILABLE" } });
    h.own.stop();
  });

  it("asking for an escalation of a kind this process does not hold", async () => {
    const h = await harness();
    const answer = await h.service.grant(
      { ...request(h.clock, { amount_minor: 50_000 }), escalation: { mode: "PRESENCE" } },
      null,
    );
    expect(answer.status).toBe(400);
    h.own.stop();
  });

  it.each([
    ["whose hash is not its binding's", "INTENT_HASH_MISMATCH"],
    ["captured in the future", "INTENT_CAPTURED_IN_FUTURE"],
    ["already expired", "INTENT_EXPIRED"],
    ["that expires before it was captured", "INTENT_TIME_ORDER_INVALID"],
    ["that lives longer than five minutes", "INTENT_LIFETIME_TOO_LONG"],
    ["too large to bind", "INTENT_TOO_LARGE"],
  ])("for an intent %s", async (_name, code) => {
    const h = await harness();
    const now = h.clock.now;
    const grant =
      code === "INTENT_HASH_MISMATCH"
        ? { ...request(h.clock, { amount_minor: 5 }), intent_hash: `sha256:${"0".repeat(64)}` }
        : code === "INTENT_CAPTURED_IN_FUTURE"
          ? request(h.clock, {}, { capturedAt: now + 60_000 })
          : code === "INTENT_EXPIRED"
            ? request(h.clock, {}, { capturedAt: now - 120_000, expiresAt: now - 1 })
            : code === "INTENT_TIME_ORDER_INVALID"
              ? request(h.clock, {}, { capturedAt: now + 4_000, expiresAt: now + 3_000 })
              : code === "INTENT_LIFETIME_TOO_LONG"
                ? request(h.clock, {}, { capturedAt: now - 1_000, expiresAt: now + 300_000 })
                : tooLarge(request(h.clock, { amount_minor: 5 }));
    const answer = await h.service.grant(grant, null);
    expect(answer).toEqual({ status: 400, body: { error: code } });
    h.own.stop();
  });

  it("when the policy cannot be asked: nothing is decided", async () => {
    const h = await harness();
    // Past the signed bundle's expiry, the kernel has no policy to decide with.
    h.clock.now += 2 * 24 * 60 * 60 * 1_000;
    const answer = await h.service.grant(request(h.clock, { amount_minor: 5 }), null);
    expect(answer).toEqual({ status: 503, body: { error: "EXECUTION_AUTHORITY_UNAVAILABLE" } });
    h.own.stop();
  });

  it("when it holds as many decisions as it may", async () => {
    const h = await harness({ maxEntries: 1 });
    await h.service.grant(request(h.clock, { amount_minor: 5 }), null);
    const answer = await h.service.grant(request(h.clock, { amount_minor: 5 }), null);
    expect(answer).toEqual({ status: 503, body: { error: "EXECUTION_GRANTS_UNAVAILABLE" } });
    // Once the first intent has lapsed, there is room again.
    h.clock.now += 120_000 + 60_000;
    const later = await h.service.grant(request(h.clock, { amount_minor: 5 }), null);
    expect(body(later)).toMatchObject({ status: "ALLOW" });
    h.own.stop();
  });
});

describe("a claim refused", () => {
  const refused = (code: string): AuthorityAnswer => ({
    status: 409,
    body: { valid: false, reason_codes: [code], claims: null },
  });

  it("for a body that is not the contract, or an intent that is not a binding", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    const bad = { status: 400, body: { error: "BAD_REQUEST", message: "Invalid request body" } };
    expect(await h.service.claim({ execution_token: claim.execution_token }, null)).toEqual(bad);
    expect(
      await h.service.claim({ ...claim, intent: { tenant_id: LOCAL_TENANT_ID } }, null),
    ).toEqual(bad);
    h.own.stop();
  });

  it("for another organisation's intent", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    const answer = await h.service.claim(
      { ...claim, intent: { ...claim.intent, tenant_id: OTHER_TENANT } },
      null,
    );
    expect(answer.status).toBe(403);
    h.own.stop();
  });

  it("for a token this process never issued", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    expect(await h.service.claim({ ...claim, execution_token: "forged" }, null)).toEqual(
      refused("invalid_token"),
    );
    h.own.stop();
  });

  it("at a grant id that is not the token's", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    expect(await h.service.claim(claim, "00000000-0000-4000-8000-000000000002")).toEqual(
      refused("GRANT_ID_MISMATCH"),
    );
    h.own.stop();
  });

  it("once the grant has expired", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    h.clock.now += 121_000;
    expect(await h.service.claim(claim, null)).toEqual(refused("ERR_JWT_EXPIRED"));
    h.own.stop();
  });

  it("for another intent than the one granted", async () => {
    const h = await harness();
    const first = await granted(h);
    const second = await granted(h);
    // The second intent, presented with the first's token.
    expect(
      await h.service.claim(
        { ...second.claim, execution_token: first.claim.execution_token },
        null,
      ),
    ).toEqual(refused("GRANT_BINDING_MISMATCH"));
    // The grant's own hash, with an intent another actor or action states.
    for (const changed of [
      { ...first.claim.intent, intent_id: second.grant["intent_id"] as string },
      { ...first.claim.intent, actor: { id: "synthetic-another-agent", type: "agent" } },
      {
        ...first.claim.intent,
        action: { ...(first.claim.intent["action"] as JsonObject), type: "payment.refund" },
      },
    ]) {
      expect(await h.service.claim({ ...first.claim, intent: changed }, null)).toEqual(
        refused("GRANT_BINDING_MISMATCH"),
      );
    }
    h.own.stop();
  });

  it("for an intent whose bytes are not the hash it names", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    const tampered = {
      ...claim.intent,
      action: { ...(claim.intent["action"] as JsonObject), parameters: { amount_minor: 6_000 } },
    };
    expect(await h.service.claim({ ...claim, intent: tampered }, null)).toEqual(
      refused("INTENT_HASH_MISMATCH"),
    );
    h.own.stop();
  });

  it("when another replica claimed it first", async () => {
    const store = new MemoryAuthorityStore();
    const h = await harness({ store });
    const { claim } = await granted(h);
    const original = store.claimGrant.bind(store);
    store.claimGrant = async () => false;
    expect(await h.service.claim(claim, null)).toEqual(refused("NONCE_REPLAY_DETECTED"));
    store.claimGrant = original;
    h.own.stop();
  });
});

describe("a receipt refused", () => {
  const refused = (code: string): AuthorityAnswer => ({
    status: 409,
    body: { finalized: false, reason_codes: [code] },
  });

  async function claimed(h: Harness) {
    const { claim, decision } = await granted(h);
    const redemption = body(await h.service.claim(claim, null));
    return {
      jti: decision["execution_token_jti"] as string,
      receipt: {
        execution_token: claim.execution_token,
        claim_token: redemption["claim_token"] as string,
        outcome: "COMMITTED",
        commit_correlation_id: claim.commit_correlation_id,
      },
    };
  }

  it("for a body that is not the contract", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    expect((await h.service.receipt({ ...receipt, outcome: "DONE" }, null)).status).toBe(400);
    h.own.stop();
  });

  it("for a token this process never issued", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    expect(await h.service.receipt({ ...receipt, execution_token: "forged" }, null)).toEqual(
      refused("invalid_token"),
    );
    h.own.stop();
  });

  it("at a grant id that is not the token's", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    expect(await h.service.receipt(receipt, "00000000-0000-4000-8000-000000000003")).toEqual(
      refused("GRANT_ID_MISMATCH"),
    );
    h.own.stop();
  });

  it("for a grant never claimed, or with another claim token", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    const unclaimed = {
      execution_token: claim.execution_token,
      claim_token: "a".repeat(43),
      outcome: "COMMITTED",
      commit_correlation_id: claim.commit_correlation_id,
    };
    expect(await h.service.receipt(unclaimed, null)).toEqual(refused("NONCE_REPLAY_DETECTED"));
    const { receipt } = await claimed(h);
    expect(await h.service.receipt({ ...receipt, claim_token: "b".repeat(43) }, null)).toEqual(
      refused("NONCE_REPLAY_DETECTED"),
    );
    expect(await h.service.receipt({ ...receipt, claim_token: "b".repeat(44) }, null)).toEqual(
      refused("NONCE_REPLAY_DETECTED"),
    );
    h.own.stop();
  });

  it("for another correlation than the claim's", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    expect(await h.service.receipt({ ...receipt, commit_correlation_id: "another" }, null)).toEqual(
      refused("EXECUTION_CORRELATION_MISMATCH"),
    );
    h.own.stop();
  });

  it("once the claim's lease has run out", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    h.clock.now += CLAIM_LEASE_MS;
    expect(await h.service.receipt(receipt, null)).toEqual({
      status: 409,
      body: { finalized: false, outcome: "INDETERMINATE", reason_codes: ["CLAIM_LEASE_EXPIRED"] },
    });
    h.own.stop();
  });

  it("with an observed effect, which only Decionis can verify", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    expect(await h.service.receipt({ ...receipt, effect_evidence: {} }, null)).toEqual(
      refused("EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE"),
    );
    expect(await h.service.receipt({ ...receipt, effect_receipt: "a.b.c" }, null)).toEqual(
      refused("EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE"),
    );
    // Nothing was recorded, so the receipt can still be given.
    expect((await h.service.receipt(receipt, null)).status).toBe(200);
    h.own.stop();
  });

  it("by the store after its outcome line was written, which the chain then says", async () => {
    const store = new MemoryAuthorityStore();
    const h = await harness({ store });
    const { receipt } = await claimed(h);
    store.finalizeGrant = async () => false;
    expect(await h.service.receipt(receipt, null)).toEqual(refused("NONCE_REPLAY_DETECTED"));
    expect(h.lines.slice(-2).map((line) => line["event"])).toEqual([
      "EDGE_EXECUTION_FINALIZED",
      "AUTHORITY_RECEIPT_REFUSED",
    ]);
    expect(h.lines.at(-1)).toMatchObject({
      reason_codes: ["NONCE_REPLAY_DETECTED"],
      outcome: "COMMITTED",
    });
    h.own.stop();
  });

  it("when the outcome cannot be recorded, and accepted once it can", async () => {
    const h = await harness();
    const { receipt } = await claimed(h);
    h.failRecords = true;
    expect(await h.service.receipt(receipt, null)).toEqual({
      status: 503,
      body: { error: "EXECUTION_AUTHORITY_UNAVAILABLE" },
    });
    h.failRecords = false;
    expect((await h.service.receipt(receipt, null)).status).toBe(200);
    h.own.stop();
  });
});

/** A request whose escalation is held here, for a person to answer with `agentsafe approve`. */
async function held(
  h: Harness,
  escalation: JsonObject = { mode: "MANAGED" },
  overrides: { capturedAt?: number; expiresAt?: number } = {},
) {
  const grant: Record<string, JsonValue> = {
    ...request(h.clock, { amount_minor: 50_000 }, overrides),
    escalation,
  };
  const answer = await h.service.grant(grant, grant["intent_id"] as string);
  const decision = body(answer);
  const reference = decision["managed_escalation"] as Record<string, JsonValue>;
  return { grant, answer, decision, reference, id: reference["escalation_id"] as string };
}

describe("a managed escalation", () => {
  it("is held, approved here, and its grant claimed once by the application that waited", async () => {
    const h = await harness();
    const { grant, decision, reference, id } = await held(h);
    expect(decision).toMatchObject({
      status: "ESCALATE",
      should_execute: false,
      execution_eligible: false,
      execution_token: null,
      execution_token_jti: null,
      execution_token_expires_at: null,
      approval_request_id: id,
    });
    expect(reference).toEqual({
      outcome: "ESCALATE_PENDING",
      escalation_id: id,
      intent_id: grant["intent_id"],
      status: "AWAITING_APPROVER",
      expires_at: grant["expires_at"],
      reason_codes: ["LOCAL_APPROVAL_PENDING"],
    });
    expect(h.lines.at(-1)).toEqual({
      event: "AUTHORITY_ESCALATION_HELD",
      escalation_id: id,
      intent_id: grant["intent_id"],
      intent_hash: grant["intent_hash"],
      decision_id: decision["decision_id"],
      expires_at: grant["expires_at"],
    });
    // Asked again, the same intent gets the same locator, and nothing new is held.
    expect(await h.service.grant(grant, null)).toEqual({ status: 200, body: decision });

    const pending = await h.service.escalation(id);
    expect(pending).toEqual({
      status: 200,
      body: {
        escalation_id: id,
        intent_id: grant["intent_id"],
        action_hash: grant["intent_hash"],
        expires_at: grant["expires_at"],
        approval_tier: null,
        approval_chain: null,
        status: "AWAITING_APPROVER",
        outcome: "ESCALATE_PENDING",
        reason_codes: ["LOCAL_APPROVAL_PENDING"],
        decision: null,
      },
    });

    const approved = await h.service.answer(id, "APPROVE", "synthetic-approver");
    expect(approved).toEqual({
      status: 200,
      headers: { "agentsafe-state": "ALLOW", "agentsafe-execution": "GRANT_READY" },
      body: {
        state: "ALLOW",
        verdict: "ALLOW",
        reason_codes: ["LOCAL_APPROVAL_GRANTED"],
        execution: "GRANT_READY",
        escalation_id: id,
        intent_id: grant["intent_id"],
        intent_hash: grant["intent_hash"],
      },
    });
    expect(h.lines.at(-1)).toEqual({
      event: "LOCAL_APPROVAL",
      hold_id: id,
      intent_id: grant["intent_id"],
      intent_hash: grant["intent_hash"],
      escalation_decision_id: decision["decision_id"],
      decision: "APPROVED",
      approver: "synthetic-approver",
      approver_kind: "LOCAL_OPERATOR",
      verified: false,
      decided_at: new Date(h.clock.now).toISOString(),
    });

    const ready = body(await h.service.escalation(id));
    expect(ready).toMatchObject({
      status: "GRANT_READY",
      outcome: "ALLOW",
      reason_codes: ["LOCAL_APPROVAL_GRANTED"],
    });
    const granted = ready["decision"] as Record<string, JsonValue>;
    expect(granted).toMatchObject({
      status: "ALLOW",
      should_execute: true,
      execution_eligible: true,
      mode: "ENFORCEMENT",
      action_hash: grant["intent_hash"],
      reason_codes: ["LOCAL_APPROVAL_GRANTED"],
      approval_request_id: id,
      dossier_id: decision["dossier_id"],
    });
    expect(granted["decision_id"]).toMatch(/^local-approval:[0-9a-f]{40}$/);

    const claim = {
      execution_token: granted["execution_token"] as string,
      intent_hash: grant["intent_hash"] as string,
      intent: bindingOf(grant),
    };
    const claimed = await h.service.claim(claim, granted["execution_token_jti"] as string);
    expect(claimed.status).toBe(200);
    expect(body(claimed)["claims"]).toMatchObject({ decision_id: granted["decision_id"] });
    expect((await h.service.claim(claim, null)).body).toMatchObject({
      reason_codes: ["NONCE_REPLAY_DETECTED"],
    });
    // One answer per hold.
    expect(await h.service.answer(id, "DENY", "synthetic-approver")).toMatchObject({
      status: 409,
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"], intent_id: grant["intent_id"] },
    });
    h.own.stop();
  });

  it("is refused by a denial, and nothing is granted", async () => {
    const h = await harness();
    const { grant, id } = await held(h);
    expect(await h.service.answer(id, "DENY", "synthetic-approver")).toEqual({
      status: 403,
      headers: { "agentsafe-state": "BLOCK", "agentsafe-execution": "NOT_FORWARDED" },
      body: {
        state: "BLOCK",
        verdict: "BLOCK",
        reason_codes: ["LOCAL_APPROVAL_DENIED"],
        execution: "NOT_FORWARDED",
        escalation_id: id,
        intent_id: grant["intent_id"],
        intent_hash: grant["intent_hash"],
      },
    });
    expect(h.lines.at(-1)).toMatchObject({ event: "LOCAL_APPROVAL", decision: "DENIED" });
    expect(body(await h.service.escalation(id))).toMatchObject({
      status: "REJECTED",
      outcome: "BLOCK",
      reason_codes: ["LOCAL_APPROVAL_DENIED"],
      decision: null,
    });
    h.own.stop();
  });

  it("lapses with its intent: expired to the application, no longer held for anyone to answer", async () => {
    const h = await harness();
    const { id } = await held(h);
    h.clock.now += 120_000;
    expect(body(await h.service.escalation(id))).toMatchObject({
      status: "EXPIRED",
      outcome: "BLOCK",
      reason_codes: ["INTENT_EXPIRED"],
      decision: null,
    });
    expect(await h.service.answer(id, "APPROVE", "synthetic-approver")).toMatchObject({
      status: 404,
      headers: { "agentsafe-state": "ERROR", "agentsafe-execution": "NOT_FORWARDED" },
      body: { reason_codes: ["ESCALATION_NOT_HELD"], escalation_id: id },
    });
    h.own.stop();
  });

  it("that was never held is not found", async () => {
    const h = await harness();
    const unknown = "00000000-0000-4000-8000-000000000009";
    expect(await h.service.escalation(unknown)).toEqual({
      status: 404,
      body: { error: "MANAGED_ESCALATION_NOT_FOUND" },
    });
    expect((await h.service.answer(unknown, "APPROVE", "synthetic-approver")).status).toBe(404);
    h.own.stop();
  });

  it("lives no longer than its intent, which the policy kernel bounds at five minutes", async () => {
    const h = await harness();
    const refused = await h.service.grant(
      {
        ...request(h.clock, {}, { expiresAt: h.clock.now + 2 * 24 * 60 * 60 * 1_000 }),
        escalation: { mode: "MANAGED" },
      },
      null,
    );
    expect(refused).toEqual({ status: 400, body: { error: "INTENT_LIFETIME_TOO_LONG" } });
    const { grant, id } = await held(h);
    await h.service.answer(id, "APPROVE", "synthetic-approver");
    const granted = body(await h.service.escalation(id))["decision"] as Record<string, JsonValue>;
    expect(granted["execution_token_expires_at"]).toBe(grant["expires_at"]);
    h.own.stop();
  });

  it("records whom the request asked for, which a local approval does not verify", async () => {
    const h = await harness();
    await held(h, {
      mode: "MANAGED",
      approver: { principal_id: "synthetic-approver", role_id: "synthetic-treasury" },
      verification_requirements: { methods: ["passkey"], level: "high" },
    });
    expect(h.lines.at(-1)).toMatchObject({
      event: "AUTHORITY_ESCALATION_HELD",
      requested_approver: "synthetic-approver",
      requested_role: "synthetic-treasury",
      requested_verification: { methods: ["passkey"], level: "high" },
    });
    h.own.stop();
  });

  it("answered on another replica first is already decided here", async () => {
    const store = new MemoryAuthorityStore();
    const h = await harness({ store });
    const { id } = await held(h);
    store.answerHold = async () => false;
    expect(await h.service.answer(id, "APPROVE", "synthetic-approver")).toMatchObject({
      status: 409,
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"] },
    });
    h.own.stop();
  });

  it("cannot be answered while the store cannot be reached", async () => {
    const store = new MemoryAuthorityStore();
    const h = await harness({ store });
    const { id } = await held(h);
    store.hold = async () => {
      throw new Error("synthetic connection refused");
    };
    expect(await h.service.answer(id, "APPROVE", "synthetic-approver")).toMatchObject({
      status: 503,
      body: { reason_codes: ["LOCAL_APPROVAL_UNAVAILABLE"] },
    });
    expect(await h.service.escalation(id)).toEqual({
      status: 503,
      body: { error: "EXECUTION_GRANTS_UNAVAILABLE" },
    });
    h.own.stop();
  });
});

describe("the gate's decision", () => {
  /** `evaluate-decision` as decionis-java's DecionisClient sends it. */
  function asked(
    amount: number,
    overrides: Record<string, JsonValue> = {},
  ): Record<string, JsonValue> {
    return {
      org_id: LOCAL_TENANT_ID,
      decision_type: "payment.create",
      amount,
      objective_profile: "governance_default",
      mode: "ENFORCEMENT",
      context: {
        tenant_id: LOCAL_TENANT_ID,
        actor: { id: "synthetic-payments-agent", type: "AI_AGENT" },
        action: { type: "payment.create", resource: "payments:ledger", amount_minor: amount },
        policy_refs: [],
        sdk_surface: "decionis-java",
      },
      ...overrides,
    };
  }

  it.each([
    [5_000, "APPROVE"],
    [50_000, "ESCALATE"],
    [500_000, "REJECT"],
  ])("for %d is %s, and issues no grant", async (amount, outcome) => {
    const h = await harness();
    const answer = await h.service.evaluate(asked(amount), null);
    expect(answer.status).toBe(200);
    expect(body(answer)).toMatchObject({
      outcome,
      mode: "ENFORCEMENT",
      policy_version: expect.any(String) as string,
    });
    expect(body(answer)["evaluation_id"]).toMatch(/^edge:[0-9a-f]{40}$/);
    expect(body(answer)["action_hash"]).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(h.lines.map((line) => line["event"])).toEqual(["EDGE_DECISION"]);
    expect(h.lines[0]).toMatchObject({ action_type: "payment.create" });
    h.own.stop();
  });

  it("answers a retried idempotency key with the decision already made, and another body with a conflict", async () => {
    const h = await harness();
    const first = await h.service.evaluate(asked(5_000, { idempotency_key: "synthetic-1" }), null);
    const again = await h.service.evaluate(asked(5_000, { idempotency_key: "synthetic-1" }), null);
    expect(again).toEqual(first);
    expect(h.lines).toHaveLength(1);
    expect(
      await h.service.evaluate(asked(6_000, { idempotency_key: "synthetic-1" }), null),
    ).toEqual({
      status: 409,
      body: { error: "AUTHORITY_IDEMPOTENCY_CONFLICT" },
    });
    // The header's key holds when the body names none.
    const headed = await h.service.evaluate(asked(5_000), "synthetic-2");
    expect(await h.service.evaluate(asked(5_000), "synthetic-2")).toEqual(headed);
    h.own.stop();
  });

  it("is observational on an authority in shadow, or when the request asks for it", async () => {
    const shadow = await harness({ mode: "SHADOW" });
    expect(body(await shadow.service.evaluate(asked(5_000), null))).toMatchObject({
      mode: "SHADOW",
    });
    expect(
      body(await shadow.service.evaluate(asked(5_000, { mode: "PARALLEL" }), null)),
    ).toMatchObject({ mode: "PARALLEL" });
    shadow.own.stop();
    const h = await harness();
    const unstated = asked(5_000);
    delete unstated["mode"];
    expect(body(await h.service.evaluate(unstated, null))).toMatchObject({ mode: "ENFORCEMENT" });
    h.own.stop();
  });

  it("is refused for a body that is not the contract, another organisation, or an intent too large", async () => {
    const h = await harness();
    expect((await h.service.evaluate({ org_id: LOCAL_TENANT_ID }, null)).status).toBe(400);
    expect((await h.service.evaluate(asked(5_000, { org_id: OTHER_TENANT }), null)).status).toBe(
      403,
    );
    const context = asked(5_000)["context"] as Record<string, JsonValue>;
    expect(
      await h.service.evaluate(
        asked(5_000, { context: { ...context, notes: "x".repeat(110_000) } }),
        null,
      ),
    ).toEqual({ status: 400, body: { error: "INTENT_TOO_LARGE" } });
    h.own.stop();
  });

  it("cannot be made when the policy cannot be asked", async () => {
    const h = await harness();
    h.clock.now += 2 * 24 * 60 * 60 * 1_000;
    expect(await h.service.evaluate(asked(5_000), null)).toEqual({
      status: 503,
      body: { error: "EXECUTION_AUTHORITY_UNAVAILABLE" },
    });
    h.own.stop();
  });
});

describe("a store that cannot be reached", () => {
  it("answers that no grant can be issued, never a decision it could not keep", async () => {
    const store = new MemoryAuthorityStore();
    store.decision = async () => {
      throw new Error("synthetic connection refused");
    };
    const h = await harness({ store });
    expect(await h.service.grant(request(h.clock, { amount_minor: 5 }), null)).toEqual({
      status: 503,
      body: { error: "EXECUTION_GRANTS_UNAVAILABLE" },
    });
    h.own.stop();
  });
});
