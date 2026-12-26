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
  failRecords: boolean;
}

async function harness(
  options: { mode?: "SHADOW" | "ENFORCEMENT"; maxEntries?: number } = {},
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
      if (state.failRecords && record.event === "EDGE_EXECUTION_FINALIZED") {
        throw new Error("synthetic disk full");
      }
      lines.push(JSON.parse(JSON.stringify(record)) as Record<string, JsonValue>);
      service?.observe(record);
    },
  });
  service = new AuthorityService({
    own,
    mode: options.mode ?? "ENFORCEMENT",
    orgId: LOCAL_TENANT_ID,
    clock: () => clock.now,
    link: (fields) => lines.push({ ...fields }),
    ...(options.maxEntries === undefined ? {} : { maxEntries: options.maxEntries }),
  });
  return Object.assign(state, { service, own, lines, clock });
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
    const grant = request(h.clock, { amount_minor: 5 }, { mode: "SHADOW" });
    const decision = body(await h.service.grant(grant, null));
    expect(decision).toMatchObject({
      status: "ALLOW",
      should_execute: false,
      mode: "SHADOW",
      authority_classification: "OBSERVATIONAL",
      execution_token: null,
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

  it("asking Decionis to hold an ESCALATE, which this process cannot", async () => {
    const h = await harness();
    const held = await h.service.grant(
      { ...request(h.clock, { amount_minor: 50_000 }), escalation: { mode: "MANAGED" } },
      null,
    );
    expect(held).toEqual({ status: 503, body: { error: "MANAGED_ESCALATION_UNAVAILABLE" } });
    // An ALLOW needs no hold: the request is granted as asked.
    const allowed = await h.service.grant(
      { ...request(h.clock, { amount_minor: 5 }), escalation: { mode: "MANAGED" } },
      null,
    );
    expect(body(allowed)).toMatchObject({ status: "ALLOW", should_execute: true });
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

  it("once the kernel's grant was taken another way", async () => {
    const h = await harness();
    const { claim } = await granted(h);
    h.own.grants.take(claim.execution_token);
    expect(await h.service.claim(claim, null)).toEqual(refused("NONCE_REPLAY_DETECTED"));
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
