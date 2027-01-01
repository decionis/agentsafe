import { hkdfSync, randomBytes, randomUUID } from "node:crypto";
import type {
  CapturedIntent,
  GuardrailSignal,
  IntentCapture,
  JsonObject,
  TrustedIntentContext,
  WorkloadSignal,
} from "@decionis/agent-safe-pipeline";
import { boundarySignal, type EnforcementBoundary } from "../boundary/BoundaryIdentity.js";
import {
  agentActor,
  agentContext,
  type AdmittedAgent,
  type AgentIdentity,
} from "../identity/AgentIdentity.js";
import type { IndeterminateAttempt } from "./AttemptStore.js";
import type { CallReader } from "./CallReader.js";
import { GatewayConfigError, type GatewayConfig } from "./GatewayConfig.js";
import { FileHoldStore } from "./HoldStore.js";
import { normalizeFacts, normalizeRequest, type InterceptedRequest } from "./InterceptedRequest.js";
import type { RequestCustody } from "./RequestCustody.js";
import type { SubjectSession } from "./SubjectSessions.js";
import type { TargetPlan } from "./TargetReader.js";

/** What the facts-only digest key is derived for, so the custody key derives nothing else alike. */
const DIGEST_KEY_INFO = "agentsafe.facts-digest/1";

/**
 * Turns a request into the captured intent the authority decides: the
 * request as it will be sent, the facts its profile names, who is asking and
 * for whom, and the target's version, all under one hash.
 */
export class IntentBinder {
  public constructor(
    private readonly config: GatewayConfig,
    private readonly capture: IntentCapture,
    private readonly calls: CallReader,
    private readonly custody: RequestCustody,
    private readonly agents: AgentIdentity | null,
    private readonly boundary: EnforcementBoundary,
    private readonly workload: WorkloadSignal | null,
    /**
     * The key of the facts-only request digest, so the digest an authority
     * receives confirms nothing about the request to anyone without it:
     * derived from the tenant's key in custody (`interception.digestKeyFile`),
     * the same on every replica; otherwise made here and held only here, so a
     * held escalation is resumed by this same gateway.
     */
    private readonly digestKey: Buffer,
    private readonly clock: () => number,
  ) {}

  /**
   * The facts-only digest key: derived from the custody file for this
   * tenant (HKDF-SHA-256, the tenant as salt), so every replica that mounts
   * the file derives the same key and no other use of the file's key shares
   * it; 32 random bytes of this process's own without one. The file's
   * contents are never logged: a refusal names the setting only.
   */
  public static digestKeyOf(config: GatewayConfig): Buffer {
    const file = config.interception.digestKeyFile;
    if (file === null) return randomBytes(32);
    let key: Buffer;
    try {
      key = FileHoldStore.readKey(file);
    } catch {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "interception.digestKeyFile",
        "a readable file of 32 bytes, base64 or hex",
      );
    }
    return Buffer.from(
      hkdfSync("sha256", key, Buffer.from(config.authority.tenantId, "utf8"), DIGEST_KEY_INFO, 32),
    );
  }

  /**
   * The intent binds the request as the gateway holds and forwards it: without
   * the gateway's own credentials, which end here and are never sent on. A
   * held request keeps none of them, so a digest that covered them would
   * never match the request an approval releases.
   */
  public captureIntent(
    received: InterceptedRequest,
    action: string,
    session: SubjectSession | null,
    target: TargetPlan | null,
    retryOf: IndeterminateAttempt | null,
    guardrail?: GuardrailSignal,
    agent: AdmittedAgent | null = null,
  ): CapturedIntent {
    const request = this.custody.holdable(received);
    if (this.config.interception.privacy === "FACTS") {
      return this.captureFacts(request, action, session, target, retryOf, guardrail, agent);
    }
    const plan = this.calls.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    // A caller of govern() cannot change the action to evade a route's
    // policy pin. The HTTP listener already uses the route's action.
    if (
      route !== null &&
      (route.policyId !== undefined ||
        route.policyVersion !== undefined ||
        route.exposure !== undefined) &&
      route.action !== action
    ) {
      throw new Error("ROUTE_ACTION_MISMATCH");
    }
    const normalized = normalizeRequest(request, action, {
      maxEmbeddedBodyBytes: this.config.interception.maxEmbeddedBodyBytes,
      principalHeader: this.config.interception.principalHeader,
      ...(route?.policyId === undefined ? {} : { policyId: route.policyId }),
      ...(route?.policyVersion === undefined ? {} : { policyVersion: route.policyVersion }),
      ...(route?.xml === undefined ? {} : { xmlNamespaces: route.xml.namespaces }),
    });
    const trusted: TrustedIntentContext = {
      tenantId: this.config.authority.tenantId,
      actor: agent === null ? this.config.actor : agentActor(agent, this.config.actor),
      downstreamTarget: {
        system: this.config.upstream.system,
        operation: action,
        environment: this.config.upstream.environment,
        endpoint: this.config.upstream.url,
      },
      context: {
        ...normalized.context,
        ingress: "http",
        ...(normalized.principal === null ? {} : { claimed_principal: normalized.principal }),
        ...this.withoutAgent(this.calls.profileFacts(request, action)),
        ...this.sessionContext(session),
        ...(agent === null ? {} : agentContext(agent)),
        ...IntentBinder.retryContext(retryOf),
      },
      idempotencyKey: normalized.idempotencyKey ?? randomUUID(),
      ...(normalized.correlationId === null ? {} : { correlationId: normalized.correlationId }),
      signals: {
        boundary: boundarySignal(this.boundary),
        ...(this.workload === null ? {} : { workload: this.workload }),
        ...(guardrail === undefined ? {} : { guardrail }),
      },
      ...IntentBinder.targetBinding(target),
    };
    return this.capture.capture(normalized.proposal, trusted);
  }

  /**
   * Facts-only privacy: the authority receives the profile operation that
   * named the call, its path template and the facts it names, and the keyed
   * digest that binds the held request. No path, query, header or body byte
   * of the request is in the intent; a call the profile does not describe
   * never reaches here, because the route table refused it.
   */
  private captureFacts(
    request: InterceptedRequest,
    action: string,
    session: SubjectSession | null,
    target: TargetPlan | null,
    retryOf: IndeterminateAttempt | null,
    guardrail?: GuardrailSignal,
    agent: AdmittedAgent | null = null,
  ): CapturedIntent {
    const matched = this.calls.profileMatch(request);
    const operation =
      matched === null ? null : (this.calls.profile()?.operation(matched.operation) ?? null);
    if (matched === null || operation === null || matched.action !== action) {
      throw new Error("PROFILE_OPERATION_UNMATCHED");
    }
    const normalized = normalizeFacts(request, action, operation, this.digestKey);
    const trusted: TrustedIntentContext = {
      tenantId: this.config.authority.tenantId,
      actor: agent === null ? this.config.actor : agentActor(agent, this.config.actor),
      downstreamTarget: {
        system: this.config.upstream.system,
        operation: action,
        environment: this.config.upstream.environment,
        endpoint: this.config.upstream.url,
      },
      context: {
        ...normalized.context,
        ingress: "http",
        ...this.withoutAgent(matched.facts),
        api_profile: { id: matched.profile, operation: matched.operation },
        ...this.sessionContext(session),
        ...(agent === null ? {} : agentContext(agent)),
        ...IntentBinder.retryContext(retryOf),
      },
      idempotencyKey: normalized.idempotencyKey ?? randomUUID(),
      signals: {
        boundary: boundarySignal(this.boundary),
        ...(this.workload === null ? {} : { workload: this.workload }),
        ...(guardrail === undefined ? {} : { guardrail }),
      },
      ...IntentBinder.targetBinding(target),
    };
    return this.capture.capture(normalized.proposal, trusted);
  }

  /**
   * What a captured write binds of its target, exactly as an executor binds
   * it: the version read before the authority is asked, stamped by the
   * capture into the hashed context as `agent_safe.precondition`, and the
   * digest of the effect the call asks for, which the grant then commits to.
   * Nothing for a write whose operation names no read.
   */
  private static targetBinding(
    target: TargetPlan | null,
  ): Pick<TrustedIntentContext, "precondition" | "expectedEffectDigest"> {
    if (target === null) return {};
    return {
      precondition: target.precondition,
      ...(typeof target.effect === "string" ? {} : { expectedEffectDigest: target.effect.digest }),
    };
  }

  /**
   * What the intent says of the INDETERMINATE attempt it retries: that
   * attempt's dossier, so policy can decide a retry of a write that may
   * already have happened, and the new dossier names the earlier one.
   */
  private static retryContext(retryOf: IndeterminateAttempt | null): JsonObject {
    return retryOf === null
      ? {}
      : { retry_of: { dossier_id: retryOf.dossierId, outcome: "INDETERMINATE" } };
  }

  /**
   * The pinned subject as the authority reads it: the fact `session.subject`.
   * A verified claim of the identity provider, never a value of the request;
   * absent, never null, when the request presented no session. A task's age is
   * counted here, when the call is captured, so a session held for a while or
   * a refreshed token never makes an old task look new; it is rounded up, so
   * a task a moment past a limit is past it.
   */
  private sessionContext(session: SubjectSession | null): JsonObject {
    if (session === null) return {};
    return {
      session: {
        subject: session.subject,
        ...(session.actor === undefined || session.actorChain === undefined
          ? {}
          : {
              actor: session.actor,
              actor_chain: [...session.actorChain],
              actor_depth: session.actorChain.length,
            }),
        ...(session.task === undefined
          ? {}
          : {
              task_basis: session.task.basis,
              task_txn: session.task.txn,
              task_iat: session.task.createdAt,
              task_age_seconds: Math.max(
                Math.ceil(this.clock() / 1_000 - session.task.createdAt),
                0,
              ),
            }),
      },
    };
  }

  /** `context.agent` is the verified agent's alone: a fact of that name read from the request is left out. */
  private withoutAgent(facts: JsonObject): JsonObject {
    if (this.agents === null || !Object.hasOwn(facts, "agent")) return facts;
    const { agent: _agent, ...rest } = facts;
    void _agent;
    return rest;
  }
}
