import {
  PreDispatchRefusal,
  type CapturedIntent,
  type DecisionGate,
} from "@decionis/agent-safe-pipeline";
import type { ExposureDeclaration } from "../exposure/ExposureDeclaration.js";
import { readExposureFacts, type ExposureFactsResult } from "../exposure/ExposureFacts.js";
import type {
  ExposureBinding,
  ExposureCheck,
  ExposureGate,
  Settlement,
} from "../exposure/ExposureGate.js";
import type { AgentIdentity, AgentRefusal } from "../identity/AgentIdentity.js";
import type { CallReader } from "./CallReader.js";
import type { BeforeDispatch } from "./ForwardHandler.js";
import { GatewayAnswer } from "./GatewayAnswer.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import { RETRY_AFTER_SECONDS, type GatewayResponse } from "./GatewayContract.js";
import type { GatewayMetrics } from "./GatewayMetrics.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import type { ExposureReport, GatewayState, InterceptionReport } from "./GatewayReport.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";

/** A money-releasing route's declaration and what the request stated for it. */
export interface MoneyRelease {
  readonly declaration: ExposureDeclaration;
  readonly facts: ExposureFactsResult;
}

/** What the check before a dispatch found: the reservations, or who may no longer ask. */
export interface Reserved {
  check: ExposureCheck | null;
  refused: boolean;
  agent: AgentRefusal | null;
}

/**
 * The cumulative limits on a route that releases money: what a request
 * states for them, the reservation made just before the send, and what is
 * said when a limit refuses it.
 */
export class MoneyReleases {
  public constructor(
    private readonly config: GatewayConfig,
    /** The cumulative-limit check, when a route releases money; null otherwise. */
    private readonly exposure: ExposureGate | null,
    private readonly agents: AgentIdentity | null,
    private readonly calls: CallReader,
    private readonly recorder: GatewayRecorder,
    private readonly metrics: GatewayMetrics,
  ) {}

  /**
   * The route's money declaration and what the request states for it, when
   * the request is governed by a route that releases money; null otherwise,
   * and always null for a gateway with no such route.
   */
  public moneyOf(request: InterceptedRequest, agent: string | null): MoneyRelease | null {
    if (this.exposure === null) return null;
    const plan = this.calls.plan(request.method, request.path, request.search);
    const route = plan.kind === "GOVERN" ? plan.route : null;
    if (route?.exposure === undefined) return null;
    return {
      declaration: route.exposure,
      facts: readExposureFacts(
        route.exposure,
        request,
        route.path,
        agent ?? this.config.actor.id,
        this.agents !== null,
      ),
    };
  }

  /**
   * The check run after the grant is claimed and before the payment is sent:
   * reserve against every covering limit, and refuse, sending nothing, when
   * one would be exceeded or, unless the route fails open, when the ledger
   * cannot be asked. What it found is left in `reserved` for the outcome.
   */
  public beforeDispatch(
    standing: () => Promise<AgentRefusal | null>,
    money: MoneyRelease | null,
    binding: ExposureBinding,
    reserved: Reserved,
  ): BeforeDispatch | null {
    const exposure = this.exposure;
    if (this.agents === null && (money === null || exposure === null)) return null;
    return async () => {
      reserved.agent = await standing();
      if (reserved.agent !== null) throw new PreDispatchRefusal(reserved.agent);
      if (money === null || exposure === null) return;
      if (!money.facts.ok) throw new PreDispatchRefusal(money.facts.code);
      const failOpen = money.declaration.failurePolicy === "FAIL_OPEN";
      const check = await exposure.reserve(money.facts.facts, binding, failOpen);
      reserved.check = check;
      reserved.refused =
        check.status === "EXCEEDED" || (check.status === "UNAVAILABLE" && !failOpen);
      if (check.status === "EXCEEDED") throw new PreDispatchRefusal(check.reasonCode);
      if (reserved.refused) throw new PreDispatchRefusal("EXPOSURE_UNAVAILABLE");
      // The ledger was asked over the network: ask who may send once more, last.
      reserved.agent = await standing();
      if (reserved.agent !== null) throw new PreDispatchRefusal(reserved.agent);
    };
  }

  /** What a report and an answer say about a payment's reservations; null for a route that releases none. */
  public static exposureReport(
    check: ExposureCheck | null,
    settlement: Settlement | null,
  ): ExposureReport | null {
    if (check === null) return null;
    switch (check.status) {
      case "WITHIN_LIMIT":
        return {
          status: check.held.length === 0 ? "NOT_APPLICABLE" : "WITHIN_LIMIT",
          reason_codes: check.unstated.length === 0 ? [] : ["EXPOSURE_SUBJECT_UNSTATED"],
          limits: check.held.map((entry) => entry.limitKey),
          unstated: [...check.unstated],
          settlement,
        };
      case "EXCEEDED":
        return {
          status: "EXCEEDED",
          reason_codes: [check.reasonCode, `EXPOSURE_ON_EXCEED_${check.onExceed}`],
          limits: [check.limitKey],
          unstated: [...check.unstated],
          settlement,
        };
      case "UNAVAILABLE":
        return {
          // Forwarded only when the route explicitly fails open.
          status: check.ungoverned ? "UNGOVERNED" : "UNAVAILABLE",
          reason_codes: ["EXPOSURE_UNAVAILABLE", check.code],
          limits: check.held.map((entry) => entry.limitKey),
          unstated: [...check.unstated],
          settlement,
        };
    }
  }

  /**
   * The gateway's answer to a payment its cumulative limits refused: the
   * authority allowed it and its grant was claimed, but nothing was sent.
   * A limit that escalates is refused as one that holds: the claimed grant
   * cannot be held for a person, so the answer names the limit and its
   * `on_exceed`, and a new request is decided afresh once the limit allows.
   */
  public exposureRefused(
    captured: CapturedIntent,
    decision: DecisionGate,
    base: Omit<
      InterceptionReport,
      "state" | "reason_codes" | "execution" | "upstream_status" | "finalization"
    >,
    check: ExposureCheck,
    finalization: string | null,
  ): GatewayResponse {
    const exceeded = check.status === "EXCEEDED";
    const state: GatewayState = exceeded ? "EXPOSURE_EXCEEDED" : "EXPOSURE_UNAVAILABLE";
    const reasonCodes =
      check.status === "EXCEEDED"
        ? [check.reasonCode, `EXPOSURE_ON_EXCEED_${check.onExceed}`]
        : ["EXPOSURE_UNAVAILABLE", check.status === "UNAVAILABLE" ? check.code : "EXPOSURE_FAILED"];
    this.recorder.report({
      ...base,
      state,
      reason_codes: reasonCodes,
      execution: "NOT_FORWARDED",
      upstream_status: null,
      finalization,
    });
    return GatewayAnswer.own(
      exceeded ? 409 : 503,
      {
        state,
        verdict: "ALLOW",
        reason_codes: reasonCodes,
        execution: "NOT_FORWARDED",
        intent_id: captured.intent.intentId,
        intent_hash: captured.intentHash,
        decision_id: decision.decisionId,
        dossier_id: decision.dossierId,
        finalization,
        ...(check.status === "EXCEEDED"
          ? { exposure: { limit_key: check.limitKey, on_exceed: check.onExceed } }
          : {}),
      },
      exceeded ? {} : { "retry-after": String(RETRY_AFTER_SECONDS) },
    );
  }

  /**
   * In shadow, after the authority would have allowed a payment: what the
   * ledger would have said, without counting it.
   */
  public async observeExposure(
    money: MoneyRelease,
    captured: CapturedIntent,
  ): Promise<ExposureReport> {
    if (!money.facts.ok) {
      this.metrics.exposure.inc({ outcome: "SHADOW_UNREADABLE" });
      return {
        status: "UNREADABLE",
        reason_codes: [money.facts.code],
        limits: [],
        unstated: [],
        settlement: null,
      };
    }
    const check = await (this.exposure as ExposureGate).observe(money.facts.facts, {
      intentId: captured.intent.intentId,
      intentHash: captured.intentHash,
      capturedAt: captured.intent.capturedAt,
    });
    const report = MoneyReleases.exposureReport(check, null) as ExposureReport;
    this.metrics.exposure.inc({ outcome: `SHADOW_${report.status}` });
    return report;
  }
}
