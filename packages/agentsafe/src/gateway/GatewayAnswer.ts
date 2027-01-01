import { GATEWAY_RESPONSE_VERSION, type GatewayResponse } from "./GatewayContract.js";
import type { ExecutionDisposition, GatewayState } from "./GatewayReport.js";
import type { UpstreamResult } from "./Upstream.js";

/** A forward that failed: its code, and whether it can have reached the upstream. */
export interface UpstreamFailure {
  readonly code: string;
  readonly execution: "NOT_FORWARDED" | "INDETERMINATE";
  /** The status it is answered with, when it is who was asking and not the upstream; 502 otherwise. */
  readonly status?: number;
}

/** What the gateway says in its own voice, and how it passes on what the upstream said. */
export class GatewayAnswer {
  /** A response the gateway itself makes: JSON, protective headers, the wire version. */
  public static own(
    status: number,
    body: Record<string, unknown> & {
      readonly state: GatewayState;
      readonly verdict: "ALLOW" | "ESCALATE" | "BLOCK" | null;
      readonly reason_codes: readonly string[];
      /** `AWAITING_CALL`: a `/mcp` call approved here, run when its session makes it again. */
      readonly execution: ExecutionDisposition | "AWAITING_CALL";
    },
    headers: Readonly<Record<string, string>> = {},
  ): GatewayResponse {
    return {
      status,
      headers: [
        ["content-type", "application/json; charset=utf-8"],
        ["cache-control", "no-store"],
        ["x-content-type-options", "nosniff"],
        ["content-security-policy", "default-src 'none'; frame-ancestors 'none'"],
        ["x-frame-options", "DENY"],
        ["agentsafe-state", body.state],
        ["agentsafe-execution", body.execution],
        ...Object.entries(headers),
      ],
      body: Buffer.from(JSON.stringify({ version: GATEWAY_RESPONSE_VERSION, ...body }), "utf8"),
    };
  }

  /** An OAuth token endpoint's answer: JSON, never stored by anything between. */
  public static oauth(status: number, body: Readonly<Record<string, unknown>>): GatewayResponse {
    return {
      status,
      headers: [
        ["content-type", "application/json; charset=utf-8"],
        ["cache-control", "no-store"],
        ["pragma", "no-cache"],
        ["x-content-type-options", "nosniff"],
      ],
      body: Buffer.from(JSON.stringify(body), "utf8"),
    };
  }

  public static relay(
    result: UpstreamResult,
    extra: Readonly<Record<string, string>>,
  ): GatewayResponse {
    return {
      status: result.status,
      headers: [...result.headers, ...Object.entries(extra)],
      body: result.body,
    };
  }

  /** Whether a forward that failed can have reached the upstream, as its answer says. */
  public static dispositionOf(answer: GatewayResponse): "NOT_FORWARDED" | "INDETERMINATE" {
    return answer.headers.some(
      ([name, value]) => name === "agentsafe-execution" && value === "NOT_FORWARDED",
    )
      ? "NOT_FORWARDED"
      : "INDETERMINATE";
  }

  /** The gateway's own answer to a forward that failed. */
  public static failed(failure: UpstreamFailure): GatewayResponse {
    return GatewayAnswer.own(failure.status ?? 502, {
      state: failure.status === undefined ? "ERROR" : "REFUSED",
      verdict: null,
      reason_codes: [failure.code],
      execution: failure.execution,
    });
  }
}
