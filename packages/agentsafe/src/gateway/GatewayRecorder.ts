import type { CapturedIntent } from "@decionis/agent-safe-pipeline";
import type { CaseLine } from "../acceptance/AcceptanceReport.js";
import type { ChainFields, HashChain } from "../audit/HashChain.js";
import type { LineWriter } from "../audit/LineAuditSink.js";
import type { CapturedCaller } from "./CapturedCaller.js";
import type { GatewayConfig } from "./GatewayConfig.js";
import { GATEWAY_STREAM, type GatewayIo } from "./GatewayContract.js";
import {
  renderHuman,
  renderJson,
  type GatewayReport,
  type InterceptionReport,
} from "./GatewayReport.js";
import type { InterceptedRequest } from "./InterceptedRequest.js";

/** Told what the gateway reports and links, so an acceptance run can take what is its own. */
export interface RecordListener {
  readonly intercepted: (report: InterceptionReport) => void;
  readonly linked: (fields: ChainFields, line: CaseLine) => void;
}

/**
 * What the gateway writes down of itself: report lines for whoever reads the
 * output, chained lines on its own evidence stream, and the counts its
 * status shows.
 */
export class GatewayRecorder {
  private readonly counts: Record<string, number> = {};
  private listener: RecordListener | null = null;

  public constructor(
    private readonly config: GatewayConfig,
    private readonly io: GatewayIo,
    /** Whether the authority is the demo on loopback, which every line says. */
    private readonly demo: boolean,
    private readonly chain: HashChain,
    private readonly emitLine: LineWriter,
    private readonly callers: CapturedCaller,
    private readonly clock: () => number,
  ) {}

  /** Tells `listener` of every line from here on. */
  public follow(listener: RecordListener): void {
    this.listener = listener;
  }

  /** The authority as an evidence line names it. */
  public get authorityName(): string {
    if (this.demo) return "local/demo";
    return this.config.authority.ownPolicy ? "local/policy" : "decionis";
  }

  /** One report line, as the configured output writes it. */
  public report(report: GatewayReport): void {
    if (this.config.output.format === "JSON") this.io.stdout(renderJson(report));
    else {
      this.io.stdout(renderHuman(report, { color: this.io.color, demoAuthority: this.demo }));
    }
    if (report.event === "INTERCEPTED") this.listener?.intercepted(report);
  }

  /** One chained line on the gateway's own stream, and where it went. */
  public link(fields: ChainFields): CaseLine {
    const record = this.chain.link(
      { at: new Date(this.clock()).toISOString(), ...fields },
      this.emitLine,
    );
    const line = {
      stream: GATEWAY_STREAM,
      seq: record.seq,
      hash: record.hash,
      event: String(fields["event"]),
    };
    // Followed once the runs are built: a line linked before then has no run to belong to.
    this.listener?.linked(fields, line);
    return line;
  }

  public count(name: string): void {
    this.counts[name] = (this.counts[name] ?? 0) + 1;
  }

  /** The counts so far, by name. */
  public tallies(): Record<string, number> {
    return { ...this.counts };
  }

  /** What every report line about a captured request starts with. */
  public interception(
    request: InterceptedRequest,
    captured: CapturedIntent,
    startedAt: number,
  ): Omit<
    InterceptionReport,
    | "state"
    | "verdict"
    | "reason_codes"
    | "execution"
    | "decision_id"
    | "dossier_id"
    | "upstream_status"
    | "finalization"
    | "authority_ms"
  > {
    const agent = this.callers.agentIdOf(captured);
    return {
      event: "INTERCEPTED",
      at: new Date(this.clock()).toISOString(),
      method: request.method.toUpperCase(),
      path: request.path,
      action: captured.intent.action,
      mode: this.config.authority.mode,
      authority: this.authorityName,
      intent_id: captured.intent.intentId,
      intent_hash: captured.intentHash,
      latency_ms: Math.max(this.clock() - startedAt, 0),
      ...(agent === null ? {} : { agent }),
    };
  }
}
