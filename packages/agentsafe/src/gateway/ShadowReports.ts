import type { GatewayConfig } from "./GatewayConfig.js";
import { SHADOW_REPORT_INTERVAL_MS, SHADOW_REPORT_MILESTONES } from "./GatewayContract.js";
import type { GatewayRecorder } from "./GatewayRecorder.js";
import { ShadowLedger, enforcementSwitch } from "./ShadowLedger.js";

/** What a shadow gateway has seen so far, and when it says so unasked. */
export class ShadowReports {
  public readonly ledger = new ShadowLedger();
  private lastShadowReportAt: number;

  public constructor(
    private readonly config: GatewayConfig,
    private readonly recorder: GatewayRecorder,
    private readonly clock: () => number,
  ) {
    this.lastShadowReportAt = clock();
  }

  /** The shadow report, now: the counts so far and the switch. */
  public shadowReport(at: string): void {
    this.recorder.report({
      event: "SHADOW_REPORT",
      at,
      shadow: this.ledger.summary(),
      enforce: enforcementSwitch(this.config),
    });
    this.lastShadowReportAt = this.clock();
  }

  /**
   * The report on its own cadence, so a gateway that runs for weeks is read
   * without being stopped: at each milestone in the count of observations,
   * and once a day has passed since the last report.
   */
  public shadowReportOnCadence(): void {
    const now = this.clock();
    if (
      SHADOW_REPORT_MILESTONES.includes(this.ledger.observed) ||
      now - this.lastShadowReportAt >= SHADOW_REPORT_INTERVAL_MS
    ) {
      this.shadowReport(new Date(now).toISOString());
    }
  }
}
