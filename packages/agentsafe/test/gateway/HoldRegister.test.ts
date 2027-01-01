import { describe, expect, it } from "vitest";
import type { GatewayRecorder } from "../../src/gateway/GatewayRecorder.js";
import { HoldRegister } from "../../src/gateway/HoldRegister.js";
import type { HeldEscalation } from "../../src/gateway/HoldStore.js";
import { gatewayMetrics } from "../../src/gateway/GatewayMetrics.js";
import { testConfig } from "../support/GatewayHarness.js";

describe("what a caller is told of its hold", () => {
  it("says when the hold ends, and not when its intent would", () => {
    const now = Date.parse("2026-01-01T00:00:00.000Z");
    const config = testConfig("https://shop.example");
    const register = new HoldRegister(config, {} as GatewayRecorder, gatewayMetrics(), () => now);
    const endsAt = now + 60_000; // the session or the delegation that admitted it
    const entry = {
      captured: {
        intentHash: "sha256:0",
        intent: {
          intentId: "hold-1",
          expiresAt: new Date(now + 600_000).toISOString(),
          downstreamTarget: { endpoint: config.upstream.url, system: config.upstream.system },
        },
      },
      decision: { decisionId: "d", dossierId: null, reasonCodes: [] },
      handoff: null,
      heldAt: new Date(now).toISOString(),
      expiresAt: endsAt,
      resumeDigest: HoldRegister.resumeDigest("resume"),
    } as unknown as HeldEscalation;
    register.hold("hold-1", entry);
    expect(register.escalation("hold-1", "resume")).toMatchObject({
      expires_at: new Date(endsAt).toISOString(),
    });
  });
});
