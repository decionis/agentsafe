import { isAbsolute } from "node:path";
import type { EscalationConfig } from "../../config/ExecutorConfig.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import {
  MAX_INTENT_TTL_SECONDS,
  MAX_SHADOW_VERDICT_WAIT_MS,
  type GatewayMode,
} from "./GatewayTerms.js";
import type { Resolve } from "./SettingLayers.js";

const DEFAULT_INTENT_TTL_SECONDS = 120;

/** Where held requests are kept, and how long an intent or a shadow answer may wait. */
export class HoldSettings {
  /**
   * Where held requests live. A shared directory is for enforcement only
   * (shadow never holds), named by absolute paths, and the only place a hold
   * may outlive the authority's short intent window: that longer window is
   * for a managed escalation whose approvers the policy names, which is the
   * one the authority lets live up to seven days.
   */
  public static holds(
    file: GatewayFile | null,
    mode: GatewayMode,
    escalation: EscalationConfig,
  ): { readonly dir: string; readonly keyFile: string } | null {
    const section = file?.holds;
    if (section === undefined) return null;
    if (mode === "SHADOW") {
      throw new GatewayConfigError("CONFIG_INVALID", "holds", "shadow never holds a request");
    }
    for (const [setting, path] of [
      ["holds.dir", section.dir],
      ["holds.keyFile", section.keyFile],
    ] as const) {
      if (!isAbsolute(path))
        throw new GatewayConfigError("CONFIG_INVALID", setting, "an absolute path");
    }
    if (section.ttlSeconds !== undefined && file?.intentTtlSeconds !== undefined) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "holds.ttlSeconds",
        "set it here or as intentTtlSeconds, not both",
      );
    }
    const policyRouted = escalation.mode === "MANAGED" && escalation.approverId === null;
    if ((section.ttlSeconds ?? 0) > MAX_INTENT_TTL_SECONDS && !policyRouted) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "holds.ttlSeconds",
        `over ${MAX_INTENT_TTL_SECONDS} only with presence.managed and no presence.approverId`,
      );
    }
    return { dir: section.dir, keyFile: section.keyFile };
  }

  public static intentTtlSeconds(file: GatewayFile | null, resolve: Resolve): number {
    return resolve(
      "intentTtlSeconds",
      [{ source: "file", raw: file?.holds?.ttlSeconds ?? file?.intentTtlSeconds }],
      DEFAULT_INTENT_TTL_SECONDS,
    );
  }

  public static shadowVerdictWaitMs(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): number {
    return resolve(
      "shadow.verdictWaitMs",
      [
        {
          source: "environment",
          raw: HoldSettings.verdictWait(env[ENVIRONMENT.shadowVerdictWaitMs]),
        },
        { source: "file", raw: file?.shadow?.verdictWaitMs },
      ],
      0,
    );
  }

  private static verdictWait(value: string | undefined): number | undefined {
    if (value === undefined || value.trim() === "") return undefined;
    const wait = Number(value.trim());
    if (!Number.isInteger(wait) || wait < 0 || wait > MAX_SHADOW_VERDICT_WAIT_MS) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        ENVIRONMENT.shadowVerdictWaitMs,
        `whole milliseconds, 0 to ${MAX_SHADOW_VERDICT_WAIT_MS}`,
      );
    }
    return wait;
  }
}
