import type { EscalationConfig, VerificationMethod } from "../../config/ExecutorConfig.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { AuthorityKind, GatewayMode } from "./GatewayTerms.js";
import { parseBoolean, parseMethods, type Resolve } from "./SettingLayers.js";

/** Who resolves an `ESCALATE`, and how they are verified. */
export class EscalationSettings {
  /**
   * How an `ESCALATE` is resolved, in the executor's own shape. Managed is
   * the gateway's default when Presence is configured at all: Decionis
   * orchestrates the ceremony and this process holds no Presence credential.
   * Direct is available for a deployment that already holds one.
   */
  public static escalation(
    file: GatewayFile | null,
    env: Readonly<Record<string, string | undefined>>,
    mode: GatewayMode,
    kind: AuthorityKind,
    resolve: Resolve,
  ): EscalationConfig {
    const managed = resolve(
      "presence.managed",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.presenceManaged], ENVIRONMENT.presenceManaged),
        },
        { source: "file", raw: file?.presence?.managed },
      ],
      false,
    );
    const approverId = resolve<string | null>(
      "presence.approverId",
      [
        { source: "environment", raw: env[ENVIRONMENT.presenceApproverId]?.trim() },
        { source: "file", raw: file?.presence?.approverId },
      ],
      null,
    );
    if (!managed) {
      if (approverId !== null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "presence.approverId",
          "without presence.managed: true",
        );
      }
      return { mode: "NONE" };
    }
    if (mode === "SHADOW") {
      throw new GatewayConfigError("CONFIG_INVALID", "presence.managed", "shadow never escalates");
    }
    if (kind === "LOCAL") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "presence.managed",
        "the demo authority holds; it orchestrates nothing",
      );
    }
    const level = resolve<"STANDARD" | "HIGH_CONFIDENCE">(
      "presence.level",
      [
        {
          source: "environment",
          raw: EscalationSettings.level(env[ENVIRONMENT.presenceLevel], ENVIRONMENT.presenceLevel),
        },
        { source: "file", raw: EscalationSettings.level(file?.presence?.level, "presence.level") },
      ],
      "STANDARD",
    );
    const methods = resolve<readonly VerificationMethod[]>(
      "presence.methods",
      [
        {
          source: "environment",
          raw: parseMethods(env[ENVIRONMENT.presenceMethods], ENVIRONMENT.presenceMethods),
        },
        {
          source: "file",
          raw:
            file?.presence?.methods === undefined
              ? undefined
              : file.presence.methods.map((entry) => entry.toUpperCase() as VerificationMethod),
        },
      ],
      ["WEBAUTHN"],
    );
    return {
      mode: "MANAGED",
      approverId,
      approverRole: resolve<string | null>(
        "presence.approverRole",
        [
          { source: "environment", raw: env[ENVIRONMENT.presenceApproverRole]?.trim() },
          { source: "file", raw: file?.presence?.approverRole },
        ],
        null,
      ),
      requirements: { methods, level },
    };
  }

  private static level(
    value: string | undefined,
    setting: string,
  ): "STANDARD" | "HIGH_CONFIDENCE" | undefined {
    if (value === undefined) return undefined;
    const upper = value.trim().toUpperCase();
    if (upper === "STANDARD" || upper === "HIGH_CONFIDENCE") return upper;
    throw new GatewayConfigError("CONFIG_INVALID", setting, "STANDARD or HIGH_CONFIDENCE");
  }
}
