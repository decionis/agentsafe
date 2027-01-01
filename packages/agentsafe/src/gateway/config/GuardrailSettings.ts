import { isAbsolute } from "node:path";
import { GUARDRAIL_ID, GUARDRAIL_VERSION } from "../../guardrail/BedrockGuardrailProvider.js";
import {
  DEFAULT_GUARDRAIL_MAX_CHARS,
  DEFAULT_GUARDRAIL_TIMEOUT_MS,
} from "../../guardrail/GuardrailCheck.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import { AWS_REGION } from "./GatewayTerms.js";
import type { GuardrailConfig } from "./SectionTypes.js";
import type { Resolve } from "./SettingLayers.js";

/** An IAM role ARN in any partition. */
const AWS_ROLE_ARN = /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/;

/** The content guardrail the gateway asks before the authority. */
export class GuardrailSettings {
  public static guardrail(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): GuardrailConfig | null {
    return GuardrailSettings.checked(
      resolve<string | null>(
        "guardrail.provider",
        [
          {
            source: "environment",
            raw: env[ENVIRONMENT.guardrailProvider]?.trim().toLowerCase(),
          },
          { source: "file", raw: file?.guardrail?.provider },
        ],
        null,
      ),
      resolve<string | null>(
        "guardrail.guardrailId",
        [
          { source: "environment", raw: env[ENVIRONMENT.guardrailId]?.trim() },
          { source: "file", raw: file?.guardrail?.guardrailId },
        ],
        null,
      ),
      resolve<string | null>(
        "guardrail.guardrailVersion",
        [
          { source: "environment", raw: env[ENVIRONMENT.guardrailVersion]?.trim() },
          { source: "file", raw: file?.guardrail?.guardrailVersion },
        ],
        null,
      ),
      resolve<string | null>(
        "guardrail.region",
        [
          { source: "environment", raw: env[ENVIRONMENT.guardrailRegion]?.trim() },
          { source: "file", raw: file?.guardrail?.region },
        ],
        null,
      ),
      file?.guardrail?.webIdentity ?? null,
      file?.guardrail?.timeoutMs ?? DEFAULT_GUARDRAIL_TIMEOUT_MS,
      file?.guardrail?.maxChars ?? DEFAULT_GUARDRAIL_MAX_CHARS,
    );
  }

  /**
   * The guardrail `AGENTSAFE_GUARDRAIL_*` names on its own, for a process with
   * no configuration file (`agentsafe mcp`): the same settings, held to the
   * same rules, with the default bounds. Null when none is set.
   */
  public static environmentGuardrail(
    env: Readonly<Record<string, string | undefined>>,
  ): GuardrailConfig | null {
    const read = (name: string): string | null => {
      const value = env[name]?.trim();
      return value === undefined || value === "" ? null : value;
    };
    return GuardrailSettings.checked(
      read(ENVIRONMENT.guardrailProvider)?.toLowerCase() ?? null,
      read(ENVIRONMENT.guardrailId),
      read(ENVIRONMENT.guardrailVersion),
      read(ENVIRONMENT.guardrailRegion),
      null,
      DEFAULT_GUARDRAIL_TIMEOUT_MS,
      DEFAULT_GUARDRAIL_MAX_CHARS,
    );
  }

  /**
   * The guardrail, when one is named. A provider without its guardrail, or a
   * guardrail without a provider, is refused rather than run half-configured:
   * an operator who asked for a guardrail must not get a gateway without one.
   */
  private static checked(
    provider: string | null,
    guardrailId: string | null,
    guardrailVersion: string | null,
    region: string | null,
    webIdentity: { readonly roleArn: string; readonly tokenFile: string } | null,
    timeoutMs: number,
    maxChars: number,
  ): GuardrailConfig | null {
    if (
      provider === null &&
      guardrailId === null &&
      guardrailVersion === null &&
      region === null &&
      webIdentity === null
    ) {
      return null;
    }
    if (provider !== "aws-bedrock") {
      throw new GatewayConfigError("CONFIG_INVALID", "guardrail.provider", "aws-bedrock");
    }
    if (guardrailId === null || !GUARDRAIL_ID.test(guardrailId)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "guardrail.guardrailId",
        "a guardrail id or ARN",
      );
    }
    if (guardrailVersion === null || !GUARDRAIL_VERSION.test(guardrailVersion)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "guardrail.guardrailVersion",
        "a published version number or DRAFT",
      );
    }
    if (region !== null && !AWS_REGION.test(region)) {
      throw new GatewayConfigError("CONFIG_INVALID", "guardrail.region", "an AWS region");
    }
    if (webIdentity !== null) {
      if (!AWS_ROLE_ARN.test(webIdentity.roleArn)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "guardrail.webIdentity.roleArn",
          "an IAM role ARN",
        );
      }
      if (!isAbsolute(webIdentity.tokenFile)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "guardrail.webIdentity.tokenFile",
          "an absolute path",
        );
      }
    }
    return {
      provider,
      guardrailId,
      guardrailVersion,
      region,
      webIdentity:
        webIdentity === null
          ? null
          : { roleArn: webIdentity.roleArn, tokenFile: webIdentity.tokenFile },
      timeoutMs,
      maxChars,
    };
  }
}
