import { isAbsolute } from "node:path";
import { parseTarget, type ContainmentTarget } from "../../containment/ContainmentProbe.js";
import type { GatewayConfig } from "./GatewayConfigTypes.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { Resolve } from "./SettingLayers.js";

/** What a containment probe or an acceptance run of this gateway is given. */
export class AcceptanceSettings {
  /**
   * An acceptance run's key and operator token, from the environment or the
   * file: both or neither, each an absolute path. One without the other is
   * refused, because a key with no way to ask for a run signs nothing, and a
   * token with nothing to sign opens runs that cannot close.
   */
  public static acceptance(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): GatewayConfig["acceptance"] {
    const path = (name: string, environment: string, fromFile: string | undefined) =>
      resolve<string | null>(
        name,
        [
          { source: "environment", raw: env[environment]?.trim() || undefined },
          { source: "file", raw: fromFile },
        ],
        null,
      );
    const key = path(
      "acceptance.key.file",
      ENVIRONMENT.acceptanceKeyFile,
      file?.acceptance?.key?.file,
    );
    const token = path(
      "acceptance.operatorToken.file",
      ENVIRONMENT.acceptanceTokenFile,
      file?.acceptance?.operatorToken?.file,
    );
    if (key === null && token === null) return null;
    for (const [name, value] of [
      ["acceptance.key.file", key],
      ["acceptance.operatorToken.file", token],
    ] as const) {
      if (value === null) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          name,
          "both acceptance.key and acceptance.operatorToken, or neither",
        );
      }
      if (!isAbsolute(value))
        throw new GatewayConfigError("CONFIG_INVALID", name, "an absolute path");
    }
    return {
      key: { file: key! },
      operatorToken: { file: token! },
      kid: resolve<string | null>(
        "acceptance.kid",
        [{ source: "file", raw: file?.acceptance?.kid }],
        null,
      ),
    };
  }

  public static containment(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): readonly ContainmentTarget[] {
    return AcceptanceSettings.containmentTargets(
      resolve<readonly string[] | null>(
        "containment.targets",
        [
          {
            source: "environment",
            raw: env[ENVIRONMENT.containmentTargets]
              ?.split(",")
              .map((value) => value.trim())
              .filter((value) => value !== ""),
          },
          { source: "file", raw: file?.containment?.targets },
        ],
        null,
      ) ?? [],
    );
  }

  /** Each declared containment target as `name=host:port`, refused by setting when it is not one. */
  private static containmentTargets(values: readonly string[]): readonly ContainmentTarget[] {
    if (values.length > 64) {
      throw new GatewayConfigError("CONFIG_INVALID", "containment.targets", "at most 64 targets");
    }
    return values.map((value) => {
      try {
        return parseTarget(value);
      } catch {
        throw new GatewayConfigError("CONFIG_INVALID", "containment.targets", "name=host:port");
      }
    });
  }
}
