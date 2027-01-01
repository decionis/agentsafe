import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { GatewayConfig, GatewayFlags } from "./GatewayConfigTypes.js";
import type { OutputFormat } from "./GatewayTerms.js";
import type { Resolve } from "./SettingLayers.js";

/** What the gateway writes: its lines on the terminal, and its evidence. */
export class OutputSettings {
  public static output(
    flags: GatewayFlags,
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    production: boolean,
    resolve: Resolve,
  ): GatewayConfig["output"] {
    const verbose = resolve(
      "output.verbose",
      [
        { source: "flag", raw: flags.verbose === true ? true : undefined },
        {
          source: "environment",
          raw:
            env[ENVIRONMENT.logLevel] === undefined
              ? undefined
              : env[ENVIRONMENT.logLevel]?.trim().toLowerCase() === "debug",
        },
        { source: "file", raw: file?.output?.verbose },
      ],
      false,
    );
    const format = resolve<OutputFormat>(
      "output.format",
      [
        { source: "flag", raw: flags.json === true ? "JSON" : undefined },
        {
          source: "environment",
          raw:
            env[ENVIRONMENT.logFormat] === undefined
              ? undefined
              : env[ENVIRONMENT.logFormat]?.trim().toLowerCase() === "json"
                ? "JSON"
                : "HUMAN",
        },
        {
          source: "file",
          raw:
            file?.output?.format === undefined
              ? undefined
              : file.output.format === "json"
                ? "JSON"
                : "HUMAN",
        },
      ],
      production ? "JSON" : "HUMAN",
    );
    return { format, verbose };
  }

  public static evidence(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): GatewayConfig["evidence"] {
    return {
      enabled: resolve(
        "evidence.enabled",
        [{ source: "file", raw: file?.evidence?.enabled }],
        true,
      ),
      journalDir: resolve<string | null>(
        "evidence.journalDir",
        [
          { source: "environment", raw: env[ENVIRONMENT.evidenceDir]?.trim() },
          { source: "file", raw: file?.evidence?.journalDir },
        ],
        null,
      ),
      observer: resolve<string | null>(
        "evidence.observer",
        [{ source: "file", raw: file?.evidence?.observer }],
        null,
      ),
    };
  }
}
