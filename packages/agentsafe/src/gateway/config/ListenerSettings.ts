import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import type { GatewayFlags } from "./GatewayConfigTypes.js";
import { DEFAULT_LISTEN } from "./GatewayTerms.js";
import { parseInteger, parseListen, type Resolve } from "./SettingLayers.js";

/** Where the gateway listens. */
export class ListenerSettings {
  public static listen(
    flags: GatewayFlags,
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): { readonly host: string; readonly port: number } {
    // The listener: a flag names a port, a variable or the file a host:port.
    const listenFromFlag =
      flags.listen !== undefined
        ? parseListen(flags.listen, "--listen")
        : flags.port !== undefined
          ? { host: DEFAULT_LISTEN.host, port: flags.port }
          : undefined;
    const listenFromEnv =
      env[ENVIRONMENT.listen] !== undefined
        ? parseListen(env[ENVIRONMENT.listen] ?? "", ENVIRONMENT.listen)
        : env[ENVIRONMENT.port] !== undefined
          ? {
              host: DEFAULT_LISTEN.host,
              port: parseInteger(env[ENVIRONMENT.port], ENVIRONMENT.port, 65_535) ?? 0,
            }
          : undefined;
    return resolve<{ host: string; port: number }>(
      "listen",
      [
        { source: "flag", raw: listenFromFlag },
        { source: "environment", raw: listenFromEnv },
        {
          source: "file",
          raw:
            file?.gateway?.listen === undefined
              ? undefined
              : parseListen(file.gateway.listen, "gateway.listen"),
        },
      ],
      { ...DEFAULT_LISTEN },
    );
  }
}
