import type { GatewayConfigInput } from "./GatewayConfigTypes.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import { GatewayFileReader } from "./GatewayFileReader.js";
import type { InterceptHost } from "./GatewayFileSchema.js";

/** What `agentsafe intercept` presents to each host it governs. */
export class InterceptHostSettings {
  /** The hosts `intercept.hosts` gives a secret of their own, as the file spells them. */
  public static interceptHosts(file: unknown): Readonly<Record<string, InterceptHost>> {
    return GatewayFileReader.read(file).interceptHosts;
  }

  /**
   * What to load for one governed host with an entry in `intercept.hosts`:
   * the file and environment as they are, with that host's secrets in place
   * of any the gateway was given for its one upstream.
   */
  public static forInterceptHost(
    input: GatewayConfigInput,
    host: InterceptHost,
  ): GatewayConfigInput {
    const file = input.file as { readonly gateway?: Record<string, unknown> };
    return {
      ...input,
      env: {
        ...input.env,
        [ENVIRONMENT.upstreamCredentialHeader]: undefined,
        [ENVIRONMENT.upstreamCredentialFile]: undefined,
        [ENVIRONMENT.gatewayTokenFile]: undefined,
      },
      file: {
        ...file,
        gateway: {
          ...file.gateway,
          upstreamCredential: host.upstreamCredential,
          upstreamToken: host.upstreamToken,
          gatewayToken: host.gatewayToken,
        },
      },
    };
  }
}
