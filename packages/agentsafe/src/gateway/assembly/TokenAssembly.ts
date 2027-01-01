import { OAuthTokenSource, type OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GuardedFetch } from "../../egress/GuardedFetch.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import { SecretError, type SecretStore } from "../../secrets/SecretStore.js";
import {
  GatewayConfigError,
  MCP_UPSTREAM_CLIENT_KEY_SECRET,
  UPSTREAM_CLIENT_KEY_SECRET,
  type GatewayConfig,
} from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";

/** How long the gateway waits for a token server. */
const TOKEN_TIMEOUT_MS = 10_000;

/** What mints the access tokens the gateway presents upstream, where it exchanges the agent's. */
export interface TokenSources {
  readonly upstream: OAuthTokenSource | null;
  readonly mcp: OAuthTokenSource | null;
}

/** Builds the token sources, each over a guarded egress sealed to its token server. */
export class TokenAssembly {
  public static async sources(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    secrets: SecretStore | null,
    clock: () => number,
  ): Promise<TokenSources> {
    const tokensOf = (
      token: OAuthTokenConfig | null | undefined,
      secret: typeof UPSTREAM_CLIENT_KEY_SECRET | typeof MCP_UPSTREAM_CLIENT_KEY_SECRET,
    ): OAuthTokenSource | null => {
      if (token == null) return null;
      if (secrets === null || !secrets.has(secret)) {
        throw new SecretError("CONFIG_SECRET_MISSING", secret);
      }
      const egress = new GuardedFetch({
        policy: new EgressPolicy([
          { origin: new URL(token.tokenUrl).origin, pathPrefixes: ["/"], ca: null, pins: [] },
        ]),
        events: security,
        maxResponseBytes: 64 * 1024,
        ...(dependencies.tokenFetch === undefined ? {} : { transport: dependencies.tokenFetch }),
      });
      // The key is read at each use, so a rotated file takes effect at once.
      return new OAuthTokenSource(
        token,
        () => secrets.get(secret),
        egress.fetch,
        clock,
        TOKEN_TIMEOUT_MS,
        () => egress.close(),
      );
    };
    // Each key is used once here, so one that cannot sign refuses the gateway.
    const checked = async (tokens: OAuthTokenSource | null, setting: string) => {
      try {
        await tokens?.check();
      } catch {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `${setting}.keyFile`,
          "a PKCS #8 private key of the algorithm named",
        );
      }
      return tokens;
    };
    const upstreamTokens = await checked(
      tokensOf(config.upstream.token, UPSTREAM_CLIENT_KEY_SECRET),
      "gateway.upstreamToken",
    );
    const mcpTokens = await checked(
      tokensOf(config.mcp?.token, MCP_UPSTREAM_CLIENT_KEY_SECRET),
      "mcp.upstreamToken",
    );
    return { upstream: upstreamTokens, mcp: mcpTokens };
  }
}
