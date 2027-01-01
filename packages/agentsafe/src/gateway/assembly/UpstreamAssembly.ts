import type { OAuthTokenSource } from "../../credential/OAuthTokenSource.js";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GuardedFetch } from "../../egress/GuardedFetch.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import type { SecretStore } from "../../secrets/SecretStore.js";
import { GATEWAY_TOKEN_SECRET, type GatewayConfig } from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";
import { Upstream } from "../Upstream.js";

/** Builds the way to the upstream: its bounds, its credentials and, when public-only, its guard. */
export class UpstreamAssembly {
  public static of(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    secrets: SecretStore | null,
    upstreamTokens: OAuthTokenSource | null,
  ): Upstream {
    // A public-only upstream goes through the guarded egress, sealed to its
    // one origin: every address it resolves to is checked before a socket
    // exists. Its own bounds sit just outside the upstream's, so an answer too
    // large or too slow is still reported the way it always was.
    const upstreamGuard = config.upstream.publicOnly
      ? new GuardedFetch({
          policy: new EgressPolicy([
            {
              origin: new URL(config.upstream.url).origin,
              pathPrefixes: ["/"],
              ca: null,
              pins: [],
            },
          ]),
          events: security,
          maxResponseBytes: config.upstream.maxResponseBytes + 1,
          timeoutMs: config.upstream.timeoutMs + 1_000,
          publicOnly: true,
          // A tenant's TLS is the tenant's to fix: the gateway reports a
          // refused handshake as its own event, which pages no one.
          reportTls: false,
          ...(dependencies.upstreamFetch === undefined
            ? {}
            : { transport: dependencies.upstreamFetch }),
          ...(dependencies.upstreamResolve === undefined
            ? {}
            : { resolve: dependencies.upstreamResolve }),
        })
      : null;
    return new Upstream({
      url: config.upstream.url,
      timeoutMs: config.upstream.timeoutMs,
      maxResponseBytes: config.upstream.maxResponseBytes,
      fetch: upstreamGuard?.fetch ?? dependencies.upstreamFetch ?? fetch,
      hostOnlyCookies: config.hosted,
      sandboxed: config.hosted,
      ...(config.upstream.credential === null || secrets === null
        ? {}
        : {
            credential: {
              header: config.upstream.credential.header,
              // Read at the moment of use, so a rotated file takes effect at once.
              value: () =>
                secrets.get("DOWNSTREAM_CREDENTIAL").use((value) => value.toString("utf8")),
            },
          }),
      ...(upstreamTokens === null ? {} : { tokens: upstreamTokens }),
      ...(config.upstream.gatewayToken === null || secrets === null
        ? {}
        : {
            gatewayToken: () =>
              secrets.get(GATEWAY_TOKEN_SECRET).use((value) => value.toString("utf8")),
          }),
      ...(upstreamGuard === null ? {} : { close: () => upstreamGuard.close() }),
    });
  }
}
