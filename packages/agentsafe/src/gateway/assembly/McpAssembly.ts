import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { McpProfileError, McpToolProfile } from "@decionis/agent-safe-pipeline";
import { MAX_MESSAGE_BYTES } from "../../adapters/mcp/McpJsonRpc.js";
import { McpSessionSeal } from "../../adapters/mcp/McpSessionSeal.js";
import type { OAuthTokenSource } from "../../credential/OAuthTokenSource.js";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GuardedFetch } from "../../egress/GuardedFetch.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import type { SecretStore } from "../../secrets/SecretStore.js";
import {
  GatewayConfigError,
  MCP_SESSION_KEY_SECRET,
  MCP_UPSTREAM_CREDENTIAL_SECRET,
  type GatewayConfig,
} from "../GatewayConfig.js";
import type { GatewayDependencies } from "../GatewayContract.js";

/** What `/mcp` is built from, read at start: see `McpAssembly.parts`. */
export interface McpParts {
  readonly profile: McpToolProfile;
  readonly egress: GuardedFetch;
  readonly credential: { readonly header: string; readonly value: () => string } | null;
  /** What mints the MCP server's access token, when the gateway does. */
  readonly tokens: OAuthTokenSource | null;
  /** What session ids are sealed with, when sessions are shared between processes. */
  readonly seal: McpSessionSeal | null;
}

/** Reads what `/mcp` needs from outside the gateway. */
export class McpAssembly {
  /**
   * What `/mcp` needs from outside the gateway, read once at start: the
   * profile, the guarded egress sealed to the MCP server's origin, and the
   * credential presented to it. Null when the configuration has no `mcp`.
   */
  public static parts(
    config: GatewayConfig,
    dependencies: GatewayDependencies,
    security: SecurityEvents,
    secrets: SecretStore | null,
    tokens: OAuthTokenSource | null,
  ): McpParts | null {
    const settings = config.mcp;
    if (settings === null) return null;
    let profile: McpToolProfile;
    try {
      const bytes = readFileSync(settings.profile);
      // A pinned profile is the one its digest names, or none: a registry
      // edit and the file it names reach a host apart.
      if (
        settings.profileSha256 !== null &&
        createHash("sha256").update(bytes).digest("hex") !== settings.profileSha256
      ) {
        throw new McpProfileError("MCP_PROFILE_INVALID", "not the file mcp.profileSha256 names");
      }
      profile = McpToolProfile.parse(JSON.parse(bytes.toString("utf8")));
    } catch (error) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.profile",
        error instanceof McpProfileError
          ? error.detail
          : "a readable agent-safe.profile.mcp/1 file",
      );
    }
    const governedAndRead = profile.tools().filter((tool) => settings.reads.includes(tool));
    if (governedAndRead.length > 0) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.read",
        "a tool is either governed by the profile or named as a read, not both",
      );
    }
    const egress = new GuardedFetch({
      policy: new EgressPolicy([
        { origin: new URL(settings.upstream).origin, pathPrefixes: ["/"], ca: null, pins: [] },
      ]),
      events: security,
      maxResponseBytes: 2 * MAX_MESSAGE_BYTES,
      timeoutMs: config.upstream.timeoutMs + 1_000,
      publicOnly: config.upstream.publicOnly,
      reportTls: false,
      ...(dependencies.mcpUpstreamFetch === undefined
        ? {}
        : { transport: dependencies.mcpUpstreamFetch }),
      ...(dependencies.upstreamResolve === undefined
        ? {}
        : { resolve: dependencies.upstreamResolve }),
    });
    const credential =
      settings.credential === null || secrets === null
        ? null
        : {
            header: settings.credential.header,
            // Read at the moment of use, so a rotated file takes effect at once.
            value: () =>
              secrets.get(MCP_UPSTREAM_CREDENTIAL_SECRET).use((value) => value.toString("utf8")),
          };
    // Bound to the tenant and the MCP server, so an id sealed for one opens on no other.
    const seal =
      settings.sessionKeyFile === null || secrets === null
        ? null
        : secrets
            .get(MCP_SESSION_KEY_SECRET)
            .use((key) =>
              McpSessionSeal.fromKey(key, `${config.hostedTenant ?? ""}\n${settings.upstream}`),
            );
    return { profile, egress, credential, seal, tokens };
  }
}
