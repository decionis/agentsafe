import { isAbsolute } from "node:path";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile } from "./GatewayFileSchema.js";
import { MCP_PATH, type ConfigSource, type GatewayMode } from "./GatewayTerms.js";
import type { McpGatewayConfig, McpOAuthConfig } from "./SectionTypes.js";
import { checkedUpstreamUrl, credentialHeaderAllowed } from "./UpstreamRules.js";
import { UpstreamSettings } from "./UpstreamSettings.js";

const DEFAULT_MCP_SESSIONS = 256;
const DEFAULT_MCP_SESSION_IDLE_SECONDS = 1_800;
const DEFAULT_MCP_SESSION_MAX_AGE_SECONDS = 86_400;

/** `/mcp` on this gateway: its MCP server, and how clients sign in to it. */
export class McpSettings {
  /**
   * The `mcp` section, when there is one. Its upstream follows the gateway
   * upstream's URL rule, and its credential header the same rule as the
   * gateway's; the profile and the credential are files, named absolutely.
   */
  public static mcp(
    file: GatewayFile | null,
    env: Readonly<Record<string, string | undefined>>,
    sources: Record<string, ConfigSource>,
    principalHeader: string | null,
    mode: GatewayMode,
    facts: {
      readonly hosted: boolean;
      readonly identityRequired: boolean;
      readonly allowInsecureLoopback: boolean;
    },
  ): McpGatewayConfig | null {
    const section = file?.mcp;
    sources["mcp"] = section === undefined ? "default" : "file";
    if (section === undefined) return null;
    const upstream = checkedUpstreamUrl(
      section.upstream,
      section.upstreamInsecure ?? false,
      "mcp.upstream",
    );
    if (!isAbsolute(section.profile)) {
      throw new GatewayConfigError("CONFIG_INVALID", "mcp.profile", "an absolute path");
    }
    let credential: McpGatewayConfig["credential"] = null;
    if (section.upstreamCredential !== undefined) {
      const header = section.upstreamCredential.header.toLowerCase();
      if (!credentialHeaderAllowed(header, principalHeader)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstreamCredential.header",
          "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
        );
      }
      if (!isAbsolute(section.upstreamCredential.file)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstreamCredential.file",
          "an absolute path",
        );
      }
      credential = { header, file: section.upstreamCredential.file };
    }
    const forwardHeader = McpSettings.forwardHeader(
      section.forwardHeader,
      principalHeader,
      mode,
      credential,
    );
    // The environment names the key for a host's every tenant; a file names its own.
    const sessionKeyFile =
      env[ENVIRONMENT.mcpSessionKeyFile]?.trim() || section.sessionKeyFile || null;
    if (sessionKeyFile !== null && !isAbsolute(sessionKeyFile)) {
      throw new GatewayConfigError("CONFIG_INVALID", "mcp.sessionKeyFile", "an absolute path");
    }
    const allowedOrigins = (section.allowedOrigins ?? []).map((origin) => {
      let parsed: URL | null = null;
      try {
        parsed = new URL(origin);
      } catch {
        parsed = null;
      }
      if (parsed === null || parsed.origin === "null" || parsed.origin !== origin) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.allowedOrigins",
          "origins as a browser sends them: scheme, host and port, no path",
        );
      }
      return origin;
    });
    const token = UpstreamSettings.token(section.upstreamToken, "mcp.upstreamToken", {
      ...facts,
      credential: credential !== null || forwardHeader !== null,
      // An agent makes its call again to run what was approved, token and all.
      noExchange: null,
    });
    const oauth = McpSettings.oauth(section.oauth, {
      identityRequired: facts.identityRequired,
      forwardHeader: forwardHeader !== null,
    });
    return {
      upstream,
      profile: section.profile,
      reads: [...new Set(section.read ?? [])],
      credential,
      allowedOrigins,
      maxSessions: section.maxSessions ?? DEFAULT_MCP_SESSIONS,
      sessionIdleMs: (section.sessionIdleSeconds ?? DEFAULT_MCP_SESSION_IDLE_SECONDS) * 1_000,
      sessionKeyFile,
      sessionMaxAgeMs:
        (section.sessionMaxAgeSeconds ?? DEFAULT_MCP_SESSION_MAX_AGE_SECONDS) * 1_000,
      forwardHeader,
      ...(token === null ? {} : { token }),
      ...(oauth === null ? {} : { oauth }),
      profileSha256: section.profileSha256 ?? null,
    };
  }

  /** The rules `/mcp` shares with the gateway it is on: a hosted one's replicas, a public-only one's egress. */
  public static checkReach(
    mcp: McpGatewayConfig | null,
    hosted: boolean,
    upstreamPublicOnly: boolean,
  ): void {
    // A hosted gateway runs as replicas behind a balancer that keeps no
    // affinity, so a session must be one any replica can continue.
    if (mcp !== null && hosted && mcp.sessionKeyFile === null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.sessionKeyFile",
        `a hosted gateway's /mcp needs a session key every replica shares (${ENVIRONMENT.mcpSessionKeyFile})`,
      );
    }
    // A public-only gateway reaches its MCP server under the same rule as its upstream.
    if (mcp !== null && upstreamPublicOnly) {
      const host = new URL(mcp.upstream).hostname;
      if (
        !mcp.upstream.startsWith("https:") ||
        EgressPolicy.isLoopbackHost(host) ||
        EgressPolicy.hostAddressRefused(host, true)
      ) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.upstream",
          "a public-only gateway's MCP server must be https at a public host",
        );
      }
    }
  }

  /**
   * The caller's header `/mcp` passes on to the MCP server, when one is
   * named: in shadow only, since in enforcement the gateway holds the
   * server's credential and the agent never does; never beside the
   * gateway's own credential, and never a header the gateway sets or sends
   * to the authority.
   */
  private static forwardHeader(
    named: string | undefined,
    principalHeader: string | null,
    mode: GatewayMode,
    credential: McpGatewayConfig["credential"],
  ): string | null {
    if (named === undefined) return null;
    const header = named.toLowerCase();
    if (mode !== "SHADOW") {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "shadow only: in enforcement the gateway holds the MCP server's credential (mcp.upstreamCredential)",
      );
    }
    if (credential !== null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "the caller's credential or the gateway's, not both",
      );
    }
    if (!credentialHeaderAllowed(header, principalHeader)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
      );
    }
    return header;
  }

  /** `/mcp` as a protected resource: a public address that is this endpoint, with every caller verified. */
  private static oauth(
    section:
      { readonly resource: string; readonly scopes?: readonly string[] | undefined } | undefined,
    facts: { readonly identityRequired: boolean; readonly forwardHeader: boolean },
  ): McpOAuthConfig | null {
    if (section === undefined) return null;
    if (!facts.identityRequired) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "identity.required",
        "mcp.oauth verifies every caller: identity.required true, with its issuers and agents",
      );
    }
    if (facts.forwardHeader) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.forwardHeader",
        "a token issued for this endpoint is never passed on; use mcp.upstreamToken",
      );
    }
    let resource: URL | null = null;
    try {
      resource = new URL(section.resource);
    } catch {
      resource = null;
    }
    const loopback = resource !== null && EgressPolicy.isLoopbackHost(resource.hostname);
    if (
      resource === null ||
      !(resource.protocol === "https:" || (resource.protocol === "http:" && loopback)) ||
      !resource.pathname.endsWith(MCP_PATH) ||
      resource.search !== "" ||
      section.resource.includes("#") ||
      resource.username !== "" ||
      resource.password !== ""
    ) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "mcp.oauth.resource",
        `the address clients use for this endpoint: https, ending in ${MCP_PATH}, with no query or fragment`,
      );
    }
    return { resource: resource.href, scopes: section.scopes ?? [] };
  }
}
