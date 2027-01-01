import type { OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import type { IdentityProvider } from "../../identity/AgentIdentity.js";
import { entraKeysUrl, isEntraScope, isEntraTokenUrl } from "../../identity/EntraTokens.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import type { IdentitySection } from "./GatewayFileSchema.js";
import type { McpOAuthConfig } from "./SectionTypes.js";
import { authorityUrl } from "./UpstreamRules.js";

/** An identity provider whose agents this gateway knows, and where its keys are. */
export interface AgentIssuerConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly jwksFile: string | null;
  readonly jwksUrl: string | null;
  readonly agentClaim: string;
  readonly agentToken: { readonly claim: string; readonly value: string } | null;
  readonly clientClaim: string | null;
  readonly provider: IdentityProvider | null;
}

export interface AgentIdentityConfig {
  readonly required: boolean;
  readonly issuers: readonly AgentIssuerConfig[];
  /** The agents file (`agent-safe.agents/1`), read on every request. */
  readonly agents: string;
}

/** Claims any token of the issuer's carries, so none of them can say whose kind of token it is. */
const UNMARKING_CLAIMS: ReadonlySet<string> = new Set([
  "iss",
  "aud",
  "sub",
  "act",
  "exp",
  "iat",
  "nbf",
  "jti",
]);

/** Which agents may ask, and the rules of the identity providers that vouch for them. */
export class IdentitySettings {
  /**
   * Who may ask. Issuers and the agents file come together, and requiring an
   * identity needs both: a gateway never claims to check what it cannot.
   */
  public static identity(
    section: IdentitySection | null,
    facts: {
      readonly hosted: boolean;
      readonly acceptance: boolean;
      readonly allowInsecureLoopback: boolean;
    },
  ): AgentIdentityConfig | null {
    const issuers = section?.issuers;
    const agents = section?.agents;
    if (section === null || (!section.required && issuers === undefined && agents === undefined)) {
      return null;
    }
    if (issuers === undefined || agents === undefined) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        issuers === undefined ? "identity.issuers" : "identity.agents",
        "an agent's token is checked against its issuer's keys and the agents file: name both",
      );
    }
    if (facts.hosted) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "identity.issuers",
        "a hosted gateway does not verify agents' tokens in this release",
      );
    }
    if (facts.acceptance) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "acceptance",
        "an acceptance run presents no agent token: run it on a gateway without identity.issuers",
      );
    }
    const seen = new Set<string>();
    return {
      required: section.required,
      agents,
      issuers: issuers.map((issuer, index) => {
        const setting = `identity.issuers[${String(index)}]`;
        if (seen.has(issuer.issuer)) {
          throw new GatewayConfigError("CONFIG_INVALID", `${setting}.issuer`, "given twice");
        }
        seen.add(issuer.issuer);
        const providerKeys =
          issuer.provider === undefined ? null : IdentitySettings.entraKeys(issuer, setting);
        const jwksUrl =
          issuer.jwksUrl ??
          (issuer.jwksFile === undefined ? (providerKeys ?? undefined) : undefined);
        if (issuer.jwksFile === undefined && jwksUrl === undefined) {
          throw new GatewayConfigError(
            "CONFIG_MISSING",
            `${setting}.jwksFile`,
            "jwksFile or jwksUrl: the identity provider's keys",
          );
        }
        if (issuer.agentClaim === "act") {
          throw new GatewayConfigError(
            "CONFIG_INVALID",
            `${setting}.agentClaim`,
            "a delegated token's act is always read; name the claim of the agent's own token",
          );
        }
        const agentClaim = issuer.agentClaim ?? "sub";
        if (agentClaim !== "sub" && issuer.agentToken === undefined) {
          throw new GatewayConfigError(
            "CONFIG_MISSING",
            `${setting}.agentToken`,
            `people's tokens can carry ${agentClaim} too: name the claim and value only an agent's own token has`,
          );
        }
        if (issuer.clientClaim !== undefined && UNMARKING_CLAIMS.has(issuer.clientClaim)) {
          throw new GatewayConfigError(
            "CONFIG_INVALID",
            `${setting}.clientClaim`,
            "a claim that names the client, such as client_id or azp",
          );
        }
        if (issuer.clientClaim !== undefined && issuer.agentToken === undefined) {
          throw new GatewayConfigError(
            "CONFIG_MISSING",
            `${setting}.agentToken`,
            "with clientClaim, name the claim and value only an application's own token has, or its token reads as a person's",
          );
        }
        const mark = issuer.agentToken?.claim;
        if (mark !== undefined && (UNMARKING_CLAIMS.has(mark) || mark === agentClaim)) {
          throw new GatewayConfigError(
            "CONFIG_INVALID",
            `${setting}.agentToken`,
            `${mark} is in people's tokens as well, so it marks nothing`,
          );
        }
        return {
          issuer: issuer.issuer,
          audience: issuer.audience,
          jwksFile: issuer.jwksFile ?? null,
          jwksUrl:
            jwksUrl === undefined
              ? null
              : authorityUrl(jwksUrl, `${setting}.jwksUrl`, facts.allowInsecureLoopback),
          agentClaim,
          agentToken: issuer.agentToken ?? null,
          clientClaim: issuer.clientClaim ?? null,
          provider: issuer.provider ?? null,
        };
      }),
    };
  }

  /**
   * What Entra's rules ask of the settings that use its tokens. On-behalf-of
   * sends the agent's token to the token endpoint, so every token the gateway
   * admits must be that tenant's, and for the client that asks.
   */
  public static checkEntra(
    identity: AgentIdentityConfig | null,
    uses: {
      readonly upstreamToken: OAuthTokenConfig | null;
      readonly mcp: {
        readonly token?: OAuthTokenConfig | null;
        readonly oauth?: McpOAuthConfig | null;
      } | null;
    },
  ): void {
    const issuers = identity?.issuers ?? [];
    const only = issuers.length === 1 ? issuers[0] : undefined;
    for (const [setting, token] of [
      ["gateway.upstreamToken", uses.upstreamToken],
      ["mcp.upstreamToken", uses.mcp?.token ?? null],
    ] as const) {
      if (token?.grant !== "on_behalf_of") continue;
      const refuse = (name: string, detail: string): never => {
        throw new GatewayConfigError("CONFIG_INVALID", `${setting}.${name}`, detail);
      };
      if (only?.provider !== "entra") {
        return refuse(
          "grant",
          "on_behalf_of sends agents' tokens to Entra: identity.issuers must be one issuer, with provider entra",
        );
      }
      if (token.clientId !== only.audience) {
        refuse("clientId", "the client agents' tokens are for: the same as the issuer's audience");
      }
      if (!isEntraTokenUrl(token.tokenUrl, only.issuer)) {
        refuse("tokenUrl", "the same tenant's: https://<host>/<tenant id>/oauth2/v2.0/token");
      }
    }
    const entra = issuers.filter(({ provider }) => provider === "entra");
    for (const scope of entra.length === 0 ? [] : (uses.mcp?.oauth?.scopes ?? [])) {
      if (!entra.some(({ audience }) => isEntraScope(scope, audience))) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "mcp.oauth.scopes",
          "a scope of the gateway's own registration: its name, or api://<the gateway's client id>/<name>",
        );
      }
    }
  }

  /** Where an Entra tenant's keys are, once its entry says nothing the provider's own rules decide. */
  private static entraKeys(
    issuer: {
      readonly issuer: string;
      readonly agentClaim?: string | undefined;
      readonly agentToken?: unknown;
      readonly clientClaim?: string | undefined;
      readonly jwksUrl?: string | undefined;
    },
    setting: string,
  ): string {
    for (const name of ["agentClaim", "agentToken", "clientClaim", "jwksUrl"] as const) {
      if (issuer[name] !== undefined) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          `${setting}.${name}`,
          name === "jwksUrl"
            ? "provider entra finds the tenant's own keys: leave it out, or name a jwksFile"
            : "provider entra says which claims name the agent and the person: leave it out",
        );
      }
    }
    const keys = entraKeysUrl(issuer.issuer);
    if (keys === null) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        `${setting}.issuer`,
        "one tenant's v2.0 issuer, https://login.microsoftonline.com/<tenant id>/v2.0: set requestedAccessTokenVersion to 2 on the gateway's app registration",
      );
    }
    return keys;
  }
}
