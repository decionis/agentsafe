import { isAbsolute } from "node:path";
import type { z } from "zod";
import type { OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import { EgressPolicy } from "../../egress/EgressPolicy.js";
import type { GatewayConfig, GatewayFlags } from "./GatewayConfigTypes.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { ENVIRONMENT } from "./GatewayEnvironment.js";
import type { GatewayFile, UpstreamTokenSchema } from "./GatewayFileSchema.js";
import { MAX_BODY_BYTES } from "./GatewayTerms.js";
import { parseBoolean, parseInteger, type Resolve } from "./SettingLayers.js";
import { authorityUrl, checkedUpstreamUrl, credentialHeaderAllowed } from "./UpstreamRules.js";

const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;

/** Where the gateway forwards to, and whether someone else runs it for a tenant. */
export interface UpstreamTarget {
  readonly url: string;
  readonly insecure: boolean;
  readonly publicOnly: boolean;
  readonly hosted: boolean;
}

/** The upstream authorized requests go to, and what the gateway presents to it. */
export class UpstreamSettings {
  /**
   * The upstream is where authorized requests go. TLS is the default; a
   * loopback address may be plain, and anything else may be plain only when
   * the configuration says the network protects that hop.
   */
  public static target(
    flags: GatewayFlags,
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): UpstreamTarget {
    const upstreamRaw = resolve<string | null>(
      "upstream",
      [
        { source: "flag", raw: flags.upstream },
        { source: "environment", raw: env[ENVIRONMENT.upstream] },
        { source: "file", raw: file?.gateway?.upstream },
      ],
      null,
    );
    if (upstreamRaw === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        "upstream",
        "--upstream, AGENTSAFE_UPSTREAM or gateway.upstream",
      );
    }
    const upstreamInsecure = resolve(
      "upstream.insecure",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.upstreamInsecure], ENVIRONMENT.upstreamInsecure),
        },
        { source: "file", raw: file?.gateway?.upstreamInsecure },
      ],
      false,
    );
    const upstreamUrl = checkedUpstreamUrl(upstreamRaw, upstreamInsecure, "upstream");
    const hosted = resolve(
      "hosted",
      [
        {
          source: "environment",
          raw: parseBoolean(env[ENVIRONMENT.hosted], ENVIRONMENT.hosted),
        },
        { source: "file", raw: file?.gateway?.hosted },
      ],
      false,
    );
    // A hosted gateway's upstream is its tenant's choice, so it is public-only
    // whatever else says; the setting is still read, so a bad value is named.
    const upstreamPublicOnly =
      resolve(
        "upstream.publicOnly",
        [
          {
            source: "environment",
            raw: parseBoolean(env[ENVIRONMENT.upstreamPublicOnly], ENVIRONMENT.upstreamPublicOnly),
          },
          { source: "file", raw: file?.gateway?.upstreamPublicOnly },
        ],
        false,
      ) || hosted;
    // A public-only upstream is reached over TLS at a public name, or not at
    // all. An address written as the host is checked here, because connecting
    // to one resolves nothing, so the guarded egress's address check never runs.
    if (upstreamPublicOnly) {
      const host = new URL(upstreamUrl).hostname;
      if (!upstreamUrl.startsWith("https:")) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "upstream",
          "a public-only upstream must be https",
        );
      }
      if (EgressPolicy.isLoopbackHost(host) || EgressPolicy.hostAddressRefused(host, true)) {
        throw new GatewayConfigError(
          "CONFIG_INVALID",
          "upstream",
          "a public-only upstream must name a public host",
        );
      }
    }
    return {
      url: upstreamUrl,
      insecure: upstreamInsecure,
      publicOnly: upstreamPublicOnly,
      hosted,
    };
  }

  /**
   * The upstream credential the gateway presents, from the environment or
   * the file: a header and the file holding its value, both or neither. The
   * header is one a credential can travel in without the gateway setting or
   * dropping it, and never one whose value reaches the authority.
   */
  public static credential(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    principalHeader: string | null,
    resolve: Resolve,
  ): { readonly header: string; readonly file: string } | null {
    const header = resolve<string | null>(
      "upstream.credential.header",
      [
        {
          source: "environment",
          raw: env[ENVIRONMENT.upstreamCredentialHeader]?.trim() || undefined,
        },
        { source: "file", raw: file?.gateway?.upstreamCredential?.header },
      ],
      null,
    );
    const path = resolve<string | null>(
      "upstream.credential.file",
      [
        {
          source: "environment",
          raw: env[ENVIRONMENT.upstreamCredentialFile]?.trim() || undefined,
        },
        { source: "file", raw: file?.gateway?.upstreamCredential?.file },
      ],
      null,
    );
    if (header === null && path === null) return null;
    if (header === null || path === null) {
      throw new GatewayConfigError(
        "CONFIG_MISSING",
        header === null ? ENVIRONMENT.upstreamCredentialHeader : ENVIRONMENT.upstreamCredentialFile,
        "an upstream credential needs its header and the file holding its value",
      );
    }
    const name = header.toLowerCase();
    if (!credentialHeaderAllowed(name, principalHeader)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.credential.header",
        "a header the gateway neither sets nor sends to the authority, such as authorization or x-api-key",
      );
    }
    if (!isAbsolute(path)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.credential.file",
        "an absolute path",
      );
    }
    return { header: name, file: path };
  }

  /**
   * The file holding the gateway's own token, from the environment or the
   * file: an absolute path, or none. The header it travels in is fixed, so
   * nothing about it can collide with what the authority reads.
   */
  public static gatewayToken(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
  ): { readonly file: string } | null {
    const path = resolve<string | null>(
      "upstream.gatewayToken.file",
      [
        { source: "environment", raw: env[ENVIRONMENT.gatewayTokenFile]?.trim() || undefined },
        { source: "file", raw: file?.gateway?.gatewayToken?.file },
      ],
      null,
    );
    if (path === null) return null;
    if (!isAbsolute(path)) {
      throw new GatewayConfigError(
        "CONFIG_INVALID",
        "upstream.gatewayToken.file",
        "an absolute path",
      );
    }
    return { file: path };
  }

  /**
   * A token the gateway mints for an upstream: over https, in place of a
   * credential from a file, and exchanged only where there is an agent's
   * token to exchange whenever a request is sent.
   */
  public static token(
    section: z.infer<typeof UpstreamTokenSchema> | undefined,
    setting: string,
    facts: {
      readonly credential: boolean;
      readonly hosted: boolean;
      readonly identityRequired: boolean;
      readonly allowInsecureLoopback: boolean;
      /** Why this upstream cannot be reached with an exchanged token; null when it can. */
      readonly noExchange: string | null;
    },
  ): OAuthTokenConfig | null {
    if (section === undefined) return null;
    const refuse = (name: string, detail: string): never => {
      throw new GatewayConfigError("CONFIG_INVALID", `${setting}${name}`, detail);
    };
    if (facts.credential) refuse("", "a minted token or a credential from a file, not both");
    if (facts.hosted) refuse("", "a hosted gateway mints no tokens in this release");
    if (section.grant !== "client_credentials") {
      if (!facts.identityRequired) {
        refuse(".grant", `${section.grant} needs identity.required: true, for a token to exchange`);
      }
      if (facts.noExchange !== null) refuse(".grant", facts.noExchange);
    }
    if (section.grant !== "token_exchange" && section.audience !== undefined) {
      refuse(".audience", `token_exchange's parameter; ${section.grant} takes scope`);
    }
    if (section.grant === "on_behalf_of") {
      if (section.resource !== undefined) refuse(".resource", "on_behalf_of takes scope");
      if (section.scope === undefined) {
        refuse(
          ".scope",
          "on_behalf_of needs the upstream's scope, such as api://<upstream>/.default",
        );
      }
    }
    return {
      tokenUrl: authorityUrl(section.tokenUrl, `${setting}.tokenUrl`, facts.allowInsecureLoopback),
      grant: section.grant,
      clientId: section.clientId,
      clientAuth: section.clientAuth,
      keyFile: section.keyFile,
      keyId: section.keyId ?? null,
      algorithm: section.algorithm ?? "ES256",
      certificateThumbprint: section.certificateThumbprint ?? null,
      assertionAudience: section.assertionAudience ?? null,
      scope: section.scope ?? null,
      resource: section.resource ?? null,
      audience: section.audience ?? null,
    };
  }

  /** What the upstream is called, where it runs, and how long and how much the gateway reads of it. */
  public static description(
    env: Readonly<Record<string, string | undefined>>,
    file: GatewayFile | null,
    resolve: Resolve,
    upstreamUrl: string,
    production: boolean,
  ): Pick<GatewayConfig["upstream"], "system" | "environment" | "timeoutMs" | "maxResponseBytes"> {
    return {
      system: resolve(
        "upstream.system",
        [
          { source: "environment", raw: env[ENVIRONMENT.system]?.trim() },
          { source: "file", raw: file?.gateway?.system },
        ],
        new URL(upstreamUrl).host,
      ),
      environment: resolve(
        "upstream.environment",
        [
          { source: "environment", raw: env[ENVIRONMENT.environment]?.trim() },
          { source: "file", raw: file?.gateway?.environment },
        ],
        production ? "production" : "local",
      ),
      timeoutMs: resolve(
        "upstream.timeoutMs",
        [
          {
            source: "environment",
            raw: parseInteger(
              env[ENVIRONMENT.upstreamTimeoutMs],
              ENVIRONMENT.upstreamTimeoutMs,
              120_000,
            ),
          },
          { source: "file", raw: file?.gateway?.upstreamTimeoutMs },
        ],
        DEFAULT_UPSTREAM_TIMEOUT_MS,
      ),
      maxResponseBytes: MAX_BODY_BYTES,
    };
  }
}
