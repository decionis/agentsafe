import { MIN_SESSION_KEY_BYTES } from "../../adapters/mcp/McpSessionSeal.js";
import { OAuthTokenSource, type OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import type { SecurityEvents } from "../../incident/SecurityEvents.js";
import { CompositeSecretStore } from "../../secrets/CompositeSecretStore.js";
import { SecretError, type SecretStore } from "../../secrets/SecretStore.js";
import {
  ACCEPTANCE_KEY_SECRET,
  ACCEPTANCE_TOKEN_SECRET,
  GATEWAY_TOKEN_SECRET,
  MCP_SESSION_KEY_SECRET,
  MCP_UPSTREAM_CLIENT_KEY_SECRET,
  MCP_UPSTREAM_CREDENTIAL_SECRET,
  UPSTREAM_CLIENT_KEY_SECRET,
  type GatewayConfig,
} from "../GatewayConfig.js";
import { Upstream } from "../Upstream.js";

/** Opens the secrets a gateway's configuration names, and refuses one it could not use. */
export class SecretAssembly {
  /** The store the configuration's files are opened into. */
  public static open(
    config: GatewayConfig,
    env: Readonly<Record<string, string | undefined>>,
    security: SecurityEvents,
  ): SecretStore {
    const sendable = (value: Buffer): boolean => Upstream.isHeaderValue(value.toString("utf8"));
    const signsFor =
      (token: OAuthTokenConfig | null | undefined) =>
      (value: Buffer): boolean =>
        token == null || OAuthTokenSource.accepts(token, value);
    // The upstream credential, the gateway token and an acceptance run's key
    // and token are opened from the files the configuration names, and from
    // nowhere else: never a value in the environment.
    const { credential, gatewayToken } = config.upstream;
    const { acceptance } = config;
    const secretEnvironment = {
      ...env,
      ...(credential === null
        ? {}
        : { DOWNSTREAM_CREDENTIAL: undefined, DOWNSTREAM_CREDENTIAL_FILE: credential.file }),
      ...(config.mcp?.credential == null
        ? {}
        : {
            [MCP_UPSTREAM_CREDENTIAL_SECRET]: undefined,
            [`${MCP_UPSTREAM_CREDENTIAL_SECRET}_FILE`]: config.mcp.credential.file,
          }),
      ...(config.upstream.token === undefined
        ? {}
        : {
            [UPSTREAM_CLIENT_KEY_SECRET]: undefined,
            [`${UPSTREAM_CLIENT_KEY_SECRET}_FILE`]: config.upstream.token.keyFile,
          }),
      ...(config.mcp?.token == null
        ? {}
        : {
            [MCP_UPSTREAM_CLIENT_KEY_SECRET]: undefined,
            [`${MCP_UPSTREAM_CLIENT_KEY_SECRET}_FILE`]: config.mcp.token.keyFile,
          }),
      ...(config.mcp?.sessionKeyFile == null
        ? {}
        : {
            [MCP_SESSION_KEY_SECRET]: undefined,
            [`${MCP_SESSION_KEY_SECRET}_FILE`]: config.mcp.sessionKeyFile,
          }),
      ...(gatewayToken === null
        ? {}
        : {
            [GATEWAY_TOKEN_SECRET]: undefined,
            [`${GATEWAY_TOKEN_SECRET}_FILE`]: gatewayToken.file,
          }),
      ...(acceptance === null
        ? {}
        : {
            [ACCEPTANCE_KEY_SECRET]: undefined,
            [`${ACCEPTANCE_KEY_SECRET}_FILE`]: acceptance.key.file,
            [ACCEPTANCE_TOKEN_SECRET]: undefined,
            [`${ACCEPTANCE_TOKEN_SECRET}_FILE`]: acceptance.operatorToken.file,
          }),
    };
    return CompositeSecretStore.fromEnvironment(secretEnvironment, config.secrets.required, {
      events: security,
      production: config.production,
      enforcePermissions: config.production,
      // A secret is rotated under a running gateway, in a mounted file: it
      // watches the file, so a replaced credential stops being sent without
      // a restart. One that could not travel as a header, or sign, is
      // refused, and the gateway goes on with the one it has.
      watch: true,
      accepts: {
        DECIONIS_API_KEY: sendable,
        DOWNSTREAM_CREDENTIAL: sendable,
        [GATEWAY_TOKEN_SECRET]: sendable,
        [MCP_UPSTREAM_CREDENTIAL_SECRET]: sendable,
        [UPSTREAM_CLIENT_KEY_SECRET]: signsFor(config.upstream.token),
        [MCP_UPSTREAM_CLIENT_KEY_SECRET]: signsFor(config.mcp?.token),
      },
      readOnce: [MCP_SESSION_KEY_SECRET, ACCEPTANCE_KEY_SECRET],
    });
  }

  /** Each secret a request is sent with, used once here. */
  public static check(config: GatewayConfig, secrets: SecretStore | null): void {
    if (config.upstream.credential !== null) {
      // The value travels as one header, so it is checked once here: a
      // gateway that could not send it refuses to start rather than fail
      // each request after its grant was claimed.
      if (secrets === null || !secrets.has("DOWNSTREAM_CREDENTIAL")) {
        throw new SecretError("CONFIG_SECRET_MISSING", "DOWNSTREAM_CREDENTIAL");
      }
      secrets.get("DOWNSTREAM_CREDENTIAL").use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", "DOWNSTREAM_CREDENTIAL");
        }
      });
    }
    if (config.upstream.gatewayToken !== null) {
      // Likewise the gateway's own token, which the upstream may refuse every
      // request without.
      if (secrets === null || !secrets.has(GATEWAY_TOKEN_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", GATEWAY_TOKEN_SECRET);
      }
      secrets.get(GATEWAY_TOKEN_SECRET).use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", GATEWAY_TOKEN_SECRET);
        }
      });
    }
    if (config.mcp?.credential) {
      // The MCP server's credential, checked once here as the upstream's is.
      if (secrets === null || !secrets.has(MCP_UPSTREAM_CREDENTIAL_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", MCP_UPSTREAM_CREDENTIAL_SECRET);
      }
      secrets.get(MCP_UPSTREAM_CREDENTIAL_SECRET).use((value) => {
        if (!Upstream.isHeaderValue(value.toString("utf8"))) {
          throw new SecretError("CONFIG_SECRET_INVALID", MCP_UPSTREAM_CREDENTIAL_SECRET);
        }
      });
    }
    if (config.mcp?.sessionKeyFile) {
      // The key session ids are sealed with, checked once here: long enough to be one.
      if (secrets === null || !secrets.has(MCP_SESSION_KEY_SECRET)) {
        throw new SecretError("CONFIG_SECRET_MISSING", MCP_SESSION_KEY_SECRET);
      }
      secrets.get(MCP_SESSION_KEY_SECRET).use((value) => {
        if (value.length < MIN_SESSION_KEY_BYTES) {
          throw new SecretError("CONFIG_SECRET_INVALID", MCP_SESSION_KEY_SECRET);
        }
      });
    }
  }
}
