import type { OAuthTokenConfig } from "../../credential/OAuthTokenSource.js";
import type { SecretName } from "../../secrets/SecretStore.js";
import type { GatewayConfig } from "./GatewayConfigTypes.js";
import {
  ACCEPTANCE_KEY_SECRET,
  ACCEPTANCE_TOKEN_SECRET,
  GATEWAY_TOKEN_SECRET,
  MCP_SESSION_KEY_SECRET,
  MCP_UPSTREAM_CLIENT_KEY_SECRET,
  MCP_UPSTREAM_CREDENTIAL_SECRET,
  UPSTREAM_CLIENT_KEY_SECRET,
} from "./GatewayTerms.js";

/** The secrets a configuration needs opened at start, by name. */
export class SecretSettings {
  public static required(parts: {
    readonly authority: GatewayConfig["authority"];
    readonly credential: GatewayConfig["upstream"]["credential"];
    readonly gatewayToken: GatewayConfig["upstream"]["gatewayToken"];
    readonly upstreamToken: OAuthTokenConfig | null;
    readonly mcp: GatewayConfig["mcp"];
    readonly acceptance: GatewayConfig["acceptance"];
    readonly escalation: GatewayConfig["escalation"];
  }): readonly SecretName[] {
    const { kind, ownPolicy, edge } = parts.authority;
    const { credential, gatewayToken, upstreamToken, mcp, acceptance, escalation } = parts;
    const required: SecretName[] = [];
    if (kind !== "LOCAL" && !ownPolicy) required.push("DECIONIS_API_KEY");
    if (edge?.replay.store === "postgres") required.push("AGENTSAFE_EDGE_REPLAY_DATABASE_URL");
    if (edge?.usage.signing === true) required.push("AGENTSAFE_EDGE_USAGE_SIGNING_KEY");
    if (edge?.records.mode === "federate") required.push("AGENTSAFE_EDGE_RECORDS_SIGNING_KEY");
    if (credential !== null) required.push("DOWNSTREAM_CREDENTIAL");
    if (mcp?.credential) required.push(MCP_UPSTREAM_CREDENTIAL_SECRET);
    if (upstreamToken !== null) required.push(UPSTREAM_CLIENT_KEY_SECRET);
    if (mcp?.token) required.push(MCP_UPSTREAM_CLIENT_KEY_SECRET);
    if (mcp?.sessionKeyFile) required.push(MCP_SESSION_KEY_SECRET);
    if (gatewayToken !== null) required.push(GATEWAY_TOKEN_SECRET);
    if (acceptance !== null) required.push(ACCEPTANCE_KEY_SECRET, ACCEPTANCE_TOKEN_SECRET);
    if (escalation.mode === "DIRECT") required.push("PRESENCE_API_KEY");
    return required;
  }
}
