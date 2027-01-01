import type { SecretName } from "../../secrets/SecretStore.js";

export type GatewayMode = "SHADOW" | "ENFORCEMENT";
export type FailurePolicy = "FAIL_CLOSED" | "FAIL_OPEN";
/**
 * Who decides. `LOCAL` is the demo authority on loopback; `DECIONIS` asks
 * Decionis for every decision; `EDGE` decides inside the deployment with the
 * Decionis edge module and asks Decionis only for what the module hands on
 * (an escalation, or an intent it cannot decide) (docs/gateway/edge-authority.md).
 */
export type AuthorityKind = "LOCAL" | "DECIONIS" | "EDGE";
export type UnmatchedPolicy = "GOVERN" | "PASSTHROUGH";
/**
 * What of a governed request the authority receives. `FULL` is the method,
 * path, query and, within the embedding bound, the body. `FACTS` is the API
 * profile's operation id and path template and the facts it names, and never
 * a raw path, query, header or body byte.
 */
export type PrivacyMode = "FULL" | "FACTS";
export type OutputFormat = "HUMAN" | "JSON";

/** The methods a route governs unless it names its own; a safe method is never consequential. */
export const CONSEQUENTIAL_METHODS = ["POST", "PUT", "PATCH", "DELETE"] as const;
export type ConsequentialMethod = (typeof CONSEQUENTIAL_METHODS)[number];

/** The intent contract's action name: what a route may call the action it governs. */
export const ACTION_NAME = /^[a-z][a-z0-9._:-]*$/;

/** The header a tenant presents its ingress key in; never the URL, never forwarded. */
export const TENANT_KEY_HEADER = "agentsafe-tenant-key";
/** The header a caller presents a subject session in, from the gateway's token exchange; never forwarded. */
export const SESSION_HEADER = "agentsafe-session";
/** The header a caller presents the identity provider's subject token in, per request; never forwarded. */
export const SUBJECT_TOKEN_HEADER = "agentsafe-subject-token";
/** The gateway's own MCP server, when it has one. */
export const MCP_PATH = "/mcp";
/** What a `401` for a missing or invalid agent token asks for. */
export const AGENT_CHALLENGE = "AgentSafe-Agent-Token";
/**
 * The header the gateway presents its own token to the upstream in, so the
 * upstream can tell a request came through it; a caller's value is never forwarded.
 */
export const GATEWAY_TOKEN_HEADER = "agentsafe-gateway-token";
/** The secret the gateway token is opened as, from the file its configuration names. */
export const GATEWAY_TOKEN_SECRET = "AGENTSAFE_GATEWAY_TOKEN" satisfies SecretName;
/** The secret an acceptance report is signed with, opened from `acceptance.key.file`. */
export const ACCEPTANCE_KEY_SECRET = "AGENTSAFE_ACCEPTANCE_KEY" satisfies SecretName;
/** The bearer of `/_agentsafe/v1/acceptance`, opened from `acceptance.operatorToken.file`. */
export const ACCEPTANCE_TOKEN_SECRET = "AGENTSAFE_ACCEPTANCE_TOKEN" satisfies SecretName;
/** The tenant the demo authority evaluates under; a reserved fixture identifier, never an organization. */
export const LOCAL_TENANT_ID = "00000000-0000-4000-8000-000000000009";
export const DEFAULT_AUTHORITY_ENDPOINT = "https://api.decionis.com";
export const DEFAULT_LISTEN = { host: "127.0.0.1", port: 8080 } as const;
/** How long after a refusal its target is read again, by default, and at most. */
export const DEFAULT_REFUSAL_WINDOW_MS = 1_000;
export const MAX_REFUSAL_WINDOW_MS = 30_000;
/** The longest a shadow answer may wait for its observation: well under any caller's timeout. */
export const MAX_SHADOW_VERDICT_WAIT_MS = 2_000;
/** The longest intent a short-lived action may have: the authority's own limit. */
export const MAX_INTENT_TTL_SECONDS = 300;
/**
 * The longest a hold may last: the authority lets an intent live this long
 * only when it asks the policy for its approvers (a managed escalation that
 * names no approver), and still mints its grant only after the approval.
 */
export const MAX_HOLD_TTL_SECONDS = 7 * 24 * 60 * 60;
/** The most a body may be, so the bound is a bound and not a suggestion. */
export const MAX_BODY_BYTES = 16 * 1024 * 1024;

export type ConfigSource = "flag" | "environment" | "file" | "credentials" | "default";

/** An AWS region name, such as `eu-west-1`. */
export const AWS_REGION = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
/** The secret an MCP upstream's credential is opened as, from `mcp.upstreamCredential.file`. */
export const MCP_UPSTREAM_CREDENTIAL_SECRET =
  "AGENTSAFE_MCP_UPSTREAM_CREDENTIAL" satisfies SecretName;
/** The gateway's own key or secret at its upstream's token server, and at the MCP server's. */
export const UPSTREAM_CLIENT_KEY_SECRET = "AGENTSAFE_UPSTREAM_CLIENT_KEY" satisfies SecretName;
export const MCP_UPSTREAM_CLIENT_KEY_SECRET =
  "AGENTSAFE_MCP_UPSTREAM_CLIENT_KEY" satisfies SecretName;
/** The secret `/mcp` seals its session ids with, from `mcp.sessionKeyFile`. */
export const MCP_SESSION_KEY_SECRET = "AGENTSAFE_MCP_SESSION_KEY" satisfies SecretName;
