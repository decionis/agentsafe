import { ExecutorConfigLoader } from "../../config/ExecutorConfig.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import { TENANT_KEY_HEADER } from "./GatewayTerms.js";

/** A header name as RFC 9110 spells a token, lower-cased. */
const HEADER_TOKEN = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
/**
 * Headers an upstream credential may not be carried in: those that describe
 * the hop or frame the request, which the gateway sets or drops itself, and
 * those the authority reads (the intent binds Content-Type and
 * Idempotency-Key), so a credential never reaches the intent.
 */
const CREDENTIAL_HEADERS_REFUSED: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "content-type",
  "content-encoding",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "expect",
  "accept-encoding",
  "idempotency-key",
  "proxy-authorization",
  "proxy-authenticate",
  "proxy-connection",
  TENANT_KEY_HEADER,
]);
const CREDENTIAL_PREFIXES_REFUSED = ["agentsafe-", "x-agent-safe-", "x-forwarded-"] as const;

/**
 * Whether a header, lower-cased, may carry an upstream credential: a token,
 * not one the gateway sets or drops itself, not one the authority reads, and
 * not the one naming the calling principal. The gateway's upstream and an
 * MCP upstream (`agentsafe mcp --upstream-credential`, the `mcp` section)
 * share the rule.
 */
export function credentialHeaderAllowed(name: string, principalHeader: string | null): boolean {
  return (
    HEADER_TOKEN.test(name) &&
    !CREDENTIAL_HEADERS_REFUSED.has(name) &&
    !CREDENTIAL_PREFIXES_REFUSED.some((prefix) => name.startsWith(prefix)) &&
    name !== principalHeader?.toLowerCase()
  );
}

/**
 * An upstream URL as the gateway accepts one, without a trailing slash: an
 * absolute http(s) URL with no credentials in it, over TLS unless it is on
 * loopback or `insecure` says the network protects the hop. The gateway's
 * upstream and an MCP upstream share the rule; `setting` names which.
 */
export function checkedUpstreamUrl(raw: string, insecure: boolean, setting: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "an absolute http(s) URL");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "credentials in a URL are refused");
  }
  if (parsed.protocol === "https:") return parsed.href.replace(/\/$/, "");
  if (parsed.protocol !== "http:") {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "http or https");
  }
  const loopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]";
  if (!loopback && !insecure) {
    throw new GatewayConfigError(
      "CONFIG_INVALID",
      setting,
      setting === "upstream"
        ? "plain http off loopback needs gateway.upstreamInsecure: true"
        : "plain http off loopback is refused; use https",
    );
  }
  return parsed.href.replace(/\/$/, "");
}

/**
 * Whether an upstream URL names this machine: `localhost`, an address in
 * 127.0.0.0/8, or `::1`. The URL is one the configuration already accepted.
 */
export function loopbackUpstream(url: string): boolean {
  const { hostname } = new URL(url);
  return hostname === "localhost" || hostname === "[::1]" || /^127(?:\.\d+){3}$/.test(hostname);
}

/** An https service address, or a loopback one where that is allowed, without trailing slashes. */
export function authorityUrl(raw: string, setting: string, allowInsecureLoopback: boolean): string {
  let checked: string;
  try {
    checked = ExecutorConfigLoader.serviceUrl(raw.trim(), setting, allowInsecureLoopback);
  } catch (error) {
    // The executor's message is `CONFIG_INVALID: <key> (<detail>)`; the detail is kept.
    const message = error instanceof Error ? error.message : "";
    const open = message.indexOf("(");
    const detail =
      open === -1 || !message.endsWith(")") ? "an https URL" : message.slice(open + 1, -1);
    throw new GatewayConfigError("CONFIG_INVALID", setting, detail);
  }
  let end = checked.length;
  while (end > 0 && checked.charCodeAt(end - 1) === 47) end -= 1;
  return checked.slice(0, end);
}
