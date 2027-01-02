import type { JSONWebKeySet } from "jose";
import type { FetchLike } from "../handlers/HandlerRegistration.js";
import { WorkloadJwtVerifier } from "./WorkloadJwtVerifier.js";

const DIRECT =
  "It connects directly and uses no proxy settings: where it has no way out, set jwksFile";
const NO_ROUTE = `the gateway could not reach it. ${DIRECT}`;
/** A wrong name, or a machine whose way out is closed: both are answered like this. */
const NO_NAME = `the gateway could not find its name. ${DIRECT}`;
/** What to do about a failure whose code does not say. */
const HINTS: Readonly<Record<string, string>> = {
  EGRESS_ADDRESS_REFUSED: "its name answers with an address the gateway does not connect to",
  EGRESS_TLS_REJECTED:
    "its certificate was not verified. For an authority of your own, or a proxy that inspects TLS, set NODE_EXTRA_CA_CERTS",
  ENOTFOUND: NO_NAME,
  EAI_AGAIN: NO_NAME,
  // What a sandbox that allows no network answers.
  EACCES: NO_ROUTE,
  EPERM: NO_ROUTE,
  ECONNREFUSED: NO_ROUTE,
  ECONNRESET: NO_ROUTE,
  EHOSTUNREACH: NO_ROUTE,
  ENETUNREACH: NO_ROUTE,
  ETIMEDOUT: NO_ROUTE,
  TIMEOUT: NO_ROUTE,
  INVALID: "the answer is not a key set",
};

/** Why a fetch failed, as a code: the guarded fetch's own, the system's, or a timeout. Never the error's text. */
function codeOf(error: unknown): string {
  const { code, name } = (error ?? {}) as { code?: unknown; name?: unknown };
  if (typeof code === "string" && /^[A-Z][A-Z0-9_]{1,60}$/.test(code)) return code;
  return name === "TimeoutError" || name === "AbortError" ? "TIMEOUT" : "FETCH_FAILED";
}

/**
 * An issuer's signing keys, fetched before the gateway starts. It does not
 * start without them, so the error says which address, and why.
 */
export async function fetchIssuerKeys(
  url: string,
  fetch: FetchLike,
  setting: string,
): Promise<JSONWebKeySet> {
  const fail = (code: string): Error => {
    const hint = HINTS[code];
    const reason = hint === undefined ? code : `${code}, ${hint}`;
    return new Error(`JWKS_UNAVAILABLE: ${setting} (${new URL(url).origin}): ${reason}`);
  };
  let text: string;
  let status: number;
  try {
    const response = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(10_000),
    });
    status = response.status;
    text = await response.text();
  } catch (error) {
    throw fail(codeOf(error));
  }
  if (status !== 200) throw fail(`HTTP_${String(status)}`);
  try {
    return WorkloadJwtVerifier.parseJwks(text);
  } catch {
    throw fail("INVALID");
  }
}
