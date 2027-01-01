import type { JWTPayload } from "jose";
import { actorChain } from "../ActorChain.js";

/** Who a verified token speaks for, as its provider's own rules read it. */
export interface ProviderCaller {
  /** The application asking: the agent. */
  readonly application: string;
  /** The person it acts for, by an id that does not change; null for the application's own token. */
  readonly person: string | null;
  /** The applications the work came through before this one, the nearest first. */
  readonly before: readonly string[];
  /** What the token grants, under every name a gateway may ask for it by. */
  readonly grants: readonly string[];
}

/**
 * How one identity provider's access tokens are read. A provider names the
 * application and the person in claims of its own, and a combination that is
 * nearly right admits the wrong party, so each provider's reading is code with
 * tests and not settings. Anything a token leaves unclear refuses it.
 */
export interface ProviderRules {
  /** Where the keys of this issuer are; null when it is not an issuer these rules read. */
  keysUrl(issuer: string): string | null;
  /** The issuer these rules read, in words, for an operator who gave another. */
  readonly issuerForm: string;
  /** The oldest token taken, in seconds. Its expiry still applies. */
  readonly maxTokenAgeSeconds: number;
  /** Whether a token's `aud` can be the address an MCP client asks for. */
  readonly audienceIsResource: boolean;
  /** Who a verified token speaks for; null when it does not say. */
  caller(claims: JWTPayload, audience: string): ProviderCaller | null;
}

/** A claim that is a name or an id. */
export function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 200;
}

/** A claim of several values, written as a list or as one string with spaces. */
export function words(value: unknown): readonly string[] {
  return (Array.isArray(value) ? value : [value])
    .flatMap((item) =>
      typeof item === "string" || typeof item === "number" ? String(item).split(" ") : [],
    )
    .filter((item) => item !== "");
}

/**
 * The actors before the application that holds the token, from its `act`:
 * none when it has none. Null when the chain cannot be read whole, names
 * another issuer's actor, or says another application is acting.
 */
export function actorsBefore(claims: JWTPayload, application: string): readonly string[] | null {
  if (claims["act"] === undefined) return [];
  const chain = actorChain(claims["act"]);
  if (chain === null || chain.some(({ iss }) => iss !== undefined && iss !== claims.iss)) {
    return null;
  }
  // An agent can be named by an id of its own with its client beside it: the client is the application.
  const [acting, ...before] = chain.map(({ sub, clientId }) =>
    clientId === undefined ? sub : isText(clientId) ? clientId : null,
  );
  return acting === application && before.every(isText) ? before : null;
}

/** A host name as an issuer writes it: lower case, with a label on each side of every dot. */
export const ISSUER_HOST = String.raw`[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+`;
