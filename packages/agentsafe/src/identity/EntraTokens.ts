import type { JWTPayload } from "jose";

/**
 * Microsoft Entra's access tokens, version 2.0, as the gateway reads them:
 * which application is asking, and for whom. Entra writes no `act`. It names
 * the application in `azp`, in its own tokens and in people's alike, and
 * says which of the two a token is in `idtyp`, an optional claim the gateway's
 * own app registration turns on.
 */
const ISSUER =
  /^https:\/\/(login\.microsoftonline\.(?:com|us)|login\.partner\.microsoftonline\.cn)\/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\/v2\.0$/;

/** The facet of a user account that belongs to an agent, in `xms_sub_fct`. */
const AGENT_USER_FACET = "13";

/**
 * The oldest token taken from Entra. Its tokens last a random 60 to 90
 * minutes by default, so the hour other issuers get would refuse good ones.
 */
export const ENTRA_MAX_TOKEN_AGE_SECONDS = 2 * 60 * 60;

/** Where one tenant's keys are; null when this is not the v2.0 issuer of one tenant. */
export function entraKeysUrl(issuer: string): string | null {
  const match = ISSUER.exec(issuer);
  return match === null
    ? null
    : `https://${String(match[1])}/${String(match[2])}/discovery/v2.0/keys`;
}

export interface EntraCaller {
  /** The application: the agent. */
  readonly application: string;
  /** The person's object id, the same in every application; null for the application's own token. */
  readonly person: string | null;
  /** What the token grants: a person's delegated scopes, or the application's own roles. */
  readonly grants: readonly string[];
}

/**
 * Who a verified token speaks for; null when it does not say. Without
 * `idtyp` an application's own token cannot be told from a person's, so it is
 * refused. So is the token of a user account that belongs to an agent, which
 * would put that account where policy reads a person.
 */
export function entraCaller(claims: JWTPayload): EntraCaller | null {
  const application = claims["azp"];
  if (!isText(application) || claims["act"] !== undefined) return null;
  if (claims["idtyp"] === "app") {
    return { application, person: null, grants: words(claims["roles"]) };
  }
  const person = claims["oid"];
  if (claims["idtyp"] !== "user" || !isText(person)) return null;
  if (words(claims["xms_sub_fct"]).includes(AGENT_USER_FACET)) return null;
  return { application, person, grants: words(claims["scp"]) };
}

/**
 * Whether a token grants a scope. A client asks Entra for it by its full name,
 * `api://<gateway>/mcp.tools`, and the token carries only `mcp.tools`: the
 * audience, already checked, says whose scope it is.
 */
export function entraGrants(grants: readonly string[], scope: string): boolean {
  return grants.includes(scope.slice(scope.lastIndexOf("/") + 1));
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 200;
}

/** A claim of several values, which Entra writes as a list or as one string with spaces. */
function words(value: unknown): readonly string[] {
  return (Array.isArray(value) ? value : [value])
    .flatMap((item) =>
      typeof item === "string" || typeof item === "number" ? String(item).split(" ") : [],
    )
    .filter((item) => item !== "");
}
