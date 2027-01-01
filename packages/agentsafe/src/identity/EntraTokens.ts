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

/** The tenant of every personal Microsoft account: no organization's, whatever its issuer looks like. */
const PERSONAL_ACCOUNTS = "9188040d-6c67-4c5b-b112-36a304b66dad";

/** An agent identity acting, in `xms_act_fct`. */
const AGENT_FACET = "11";
/** A user account that belongs to an agent, in `xms_sub_fct`. */
const AGENT_USER_FACET = "13";

/**
 * The oldest token taken from Entra. Its tokens last a random 60 to 90
 * minutes by default, and a managed identity's about a day, which the agent
 * cannot renew sooner. The hour other issuers get would refuse good ones.
 */
export const ENTRA_MAX_TOKEN_AGE_SECONDS = 25 * 60 * 60;

/** Where one tenant's keys are; null when this is not the v2.0 issuer of one tenant. */
export function entraKeysUrl(issuer: string): string | null {
  const match = ISSUER.exec(issuer);
  return match === null || match[2] === PERSONAL_ACCOUNTS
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
 * would put that account where policy reads a person, and an agent
 * identity's token for a user when it does not say which kind of user.
 */
export function entraCaller(claims: JWTPayload): EntraCaller | null {
  const application = claims["azp"];
  if (!isText(application) || claims["act"] !== undefined) return null;
  if (claims["idtyp"] === "app") {
    return { application, person: null, grants: words(claims["roles"]) };
  }
  const person = claims["oid"];
  if (claims["idtyp"] !== "user" || !isText(person)) return null;
  const subject = words(claims["xms_sub_fct"]);
  if (subject.includes(AGENT_USER_FACET)) return null;
  if (subject.length === 0 && words(claims["xms_act_fct"]).includes(AGENT_FACET)) return null;
  return { application, person, grants: words(claims["scp"]) };
}

/**
 * What a token grants, under every name a gateway may ask for it by. A client
 * asks Entra for `api://<gateway>/mcp.tools`, and the token carries only
 * `mcp.tools`: the full name is that of the audience the token was checked
 * against, so a scope of one registration is never taken for another's.
 */
export function entraScopes(grants: readonly string[], audience: string): readonly string[] {
  return grants.flatMap((grant) => [grant, `api://${audience}/${grant}`]);
}

/** Whether a scope is one a gateway registered under this client id can have: its short name, or its full one. */
export function isEntraScope(scope: string, clientId: string): boolean {
  const prefix = `api://${clientId}/`;
  const name = scope.startsWith(prefix) ? scope.slice(prefix.length) : scope;
  return /^[\w-][\w.-]*$/.test(name);
}

/** Whether a token endpoint is the one of the tenant that issues these tokens. */
export function isEntraTokenUrl(tokenUrl: string, issuer: string): boolean {
  return tokenUrl === issuer.replace(/\/v2\.0$/, "/oauth2/v2.0/token");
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
