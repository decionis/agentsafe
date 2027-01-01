import type { JWTPayload } from "jose";
import { actorsBefore, ISSUER_HOST, isText, words, type ProviderRules } from "./ProviderRules.js";

/** A tenant's domain or its custom one. The slash at the end is part of the issuer. */
const ISSUER = new RegExp(`^https://${ISSUER_HOST}/$`);
const APPLICATION_GRANT = "client-credentials";
const AGENT_PROFILE = "ai_agent";
const SERVICE_PROFILE = "service";

/** The application: `azp` in Auth0's own token profile, `client_id` in the RFC 9068 one. */
function applicationOf(claims: JWTPayload): string | null {
  const named = [claims["azp"], claims["client_id"]].filter((value) => value !== undefined);
  const [first] = named;
  return isText(first) && named.every((value) => value === first) ? first : null;
}

/**
 * Whether a token says it is the application's own. Its `sub` does, as
 * `<client id>@clients`. Where the API asks for agent claims, `sub` is the
 * client id or an agent's id, and `sub_profile` says which; an agent's needs a
 * second sign, since a rule in the tenant could write that one claim on a
 * person's token. A person's id has a `|` in it, and is never an agent's; nor is
 * another application's `@clients`.
 */
function isOwn(claims: JWTPayload, application: string, byApplication: boolean): boolean {
  const { sub } = claims;
  const profile = claims["sub_profile"];
  if (sub === `${application}@clients`) return true;
  if (sub === application) return profile === SERVICE_PROFILE;
  return (
    profile === AGENT_PROFILE &&
    sub?.includes("|") === false &&
    !sub.endsWith("@clients") &&
    (byApplication || words(claims["client_profile"]).includes(AGENT_PROFILE))
  );
}

/**
 * Auth0's access tokens, in either token profile. One that is neither an
 * application's own nor a person's, or whose other claims say otherwise, is
 * refused.
 */
export const AUTH0: ProviderRules = {
  issuerForm: "your tenant's or custom domain with the slash at the end, https://<domain>/",
  // A token lasts a day by default. One set to last longer is taken for its first 25 hours.
  maxTokenAgeSeconds: 25 * 60 * 60,
  audienceIsResource: true,
  keysUrl: (issuer) => (ISSUER.test(issuer) ? `${issuer}.well-known/jwks.json` : null),
  caller: (claims) => {
    const application = applicationOf(claims);
    if (application === null || !isText(claims.sub)) return null;
    const grants = words(claims["scope"]);
    const granted = words(claims["gty"]);
    const byApplication = granted.includes(APPLICATION_GRANT);
    const profile = claims["sub_profile"];
    if (isOwn(claims, application, byApplication)) {
      return claims["act"] === undefined && (byApplication || granted.length === 0)
        ? { application, person: null, before: [], grants }
        : null;
    }
    const before = actorsBefore(claims, application);
    const isPerson = claims.sub.includes("|") && (profile === undefined || profile === "user");
    return isPerson && !byApplication && before !== null
      ? { application, person: claims.sub, before, grants }
      : null;
  },
};
