import type { JWTPayload } from "jose";
import { actorsBefore, isText, words, type ProviderRules } from "./ProviderRules.js";

/** A host inside your network can have a single label. */
const LABEL = String.raw`[a-z0-9](?:[a-z0-9-]*[a-z0-9])?`;
/** A realm's name, or a folder before it: dots are common, but never first. */
const SEGMENT = String.raw`[\w-][\w.-]*`;
/** One realm, wherever the server runs: a port and a path before `realms` are common. */
const ISSUER = new RegExp(
  String.raw`^https://${LABEL}(?:\.${LABEL})*(?::\d{1,5})?(?:/${SEGMENT})*/realms/${SEGMENT}$`,
);
const SERVICE_ACCOUNT = "service-account-";

/**
 * How a token was obtained, which Keycloak writes in front of its id as
 * `<four letters><grant>:`. No mapper can set it. The format is Keycloak's own
 * and not promised, so it only ever refuses.
 */
const GRANT = /^[a-z]{4}([a-z]{2}):/;
const EXCHANGED = "te";
/** An application's own credentials, and a token made for a person who was not there. */
const NOBODY_PRESENT = ["cc", "na"];

function grantOf(claims: JWTPayload): string | null {
  return (typeof claims.jti === "string" ? GRANT.exec(claims.jti)?.[1] : undefined) ?? null;
}

/** Whether a token is an application's own: its client id is there twice, and nobody's session is. */
function isOwn(claims: JWTPayload, application: string): boolean {
  return (
    claims["client_id"] === application &&
    claims["sid"] === undefined &&
    claims["act"] === undefined
  );
}

/**
 * Whether a token speaks for a person. It belongs to a session, or is one
 * Keycloak issued to an agent a person delegated to, which names the agent in
 * `act`. A session alone is no proof, since an application's account can have
 * one: the name has to be there, and not be such an account's. An exchanged
 * token without `act` hides who handed the work on, and is refused.
 */
function isPersons(claims: JWTPayload): boolean {
  const name = claims["preferred_username"];
  const grant = grantOf(claims);
  const delegated = claims["act"] !== undefined;
  return (
    claims["client_id"] === undefined &&
    (isText(claims["sid"]) || delegated) &&
    isText(name) &&
    !name.toLowerCase().startsWith(SERVICE_ACCOUNT) &&
    (grant === null || !NOBODY_PRESENT.includes(grant)) &&
    (grant !== EXCHANGED || delegated)
  );
}

/**
 * Keycloak's access tokens, as version 26.8 issues them. `azp` names the
 * application. Keycloak signs ID tokens with the same keys, and `typ` in the
 * claims says which kind a token is.
 *
 * Its standard token exchange writes no `act`, so nobody before the agent is
 * named. Only its delegation, a preview there, names the agent, and only one.
 */
export const KEYCLOAK: ProviderRules = {
  issuerForm: "one realm, https://<your Keycloak host>/realms/<realm>",
  // A realm's tokens last five minutes by default.
  maxTokenAgeSeconds: 60 * 60,
  audienceIsResource: true,
  keysUrl: (issuer) =>
    ISSUER.test(issuer) && URL.canParse(issuer) ? `${issuer}/protocol/openid-connect/certs` : null,
  caller: (claims) => {
    const application = claims["azp"];
    if (claims["typ"] !== "Bearer" || !isText(application) || !isText(claims.sub)) return null;
    const grants = words(claims["scope"]);
    if (isOwn(claims, application)) return { application, person: null, before: [], grants };
    const before = actorsBefore(claims, application);
    return isPersons(claims) && before !== null
      ? { application, person: claims.sub, before, grants }
      : null;
  },
};
