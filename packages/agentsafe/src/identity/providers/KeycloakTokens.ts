import type { JWTPayload } from "jose";
import { actorsBefore, isText, words, type ProviderRules } from "./ProviderRules.js";

/** One realm, wherever the server runs: a port and a path before `realms` are common. */
const ISSUER =
  /^https:\/\/[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?(?:\/[\w-]+)*\/realms\/[\w-]+$/;
const SERVICE_ACCOUNT = "service-account-";

/** Whether a token is an application's own: its client id is there twice, and nobody's session is. */
function isOwn(claims: JWTPayload, application: string): boolean {
  return (
    claims["client_id"] === application &&
    claims["sid"] === undefined &&
    claims["act"] === undefined
  );
}

/**
 * Whether a token speaks for a person: it belongs to a session a person
 * opened, or is one Keycloak issued to an agent a person delegated to, which
 * has no session and names the agent in `act`. An application's own token that
 * another exchanged has neither, and its `sub` is an application's account.
 */
function isPersons(claims: JWTPayload): boolean {
  const name = claims["preferred_username"];
  return (
    claims["client_id"] === undefined &&
    (isText(claims["sid"]) || claims["act"] !== undefined) &&
    !(typeof name === "string" && name.toLowerCase().startsWith(SERVICE_ACCOUNT))
  );
}

/**
 * Keycloak's access tokens, as version 26 issues them. `azp` names the
 * application. Keycloak signs ID tokens with the same keys, and `typ` in the
 * claims says which kind a token is.
 *
 * Its standard token exchange writes no `act`: what one application handed to
 * another then looks like the second one's own work for the person. Only its
 * delegation, a preview there, says so, and for one agent.
 */
export const KEYCLOAK: ProviderRules = {
  issuerForm: "one realm, https://<your Keycloak host>/realms/<realm>",
  // A realm's tokens last five minutes by default.
  maxTokenAgeSeconds: 60 * 60,
  audienceIsResource: true,
  keysUrl: (issuer) => (ISSUER.test(issuer) ? `${issuer}/protocol/openid-connect/certs` : null),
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
