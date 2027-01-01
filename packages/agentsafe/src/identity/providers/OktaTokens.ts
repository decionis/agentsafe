import { actorsBefore, ISSUER_HOST, isText, words, type ProviderRules } from "./ProviderRules.js";

/** A custom authorization server, on Okta's domain or the organization's own. */
const ISSUER = new RegExp(String.raw`^https://${ISSUER_HOST}/oauth2/[\w-]+$`);

/**
 * Okta's access tokens, from a custom authorization server. `cid` names the
 * application in every one. `uid` is there only when a person is bound to the
 * token, and an application's own has its client id in `sub` as well: both
 * are asked for, so a token that lost one is not read as the other kind.
 *
 * `act` names each application that exchanged the token, and not the one the
 * person first signed in to: that link is not in the token at all.
 *
 * The organization's own authorization server is not read: Okta says its
 * access tokens are for Okta alone to check.
 */
export const OKTA: ProviderRules = {
  issuerForm: "a custom authorization server, https://<your Okta domain>/oauth2/<id>",
  // An authorization server can make its tokens last up to a day.
  maxTokenAgeSeconds: 25 * 60 * 60,
  // Every token of a server carries the server's one audience.
  audienceIsResource: false,
  keysUrl: (issuer) => (ISSUER.test(issuer) ? `${issuer}/v1/keys` : null),
  caller: (claims) => {
    const application = claims["cid"];
    const person = claims["uid"];
    if (!isText(application) || !isText(claims.sub)) return null;
    const grants = words(claims["scp"]);
    if (claims.sub === application) {
      return person === undefined && claims["act"] === undefined
        ? { application, person: null, before: [], grants }
        : null;
    }
    const before = actorsBefore(claims, application);
    return isText(person) && before !== null ? { application, person, before, grants } : null;
  },
};
