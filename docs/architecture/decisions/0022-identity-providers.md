# ADR 0022: Okta's, Auth0's and Keycloak's tokens are read by rules of their own

Status: accepted as a preview, 2027-01-01. Builds on [ADR 0017](./0017-agent-identity.md),
[ADR 0020](./0020-entra-tokens.md) and [ADR 0021](./0021-agent-delegation.md). Keycloak was run live, Okta for
a person only, and Auth0 not yet.

## Problem

Entra needed rules of its own. Okta and Auth0 do too, for the same reason: the settings an operator can name ask for one
claim and value that only an application's own token has, and neither provider always writes one.

- **Okta** has no such claim. A person's token has `uid` and an application's does not, and "a claim is absent" is not a
  setting. Its tokens name a person by email in `sub`.
- **Auth0** has `gty` in one token profile and not in the other. Its tokens last a day by default, and the gateway took
  none over an hour old.

- **Keycloak** marks an application's own token by repeating its client ID, and a person's by a session and a
  username. Where one
  application exchanges another's own token, neither is there, and `sub` is the first one's account: the settings would
  take it for a person.

Okta and Auth0 write the chain of applications into `act`. Entra does not, and Keycloak's standard exchange does not.

## Decision

1. **A provider is a small set of rules behind one interface:** where its keys are, how old a token may be, and who a
   token speaks for. `provider: okta`, `auth0` and `keycloak` join `entra`.
2. **Two signs that agree, or a refusal.** An application's own Okta token has its client ID in `sub` and no `uid`. An
   Auth0 one has `<client ID>@clients`, and a `gty` that does not disagree. An agent's id needs `sub_profile` and a
   second claim, because a tenant's own rules can write one.
3. **The application is named by its client ID everywhere,** so one agent has one name in the file, whatever it does.
4. **The application that holds the token must be the one `act` says is acting.**
5. **Okta's organization server is refused.** Okta says its tokens are not for others to check.
6. **Four in a chain, still.** Okta allows five and Auth0 ten. A longer chain is refused and not shortened. Raising the limit
   is a separate decision.
7. **A token bound to a key is refused,** from any issuer. Taking it as a plain bearer token would undo the protection an
   operator turned on.
8. **Directories and SAML stay outside the gateway.** A provider that already speaks to them issues the tokens. Reading SAML
   assertions or Kerberos tickets here would add a parser with a long history of bypasses, or a directory secret, and
   would identify people and not agents.

## Limits

- Keycloak's standard exchange hides who handed work on, so what it issues is refused. The only mark is how `jti` starts,
  which Keycloak does not promise and a refresh removes. It refuses and never admits, and the guide says to keep exchange off.
- Whoever can edit a Keycloak client's mappers can name any agent. The guide says so; the gateway cannot tell.
- Okta does not name the application a person first signed in to once another exchanges the token, so that link of the
  chain is missing and nothing in the token says so.
- An application that hands on its own work, with no person, is refused.
- Auth0 lists the front-end app in the chain, so it must be in the agents file although it is not an agent.
- Auth0's agent claims are in early access and may change.
- Okta's product for AI agents was not studied. Its tokens may carry more than these rules read.
