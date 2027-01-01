# ADR 0020: Microsoft Entra's tokens are read by rules of their own

Status: accepted as a preview, 2027-01-01. Builds on [ADR 0017](./0017-agent-identity.md) and
[ADR 0018](./0018-short-lived-credentials.md). Run against a live tenant the same day, for
applications and a person; not for Entra agent identities.

## Problem

Agent identity reads `sub`, `act` and three claims an operator can name. Entra's v2.0 tokens fit that only if
four settings are exactly right, and some differences cannot be set at all:

- It writes no `act`. `azp` names the application in an application's own token and in a person's.
- `idtyp` tells the two apart, and is absent until the gateway's app registration asks for it, for people's
  tokens separately. Without it, an application's own token reads as a person's.
- `sub` is a different value for one person in each application. The stable one is `oid`.
- An agent can have a user account, whose token is `idtyp: user`. Policy would read it as a person.
- Tokens last a random 60 to 90 minutes. The gateway took none over an hour old, so a good one failed near
  its end.
- A scope is asked for by its full name and carried by its short one.
- Its on-behalf-of flow is not RFC 8693.

## Decision

1. **`provider: entra` on an issuer,** not more settings. A combination of claims that is nearly right admits the
   wrong party, so the provider's rules are code with tests, and the claim settings are refused beside it.
2. **What cannot be told apart is refused:** no `idtyp`, an `act`, an agent's user account, or an agent's token
   for a user that does not say which kind of user.
3. **One tenant and version 2.0 only.** Shared endpoints and version 1 tokens are refused at start.
4. **The person is `oid`.**
5. **Tokens up to 25 hours old are taken from Entra.** A managed identity's lasts about a day and cannot be renewed
   sooner. Other issuers keep one hour. Expiry still applies, and suspension does not wait for it.
6. **`on_behalf_of` is a grant of its own,** under the limits `token_exchange` has. It sends agents' tokens to Entra,
   so the one issuer must be that tenant, and only a person's token is sent.

## Limits

- An agent's user account cannot be used.
- After `on_behalf_of`, the upstream sees the gateway as the application and not the agent.
- The agents file is written by hand. Reading it from Entra's agent registry is separate work.
- MCP clients that require PKCE methods in the provider's metadata will not sign in through Entra.
