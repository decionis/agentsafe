# Keycloak, and through it Active Directory and SAML

> Preview. These settings can change in a minor release until this page says otherwise. Run against Keycloak 26.8.4 on
> 1 January 2027: an agent's own token, a person's through an application, a person who signed in with SAML, one agent acting
> by delegation, and suspension. **Not tried yet:** Active Directory, LDAP and Kerberos.

With `provider: keycloak`, the gateway reads Keycloak's access tokens by Keycloak's own rules. Keycloak runs on your own
servers, and it can take people from the directory you already have, so it is the way to bring
[Active Directory or SAML](#active-directory-ldap-kerberos-and-saml) to your agents.

## Set up Keycloak

1. Use Keycloak 26.8.2 or later, and a realm of your own, not `master`. Earlier versions do not mark an administrator who
   acts for a person, and the gateway would take that for the person.
2. Create a client for each agent that works on its own: confidential, with **Service accounts roles** on.
3. Put the gateway in those tokens' audience. In a client scope the agents have, add an **Audience** mapper with a custom
   audience such as `agentsafe-gateway`.
4. **Leave Standard Token Exchange off** for agents. It [hides who handed work on](#work-handed-on). Leave the legacy
   token exchange (`token-exchange`) off in the server: it can issue a token for a person who never signed in.
5. **Limit who can manage clients.** Whoever can edit a client's or a client scope's mappers, or register a client, can decide which
   agent a token names. Keep client registration closed.

## Configure the gateway

```yaml
version: 2
identity:
  required: false # start here: docs/gateway/agent-identity.md#turn-it-on
  issuers:
    - issuer: https://id.example.com/realms/agents # the realm, with no slash at the end
      audience: agentsafe-gateway # the mapper's audience
      provider: keycloak
  agents: /etc/agentsafe/agents.yaml
```

The keys are found from the issuer. Leave out `jwksUrl`, `agentClaim`, `agentToken` and `clientClaim`. If your own authority issued
Keycloak's certificate, start the gateway with `NODE_EXTRA_CA_CERTS` naming it.

In the agents file, name each client by its client ID: `subject` for its own tokens, `actor` when it acts for a person.

```yaml
agents:
  - id: payment-agent
    owner: finance-platform
    tokens:
      - { issuer: "https://id.example.com/realms/agents", subject: "payment-agent" }
      - { issuer: "https://id.example.com/realms/agents", actor: "payment-agent" }
    allowed_actions: ["payment.*"]
    status: active
```

## How a token is read

The agent is `azp`.

| The token is                       | How the gateway knows                                     | The person |
| ---------------------------------- | --------------------------------------------------------- | ---------- |
| An agent's own                     | `client_id` is the `azp`, and there is no session (`sid`) | nobody     |
| A person's, through an application | it belongs to a session, and has the person's username    | `sub`      |
| A person's, delegated to an agent  | `act` names the agent's client                            | `sub`      |

- `context.agent.on_behalf_of` is Keycloak's user ID, whichever directory the person came from.
- Anything else is refused: an ID token, an administrator acting for a person, an exchanged token that does not name the
  agent in `act`, and a token with neither sign. So is one bound to a key (DPoP), since the gateway does not check the proof.
- Keep the **basic**, **profile** and **service_account** client scopes, which write `sub`, `preferred_username` and `client_id`. Do
  not use lightweight access tokens, which leave out what the gateway reads.
- A token is taken until it expires, and never when it is over an hour old. Keycloak's last five minutes by default.

## Work handed on

**Keycloak's standard token exchange hides who handed the work on.** When a planner gives an agent a person's token and the
agent exchanges it, the new token names the agent and the person, and not the planner. The planner's `allowed_actions` and
suspension could not bind that work, so **the gateway refuses these tokens**. It knows them by how Keycloak starts the
token's `jti`.

That mark is Keycloak's own and not a promise, and a token refreshed after an exchange loses it. So keep the switch off as
well, and never let a client ask for a refresh token on exchange. Leaving an agent out of a token's audience is not
enough: a person who has one of the agent's client roles puts it there.

An agent's own token that another agent exchanged is refused too: its `sub` is a service account, and would read as a person.

Keycloak's **Token Exchange Delegation**, a preview there, does write the agent into `act`. The person consents to it, and it goes
one agent deep: Keycloak refuses to exchange such a token again. The application the person signed in to is not named.

## Active Directory, LDAP, Kerberos and SAML

The gateway reads tokens and not directories, so nothing below changes its configuration.

- **Active Directory or LDAP:** in the realm, add an **LDAP** provider under User federation, with the vendor Active Directory, an
  `ldaps://` address and the edit mode `READ_ONLY`. Keycloak then checks passwords against your directory and keeps none.
- **Kerberos:** turn it on in that provider, with a service principal and keytab for Keycloak's host, and enable the
  Kerberos step in the realm's browser flow. People's browsers must be set up for it too.
- **SAML:** add a **SAML v2.0** provider under Identity providers, from your system's metadata. Turn on **Validate signatures** and
  **Want assertions signed**.

These sign people in. An agent has no password and no browser, so it gets a client of its own here whichever you use.

**Disabling a person in your directory may not stop their agents at once.** With SAML it does not end their Keycloak session, and
that session goes on giving new tokens. Disable them in Keycloak too and sign out their sessions, and keep the
realm's session and offline session limits short.

If your directory already syncs to Microsoft Entra, use [Entra](./entra.md) and skip Keycloak. For AD FS, Microsoft advises moving to Entra.

## Tokens for your API

Use [`client_credentials`](./upstream-tokens.md#as-the-gateway) with a client for the gateway. Exchanging a person's token has not been tried.

## Check it on your realm

`scripts/IdentityLiveCheck.mjs`, in this repository, runs the built gateway against a realm. Write its settings in a file outside the
repository:

```json
{
  "provider": "keycloak",
  "issuer": "https://id.example.com/realms/agents",
  "audience": "agentsafe-gateway",
  "agent": { "clientId": "<agent client>", "secretFile": "/secure/agent.secret" },
  "signIn": { "clientId": "<public client, device sign-in on>", "scope": "openid" }
}
```

`signIn` is optional. It prints which claims each token has, and never a token, an id or a secret.

The reasoning is in [ADR 0022](../architecture/decisions/0022-identity-providers.md).
