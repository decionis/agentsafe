# Auth0

> Preview. Built from Auth0's documentation and tested with tokens shaped as it describes. **It has not been run
> against a live Auth0 tenant yet.** [You can help](https://github.com/decionis/agentsafe/issues/756). Try it in shadow first.

With `provider: auth0`, the gateway reads Auth0's access tokens by Auth0's own rules, in either token profile: which
application is asking, for which person, and which applications the work came through.

## Set up Auth0

1. Create an **API** for the gateway. Its identifier is what goes in `aud`.
2. **Shorten its token lifetime.** The default is 24 hours, and whoever holds a token is the agent until it expires. An
   hour suits most agents.
3. For an agent that works on its own, create a **Machine to Machine** application allowed to call that API.
4. For an agent that acts for a person, turn on
   [on-behalf-of token exchange](https://auth0.com/docs/secure/call-apis-on-users-behalf/on-behalf-of-token-exchange).

## Configure the gateway

```yaml
version: 2
identity:
  required: false # start here: docs/gateway/agent-identity.md#turn-it-on
  issuers:
    - issuer: https://<your Auth0 domain>/ # with the slash
      audience: https://gateway.example.com/mcp # the API's identifier
      provider: auth0
  agents: /etc/agentsafe/agents.yaml
```

Use your custom domain if your tokens are issued from one. The keys are found from the issuer. Leave out `jwksUrl`,
`agentClaim`, `agentToken` and `clientClaim`.

In the agents file, name each application by its client ID: `subject` for its own tokens, `actor` when it acts for a
person or is handed work.

```yaml
agents:
  - id: payment-agent
    owner: finance-platform
    tokens:
      - { issuer: "https://<your Auth0 domain>/", subject: "<client ID>" }
      - { issuer: "https://<your Auth0 domain>/", actor: "<client ID>" }
    allowed_actions: ["payment.*"]
    status: active
```

## How a token is read

The application is `azp`, or `client_id` in the RFC 9068 profile.

| The token is                        | How the gateway knows                                                | The person |
| ----------------------------------- | -------------------------------------------------------------------- | ---------- |
| An application's own                | `sub` is `<client ID>@clients`                                       | nobody     |
| An agent's own (Auth0 early access) | `sub_profile` is `ai_agent`, with `gty` or `client_profile` to agree | nobody     |
| A person's, through an application  | `sub` is a user ID, such as `auth0\|123`                             | `sub`      |
| Handed from agent to agent          | nested `act`, the outermost being the application                    | `sub`      |

- Anything else is refused. So is a token whose `gty` or `sub_profile` says something different, and one bound to a key
  (DPoP or mTLS): the gateway does not check the proof.
- **Auth0 puts the app the person signed in to at the start of the chain,** a web page included. List it in the agents
  file as an `actor`, with the actions people may start from it.
  ([Work handed on](./agent-identity.md#when-one-agent-hands-work-to-another).) Auth0 allows ten in a chain; the gateway
  takes four and refuses a longer one.
- A token is taken until it expires, and never when it is over 25 hours old.

## Tokens for your API

Use [`token_exchange`](./upstream-tokens.md#as-the-agent), with your downstream API's identifier as `audience`. `clientId` is a
Custom API client linked to the **gateway's** API: Auth0 lets no other exchange a token made for it. It works for an
agent acting for a person, and not with an agent's own token. Auth0 does not sign in a client with `ES256`, so set
`algorithm` to `RS256` or `PS256`, and `assertionAudience` to your issuer.

## Check it on your account

`scripts/IdentityLiveCheck.mjs`, in this repository, runs the built gateway against a test account. Write its settings in a file
outside the repository:

```json
{
  "provider": "auth0",
  "issuer": "https://<your Auth0 domain>/",
  "audience": "<the gateway API's identifier>",
  "agent": { "clientId": "<agent app>", "secretFile": "/secure/agent.secret" },
  "signIn": { "clientId": "<native app, device code allowed>", "scope": "openid" },
  "planner": { "clientId": "<a second agent app>", "secretFile": "/secure/planner.secret" }
}
```

`signIn` and `planner` are optional, and what they cover is then not checked. Where an application asks for a
token for another API on the way, give it an `audience` of its own. A `signIn` with one that is not the gateway's leaves
that person's token unchecked at the gateway, so run once without it and once with. It prints which claims each token has, and never
a token, an id or a secret.

The reasoning is in [ADR 0022](../architecture/decisions/0022-identity-providers.md).
