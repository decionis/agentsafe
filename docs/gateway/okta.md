# Okta

> Preview. Built from Okta's documentation and tested with tokens shaped as it describes. **It has not been run
> against a live Okta organization yet.** Try it in shadow first.

With `provider: okta`, the gateway reads Okta's access tokens by Okta's own rules: which application is asking, for
which person, and which applications the work came through.

## Set up Okta

1. Use a **custom authorization server** (Security → API), such as `default`. The gateway refuses tokens from your
   organization's own server, `https://<your Okta domain>` alone: Okta says those are for Okta to check.
2. Note its audience. Every token from that server carries it.
3. For an agent that works on its own, create an **API Services** application with the Client Credentials grant, and a
   custom scope for it to ask for.
4. For an agent that acts for a person, allow that application the **Token Exchange** grant.

## Configure the gateway

```yaml
version: 2
identity:
  required: false # start here: docs/gateway/agent-identity.md#turn-it-on
  issuers:
    - issuer: https://<your Okta domain>/oauth2/default
      audience: api://default # the authorization server's audience
      provider: okta
  agents: /etc/agentsafe/agents.yaml
```

The keys are found from the issuer. Leave out `jwksUrl`, `agentClaim`, `agentToken` and `clientClaim`.

In the agents file, name each application by its client ID:

```yaml
agents:
  - id: payment-agent
    owner: finance-platform
    tokens:
      - { issuer: "https://<your Okta domain>/oauth2/default", subject: "<client ID>" } # on its own
      - { issuer: "https://<your Okta domain>/oauth2/default", actor: "<client ID>" } # for a person, or handed work
    allowed_actions: ["payment.*"]
    status: active
```

## How a token is read

| The token is                       | How the gateway knows                       | The agent | The person |
| ---------------------------------- | ------------------------------------------- | --------- | ---------- |
| An application's own               | `sub` is its `cid`, and there is no `uid`   | `cid`     | nobody     |
| A person's, through an application | there is a `uid`                            | `cid`     | `uid`      |
| Handed from agent to agent         | nested `act`, the outermost being the `cid` | `cid`     | `uid`      |

- `context.agent.on_behalf_of` is the Okta user ID. `sub` is often an email address, which can change.
- Anything else is refused, a token with neither sign included.
- Okta writes each application that exchanged the token into `act`. List every one in the agents file
  ([work handed on](./agent-identity.md#when-one-agent-hands-work-to-another)). Okta allows five in a chain; the
  gateway takes four and refuses a longer one.
- A token is taken until it expires, and never when it is over 25 hours old.

## Tokens for your API

[`token_exchange`](./upstream-tokens.md#as-the-agent) is made for this: set `audience` and `scope`, and the gateway's own
API Services application as `clientId`. The gateway then appears in the next token's `act`.

## Check it on your account

`scripts/IdentityLiveCheck.mjs`, in this repository, runs the built gateway against a test account. Write its settings in a file
outside the repository:

```json
{
  "provider": "okta",
  "issuer": "https://<your Okta domain>/oauth2/default",
  "audience": "api://default",
  "agent": {
    "clientId": "<agent app>",
    "secretFile": "/secure/agent.secret",
    "scope": "<custom scope>"
  },
  "signIn": { "clientId": "<native app, device code allowed>", "scope": "openid" },
  "planner": {
    "clientId": "<a second agent app>",
    "secretFile": "/secure/planner.secret",
    "scope": "<custom scope>"
  }
}
```

`signIn` and `planner` are optional, and what they cover is then not checked. It prints which claims each token has, and never
a token, an id or a secret.

The reasoning is in [ADR 0022](../architecture/decisions/0022-identity-providers.md).
