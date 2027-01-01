# Microsoft Entra

> Preview. These settings can change in a minor release until this page says otherwise. Run against a live
> Entra tenant on 1 January 2027: an application's own token, a person signing in through an application,
> suspension, and both ways of getting your API a token. **Not tried yet:** Entra agent identities, managed
> identities, guests, and MCP clients signing in by themselves.

With `provider: entra`, the gateway reads Entra's access tokens by Entra's own rules: which application is
asking, and for which person. It works for applications with a service principal, for Entra agent
identities, and for people who sign in through an application.

## Register the gateway

Agents ask Entra for a token _for the gateway_, so the gateway needs an app registration:

1. Register an application. Under **Expose an API**, set its Application ID URI (`api://<client id>`), and
   add a scope, such as `mcp.tools`, if people will sign in.
2. In its manifest, set `requestedAccessTokenVersion` to `2`. The gateway refuses version 1 tokens.
3. In the manifest, turn on `idtyp` for both kinds of token, and the two claims that say when an Entra agent
   is involved:

   ```json
   "optionalClaims": {
     "accessToken": [
       { "name": "idtyp", "additionalProperties": ["include_user_token"] },
       { "name": "xms_act_fct" },
       { "name": "xms_sub_fct" }
     ]
   }
   ```

   Without `idtyp`, an application's own token cannot be told from a person's, and the gateway refuses both.
   Without the other two, a user account that belongs to an agent can look like a person.

## Configure the gateway

```yaml
version: 2
identity:
  required: false # start here: docs/gateway/agent-identity.md#turn-it-on
  issuers:
    - issuer: https://login.microsoftonline.com/<tenant id>/v2.0
      audience: <the gateway's client id> # Entra puts the client id in aud, never the api:// address
      provider: entra
  agents: /etc/agentsafe/agents.yaml
```

The tenant's keys are found from the issuer. `jwksFile` works too, where the gateway cannot reach Entra. One
entry is one tenant: `common`, `organizations` and the tenant of personal accounts are refused. Leave out
`agentClaim`, `agentToken`, `clientClaim` and `jwksUrl`, which `provider` decides.

In the agents file, name the application by its client id:

```yaml
agents:
  - id: billing-agent
    owner: finance-platform
    tokens:
      - {
          issuer: "https://login.microsoftonline.com/<tenant id>/v2.0",
          subject: "<the agent's client id>",
        }
      - {
          issuer: "https://login.microsoftonline.com/<tenant id>/v2.0",
          actor: "<the agent's client id>",
        }
    allowed_actions: ["payment.*"]
    status: active
```

`subject` admits the agent on its own. `actor` admits it when it acts for a person. Leave out the one you do
not want. For an Entra agent identity, use the agent identity's client id, not its blueprint's.

## How a token is read

| `idtyp`        | The agent is | The person is | What it grants |
| -------------- | ------------ | ------------- | -------------- |
| `app`          | `azp`        | nobody        | `roles`        |
| `user`         | `azp`        | `oid`         | `scp`          |
| absent, others | refused      |               |                |

- `context.agent.on_behalf_of` is the person's object id. It is the same in every application, unlike `sub`.
- A token for a user account that belongs to an agent (`xms_sub_fct` 13) is refused, because policy would read
  that account as a person. So is an Entra agent's token for a user (`xms_act_fct` 11) that does not say
  which kind of user. This relies on your tenant sending the claims in step 3.
- A guest in your tenant is a person like any other, and policy is not told which people are guests.
- A token is taken until it expires, and never when it is over 25 hours old. Entra's own last 60 to 90
  minutes by default, and a managed identity's about a day. Suspend an agent to stop it sooner.

Entra lets any application in the tenant ask for the gateway's token unless you turn on **Assignment
required**. Those that are not in the agents file are refused as `AGENT_UNKNOWN`.

## Tokens for your API

The gateway can [get the upstream's token](./upstream-tokens.md) from Entra. Use a certificate:

```yaml
gateway:
  upstream: "https://erp.example.com"
  upstreamToken:
    tokenUrl: https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/token
    grant: client_credentials # or on_behalf_of
    clientId: <the gateway's client id>
    clientAuth: private_key_jwt
    algorithm: PS256
    certificateThumbprint: <base64url SHA-256 of the DER certificate>
    keyFile: /run/secrets/gateway-key
    scope: api://<your API>/.default
```

- `client_credentials`: your API sees the gateway.
- `on_behalf_of`: your API sees the person, and the gateway as the application. It does not see the agent, whose
  name is in the gateway's record. The gateway needs delegated permission to your API, with consent. It works
  only for an agent acting for a person: with an agent's own token, nothing is sent
  (`UPSTREAM_TOKEN_NEEDS_PERSON`). It needs this tenant to be your only issuer, and `clientId` to be its
  `audience`.

`token_exchange` does not work with Entra.

## MCP clients

[MCP sign-in](./mcp-sign-in.md) needs more from the client than usual. Entra does not register clients by
themselves, and its metadata does not list PKCE methods, which the MCP specification tells clients to require. A
strict client will refuse to sign in. Register the client yourself, and give the scope its full name.
Whether Entra takes the `resource` parameter MCP clients send is not yet tested.

```yaml
mcp:
  oauth:
    resource: https://gateway.example.com/mcp
    scopes: ["api://<the gateway's client id>/mcp.tools"]
```

The token carries only `mcp.tools`, and the gateway matches the two. The full name is asked of that
registration's tokens alone. With more than one Entra tenant, use the short name, `mcp.tools`, which each tenant's own
tokens can carry.

## Check it on your tenant

`scripts/EntraLiveCheck.mjs`, in this repository, runs the built gateway against a test tenant. Write its settings in a
file outside the repository:

```json
{
  "tenantId": "<tenant id>",
  "gateway": {
    "clientId": "<gateway app>",
    "keyFile": "/secure/gateway.key",
    "certificateFile": "/secure/gateway.crt"
  },
  "agent": { "clientId": "<agent app>", "secretFile": "/secure/agent.secret" },
  "signIn": { "clientId": "<public client app, device code allowed>" },
  "agentIdentity": {
    "blueprintClientId": "<blueprint>",
    "secretFile": "/secure/blueprint.secret",
    "clientId": "<agent identity>"
  },
  "upstreamScope": "api://<a second app, standing for your API>/.default"
}
```

`signIn`, `agentIdentity` and `upstreamScope` are optional, and what they cover is then not checked. It prints
which claims each token has, and never a token, an id or a secret.

The reasoning is in [ADR 0020](../architecture/decisions/0020-entra-tokens.md).
