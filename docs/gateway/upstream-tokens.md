# Short-lived upstream credentials

> Preview. These settings can change in a minor release until this page says otherwise.

The gateway already holds your API's credential, so the agent never does. By default that credential is
one long-lived value in a file ([`upstreamCredential`](./configuration.md#the-upstream)). If your API
takes OAuth access tokens, let the gateway get a short-lived one instead, at the moment an allowed
request is about to be sent.

A request your policy refuses, or holds, gets no token at all.

## As the gateway

The gateway signs in to your token server as itself:

```yaml
version: 2
gateway:
  upstream: "https://erp.example.com"
  upstreamToken:
    tokenUrl: https://login.example.com/oauth2/token
    grant: client_credentials
    clientId: agentsafe-gateway
    clientAuth: private_key_jwt # or client_secret_basic, client_secret_post
    keyFile: /run/secrets/gateway-key # the private key (PKCS #8 PEM), or the client secret
    scope: erp.write # and resource, if your server takes one
```

The token is sent as `Authorization: Bearer`. Whatever the caller sent in `Authorization` is dropped.

`private_key_jwt` keeps a shared secret off the wire. It signs with `ES256` unless `algorithm` says `PS256`
or `RS256`; `keyId` names the key, and `certificateThumbprint` (the `x5t#S256` value) names a certificate for
a provider that looks keys up that way, such as Microsoft Entra.

## As the agent

With [agent identity](./agent-identity.md) required, the gateway can instead exchange the agent's own
token for one your API accepts ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)). Your API then sees the
agent, and the person it acts for, as your token server writes them:

```yaml
upstreamToken:
  tokenUrl: https://login.example.com/oauth2/token
  grant: token_exchange
  clientId: agentsafe-gateway
  clientAuth: private_key_jwt
  keyFile: /run/secrets/gateway-key
  audience: erp
```

The agent's token goes to your token server and nowhere else. It needs an agent's token whenever a request
is sent, so for the HTTP upstream the gateway refuses to start with it:

- in enforcement on your own policy, where an operator approves a hold with no agent present;
- with an API profile, whose targets the gateway reads as itself.

Use `client_credentials` there. With `agentsafe intercept`, give [each host its own token](./transparent-interception.md#a-credential-for-each-host).

**Microsoft Entra:** `token_exchange` does not work with it. Use `grant: on_behalf_of`, its own flow for an agent
acting for a person, under the same limits ([Microsoft Entra](./entra.md#tokens-for-your-api)). Both it and
`client_credentials` were run against a live tenant on 1 January 2027.

## When there is no token

Nothing is sent. The answer is `502` with `agentsafe-execution: NOT_FORWARDED` and one of:

| Code                          | Means                                                                  |
| ----------------------------- | ---------------------------------------------------------------------- |
| `UPSTREAM_TOKEN_REFUSED`      | the token server did not answer `200`                                  |
| `UPSTREAM_TOKEN_UNREACHABLE`  | it could not be reached, or did not answer in time                     |
| `UPSTREAM_TOKEN_INVALID`      | its answer was not a bearer token, or came after the token had expired |
| `UPSTREAM_TOKEN_NEEDS_AGENT`  | an exchange with no agent's token to exchange                          |
| `UPSTREAM_TOKEN_NEEDS_PERSON` | `on_behalf_of` with a token that is not a person's                     |
| `UPSTREAM_TOKEN_KEY_INVALID`  | the key file changed to one that cannot sign                           |
| `GRANT_EXPIRED`               | the permission ran out while the token server answered                 |

The token server must be `https`, and the gateway follows no redirect from it.

A token is kept in memory until thirty seconds before it expires, or half its life if that is shorter,
counted from when the gateway asked for it. An exchanged one is used only for the exact agent token it came from. If your API answers `401`, the gateway
retires the token and gets another for a later request. It does not repeat the one that was refused. It
asks for one token at most once in five seconds, so a refused one can be sent again until it is that old.

## For an MCP server

`mcp.upstreamToken` takes the same settings, for the MCP server behind [`/mcp`](./configuration.md#mcp-mcp). Both
grants work there on any policy, because an agent makes its call again to run what was approved.

The reasoning is in [ADR 0018](../architecture/decisions/0018-short-lived-credentials.md).
