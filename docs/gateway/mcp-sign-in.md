# MCP clients sign in with OAuth

> Preview. These settings can change in a minor release until this page says otherwise.

An MCP client that supports MCP's
[authorization specification](https://modelcontextprotocol.io/specification/latest/basic/authorization) can
sign in to the gateway's `/mcp` by itself. It asks, is told which of your identity providers to use, signs
the person in there, and comes back with a token. Nobody pastes a header.

The gateway checks that token on every request. It issues none, and it is not an authorization server.

## Turn it on

It needs [agent identity](./agent-identity.md), required:

```yaml
version: 2
identity:
  required: true
  issuers:
    - issuer: https://login.example.com/
      audience: https://gateway.example.com/mcp # what your provider puts in aud
      jwksUrl: https://login.example.com/keys
      clientClaim: client_id # the claim naming the MCP client; azp at some providers
      agentToken: { claim: idtyp, value: app } # what only an application's own token has
  agents: /etc/agentsafe/agents.yaml
mcp:
  upstream: "https://billing-mcp.internal.example/mcp"
  profile: /etc/agentsafe/billing.mcp.json
  oauth:
    resource: https://gateway.example.com/mcp # the address clients use
    scopes: ["mcp.tools"] # optional: what a token must carry
```

In the agents file, the client is the agent, and the person who signed in is who it acts for:

```yaml
agents:
  - id: desktop-assistant
    owner: it-platform
    tokens:
      - { issuer: "https://login.example.com/", actor: "<the MCP client's client_id>" }
    allowed_actions: ["payment.*"]
    status: active
```

Your policy reads the person at `context.agent.on_behalf_of`. A client that is not in the file is refused,
whoever signed in with it. MCP clients that register themselves get a new id each time, so give yours a
fixed one at your provider.

`agentToken` tells an application's own token from a person's, so the first is never read as somebody
signing in ([agent identity](./agent-identity.md#whose-token-names-the-agent)). Check the claim against your
provider's documentation.

`scopes` are asked for on `/mcp`, whichever header the token came in. The HTTP API does not ask for them.

## What the client sees

| Request                                         | Answer                                                            |
| ----------------------------------------------- | ----------------------------------------------------------------- |
| No token                                        | `401`, with `WWW-Authenticate: Bearer resource_metadata="…"`      |
| `GET /.well-known/oauth-protected-resource/mcp` | the resource, your issuers and the scopes, with no sign-in needed |
| A token that does not verify                    | `401`, `error="invalid_token"`                                    |
| A token without a scope you ask for             | `403`, `error="insufficient_scope"`                               |
| A client or agent that is unknown or suspended  | `403`, with no challenge: signing in again would not help         |

Most providers put the address a client asks for in `aud`, so `audience` is usually the same as `resource`.
The gateway warns at start when none is.

The metadata address follows `resource`. Behind an ingress, route both it and `/mcp` to the gateway.

`AgentSafe-Agent-Token` still works on `/mcp`. A request with both is refused. If the gateway also has
[tenant keys](./configuration.md#the-tenant-key), clients must send theirs as well, which many cannot.

## The token stops here

The client's token is for the gateway, so it is never passed to the MCP server. Give the gateway that
server's credential (`mcp.upstreamCredential`), or let it get one
([short-lived upstream credentials](./upstream-tokens.md#for-an-mcp-server)). `mcp.forwardHeader` cannot be
used with `mcp.oauth`.

The reasoning is in [ADR 0018](../architecture/decisions/0018-short-lived-credentials.md).
