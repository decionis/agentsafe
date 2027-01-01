# ADR 0018: The gateway mints the upstream's credential, and MCP clients sign in with OAuth

Status: accepted as a preview, 2026-12-31. Builds on [ADR 0017](./0017-agent-identity.md).

## Problem

The gateway holds the upstream's credential so the agent never does. But what it holds is one
long-lived value in a file: the same for every agent, valid until somebody rotates it, and it tells the
upstream nothing about who asked.

On the other side, an MCP client could not sign in to `/mcp`. It had to be given a header by hand, while
MCP's own authorization specification has the client discover where to sign in and do it itself.

## Decision

### Upstream tokens

1. **Two OAuth grants.** `client_credentials`: the gateway asks as itself. `token_exchange` (RFC 8693): it
   exchanges the agent's own token for one the upstream accepts, so the upstream sees the agent, and the
   person it acts for.
2. **A governed write mints after the decision and the claim.** So one that is refused or held mints
   nothing. Reads, `/mcp` sessions and tool lists, and the reads a profile makes of a target have no
   decision to wait for, and mint when they are sent.
3. **The agent is checked after the mint, on every path that has one.** Minting can take seconds. An agent
   suspended meanwhile is not sent for, whether the request is a write, a read, in shadow, failing open or
   a tool call. A resumed hold checks the credential that resumed it as well as the one that made it. A
   profile's own reads of a target are the gateway's, and have no agent to check.
4. **No token, no request.** A token server that refuses or cannot be reached is a failure before
   dispatch (`UPSTREAM_TOKEN_REFUSED`, `UPSTREAM_TOKEN_UNREACHABLE`, `NOT_FORWARDED`), never a send
   without one. So is a grant that ran out while the token server answered.
5. **Held in memory only,** until thirty seconds before it expires, or half its life if that is shorter. An
   exchanged token is sent only for the request that presented the agent token it came from, or one that
   presents the same. A `401` from the upstream retires it, once it is five seconds old; the write is not repeated. An
   MCP session nobody is using is ended with a token already held, or not at all when there is none.
6. **A token server is asked at most once in five seconds for one token,** after a failure or a `401`, so
   callers cannot turn the gateway on it.
7. **The caller's `Authorization` never reaches the upstream** when the gateway mints one.
8. **Exchange needs the agent's token at the moment of sending.** A resumed hold uses the token presented
   to resume it, which must be the same agent's, for the same person. Under your own policy an operator approves with no agent present, so the
   gateway refuses to start with `token_exchange` for its HTTP upstream there. The same goes for an API
   profile, whose reads the gateway makes as itself. The agent's token is never stored to work around it.

### OAuth on `/mcp`

1. **A resource server only.** The gateway publishes Protected Resource Metadata (RFC 9728) naming your
   identity providers, answers `401` with where to find it, and verifies the token it is given. It issues
   no tokens and registers no clients.
2. **The token is an agent token.** `Authorization: Bearer` on `/mcp` is verified exactly as
   `AgentSafe-Agent-Token` is, on every request. Both at once is refused.
3. **A person's sign-in is a delegation.** Tokens from an MCP client carry the person in `sub` and the client
   in a claim such as `client_id`. With `clientClaim` set, that client is the agent (matched by `actor`) and
   the person is who it acts for. `clientClaim` needs
   `agentToken`, so an application's own token is not read as a person's.
4. **The client's token is never passed on.** The MCP server gets the gateway's credential or an exchanged
   token. `mcp.forwardHeader` cannot be used with it.

## Limits of the preview

- Microsoft Entra's on-behalf-of flow is not RFC 8693, so `token_exchange` does not work with it.
  [ADR 0020](./0020-entra-tokens.md) adds a grant for it.
- One token configuration for each upstream, not for each route or agent. With
  `agentsafe intercept`, one for each host ([ADR 0019](./0019-intercept-host-credentials.md)).
- `mcp.oauth.scopes` is asked of `/mcp` only, not of the HTTP API.
- Enterprise-Managed Authorization (ID-JAG) is not implemented.
- Not on hosted gateways.
