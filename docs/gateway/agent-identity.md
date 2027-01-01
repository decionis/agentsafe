# Agent identity

> Preview. The settings and the agents file can change in a minor release until this page says
> otherwise.

A policy decides whether an action may run. First, the gateway should know who is asking. With agent
identity on, every agent presents a token from your own identity provider, and the gateway refuses a
request whose agent it cannot verify, does not know, or has suspended. Only then is your policy asked.

AgentSafe issues no identities. Your provider says who the agent is; your agents file says which
agents you run, who owns each, and what each may ask for; your policy decides the action.

## Turn it on

It needs a [version 2](./configuration.md#version-2) configuration file:

```yaml
version: 2
identity:
  required: false # start here; see below
  issuers:
    - issuer: https://login.example.com/ # the token's iss, exactly
      audience: agentsafe-gateway # one of the token's aud
      jwksUrl: https://login.example.com/.well-known/jwks.json # or jwksFile, or both
  agents: /etc/agentsafe/agents.yaml # an absolute path
```

And the agents file:

```yaml
version: agent-safe.agents/1
agents:
  - id: billing-agent # the name in policy, evidence and reports
    owner: finance-platform # who answers for it
    tokens:
      - issuer: https://login.example.com/
        subject: 5f1c2b7e-billing # the token's sub
    allowed_actions: ["payment.*", "invoice.create"] # a name, a prefix, or "*"
    status: active # or suspended
```

The agent sends its token on every request:

```text
AgentSafe-Agent-Token: <the token>
```

The header ends at the gateway. It is never forwarded, logged or kept with a held request.

**Go in two steps.** With `required: false`, a request without a token goes on as before and is counted
(`agentsafe_requests_total{kind="agent_unidentified"}`), while a token that is presented must be good.
When that count stays at zero, set `required: true`. Until you do, an agent can leave its token out, so
suspending it or limiting its actions does not stop it. Let waiting holds finish before agents start
sending tokens: a hold made without one cannot be resumed with one.

## Whose token names the agent

| The agent has                                                                    | The token                                | In the agents file |
| -------------------------------------------------------------------------------- | ---------------------------------------- | ------------------ |
| Its own identity, as a service or workload                                       | `sub` is the agent, and no `act`         | `subject`          |
| A token to act for a person ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) | `sub` is the person, `act.sub` the agent | `actor`            |

The two never match each other, so a person's token is not taken for an agent that shares its name.

Some providers name the application in another claim, such as `azp`. That claim is in people's tokens
too, so say what marks an agent's own token:

```yaml
- issuer: https://login.example.com/
  audience: agentsafe-gateway
  jwksUrl: https://login.example.com/keys
  agentClaim: azp # compared with `subject` in the agents file
  agentToken: { claim: idtyp, value: app } # a token without it is refused
```

Check the claim against your provider's documentation: it must be one a person's token never carries.

When a person signs in through an application and the provider writes no `act`, name the claim that holds
the application with `clientClaim`, such as `client_id`. The application is then the agent, matched by
`actor`, and the person is who it acts for. It needs `agentToken` too, or an application's own token would
read as a person's. That is how [MCP clients sign in](./mcp-sign-in.md).

**Microsoft Entra:** set `provider: entra` instead of these claims ([Microsoft Entra](./entra.md)). It has not been
run against a live tenant yet, so try it in shadow first.

A token is accepted when it is signed with that issuer's own keys (`RS256`, `ES256` or `EdDSA`), its `iss`
and `aud` are the ones configured, it has not expired, and it is at most an hour old (two hours from Entra). You can name up to
ten issuers. One cannot vouch for another's agents.

## What is refused

These are the gateway's own answers: `state: REFUSED`, no verdict, and no policy asked. They hold in
shadow too, like the tenant key.

| Code                      | Status | Means                                                                 |
| ------------------------- | ------ | --------------------------------------------------------------------- |
| `AGENT_TOKEN_REQUIRED`    | `401`  | an identity is required and none was presented                        |
| `AGENT_TOKEN_INVALID`     | `401`  | the token does not verify, or does not say who the agent is           |
| `AGENT_UNKNOWN`           | `403`  | the token is good and names no agent in the file                      |
| `AGENT_SUSPENDED`         | `403`  | the agent is suspended                                                |
| `AGENT_ACTION_FORBIDDEN`  | `403`  | the action is not in the agent's `allowed_actions`                    |
| `AGENTS_FILE_UNAVAILABLE` | `503`  | the agents file cannot be read, or does not check, so no agent stands |

Reads need an identity as well. `allowed_actions` applies to governed actions, not to reads.

## Suspend an agent

Set its `status` to `suspended`. No restart is needed: the file is read on every request, so the agent's
next request is refused, however long its token has left. The file is read again just before an allowed
action is sent, so a request that is waiting for a person or for a decision does not run either. Taking
one of an agent's `tokens` out of the file does the same for what was started with it.

Replace the file in one step (write a new one, then rename it over the old). While it cannot be used,
every agent is refused, because an older copy might predate a suspension.

## Decide on the agent

The verified agent is the intent's actor, and a policy reads the rest at `context.agent`:

| Fact                 | From                                        |
| -------------------- | ------------------------------------------- |
| `agent.id`           | the agents file                             |
| `agent.owner`        | the agents file                             |
| `agent.issuer`       | the token's `iss`                           |
| `agent.credential`   | a digest of which `tokens` entry it used    |
| `agent.on_behalf_of` | a delegated token's `sub`; absent otherwise |

```yaml
- rule_id: payments-only-from-billing
  name: "Refuse a payment from any other agent"
  when:
    all:
      - { field: context.agent_safe.action.type, operator: EQ, value: payment.create }
      - { field: context.agent.id, operator: NOT_IN, values: ["billing-agent"] }
  then: { action: AUTO_REJECT }
  priority: 900
```

It is inside the intent hash, so the record of a decision names the agent, and an approval is for that
agent. Report lines carry `agent` too. A hold and an MCP session belong to the agent that made them:
another agent asking after either is told it is not there. Both are also for the one person
the agent acts for. Asking after a hold needs the agent's token
as well as the resume token.

A [payment limit](./exposure.md) on `agent` counts the verified agent, and the gateway's own actor for a
request without a token, whatever the request claims. Each agent then has its own budget, where all of
them shared one before. To cap them together, and while `required` is `false`, set a limit on the
organization as well.

A hold made with a delegated token ends when that token expires. A hold made with the agent's own token
lasts as long as any other, and the agent is checked again before it runs.

## Through `/mcp`

Send the same header on every `/mcp` request, `initialize` included. Governed tools are held to
`allowed_actions` by the action the profile names.

## What it does not do

- **It does not stop a stolen token by itself.** Whoever holds a token is the agent until it expires or
  you suspend the agent. Keep tokens short-lived.
- **It does not replace closing the direct path.** An agent that holds the upstream's credential can go
  around the gateway: let the gateway hold it (`gateway.upstreamCredential`).
- **It does not cover `agentsafe mcp` over stdio**, hosted gateways or acceptance runs in this release.
- **It is not a customer session.** [`subject`](./subject-sessions.md) says which customer a call is
  for. The two can be used together.

The reasoning is in [ADR 0017](../architecture/decisions/0017-agent-identity.md).
