# Agent identity from Keycard

[Keycard](https://www.keycard.ai/) gives each agent its own identity, bound to the person it acts
for, and issues it short-lived access tokens. AgentSafe takes such a token as the verified identity
on each action and states it to your policy: **Keycard says who is acting and for whom; your policy
decides the exact action; only the exception waits for a person.**

A token says which agent may reach which resource for whom. It names no statement, tool or
argument, so the same token is as valid for `DROP TABLE users` as for `SELECT count(*)`. AgentSafe
decides on both together: the identity from the token and the action from the call.

## What the token carries, and where it goes

A Keycard access token is a JWT signed by your Zone (`RS256`), with the person as `sub` and the
agent application in RFC 8693's `act` claim:

```json
{
  "iss": "https://<zone-id>.keycard.cloud",
  "sub": "jordan@company.example",
  "sub_profile": "user",
  "keycard_app_id": "release-assistant",
  "act": { "sub": "release-assistant", "sub_profile": "app" },
  "aud": "https://agentsafe-gateway.example",
  "exp": 1767312000
}
```

The gateway verifies it as any [subject token](./subject-sessions.md): the signature against your
Zone's keys, `iss` exactly, `aud` holding the gateway, at most an hour old. It then states two facts
in the intent's trusted context, where your policy reads them:

| Fact              | From      | Here                      |
| ----------------- | --------- | ------------------------- |
| `session.subject` | `sub`     | the person                |
| `session.actor`   | `act.sub` | the agent acting for them |

Both are the Zone's signed statement, never a value of the request. A token whose `act` cannot be
read is refused (`JWT_ACTOR_INVALID`).

## Set it up

1. In Keycard, register the gateway as a **Resource** whose identifier is the gateway's URL, with
   the Zone Provider (Keycard STS) as its credential provider. That identifier becomes the tokens'
   `aud`.
2. Point the gateway's `subject` section at the Zone:

   ```yaml
   version: 2
   authority:
     kind: policy # your own signed policy; its files are below, or in the flags
     policyBundle: /etc/agentsafe/policy.jws
     trustJwks: /etc/agentsafe/policy.jwks.json
   subject:
     issuer: https://<zone-id>.keycard.cloud
     audience: https://agentsafe-gateway.example # the Resource identifier
     jwksUrl: https://<zone-id>.keycard.cloud/openidconnect/jwks
     claim: sub
   ```

3. The agent sends its Keycard token on each call in `AgentSafe-Subject-Token`, or exchanges it
   once at `/_agentsafe/v1/sessions` and sends the session token in `AgentSafe-Session`
   ([both ways](./subject-sessions.md#two-ways-to-present-the-customer)). Neither header is
   forwarded.

## Decide on who and what together

Rules read `context.session.actor` and `context.session.subject` beside the action. On top of the
[`coding` preset](../quickstart/presets.md):

```yaml
rules:
  - rule_id: identity-refuse-unknown-agent
    name: "Refuse any call not made by an agent application this policy names"
    when: { field: context.session.actor, operator: NOT_IN, values: ["release-assistant"] }
    then: { action: AUTO_REJECT }
    priority: 990
  # ... the coding preset's rules follow
```

A field that is absent is not in the list, so a call with no verified token, or a token that
names no agent, is refused as well.

## Try it, with no account

[`examples/keycard/src/Demo.mjs`](../../examples/keycard/src/Demo.mjs) plays the Zone
with a local key that mints tokens in this shape, and runs the gateway in enforcement on your own
signed policy in front of a stand-in SQL endpoint:

```text
Keycard Zone (stand-in) https://demo-zone.keycard.example
Each call is release-assistant acting for jordan@company.example, unless it says otherwise.

SELECT                     200  ALLOW     ran: SELECT count(*) FROM users
no token: SELECT           403  BLOCK     refused (PROTOCOL_OUTCOME_REJECT, POLICY_MATCHED, POLICY_ACTION_AUTO_REJECT)
DROP TABLE                 403  BLOCK     refused (PROTOCOL_OUTCOME_REJECT, POLICY_MATCHED, POLICY_ACTION_AUTO_REJECT)
unknown-agent: SELECT      403  BLOCK     refused (PROTOCOL_OUTCOME_REJECT, POLICY_MATCHED, POLICY_ACTION_AUTO_REJECT)
forged signature: SELECT   401  REFUSED   refused (SUBJECT_TOKEN_INVALID)
scoped DELETE              202  ESCALATE  held for a person (hold …)

A person answers the one hold, on this machine:
Approved by reviewer: … ran once (upstream 200).
```

Six calls: policy decides five, and one waits for a person. That is how approval scales: people
answer the exceptions, not every action.

## Against your own Zone

The same demo checks a token your Zone issued, against the keys the Zone publishes:

```bash
KEYCARD_ISSUER=https://<zone-id>.keycard.cloud \
KEYCARD_AUDIENCE=<the Resource identifier> \
KEYCARD_TOKEN=<an access token the Zone issued for that Resource> \
  pnpm --filter @decionis/agent-safe-example-keycard demo
```

The policy names the agent in the token's `act` (or `KEYCARD_AGENT`). A token the demo signs
itself, for `unknown-agent`, is refused before policy (`401`), since the Zone did not sign it. Run
against a trial Zone on 2026-12-25, a Keycard token for the `release-assistant` application gave
the six answers above, with that one at `401`. With `KEYCARD_AGENT` naming another agent, the
same token's `SELECT` was refused by policy, and with another audience the gateway refused the token.

## Delegation chains

The actor acting now is the outermost `act`, as RFC 8693 reads it and as
[draft-jejelowo-oauth-delegated-grant-chains](https://datatracker.ietf.org/doc/draft-jejelowo-oauth-delegated-grant-chains/)
(§3.1) names it; each `act` nested in it names the one before. The gateway states all of them, so
a policy sees who passed the work to the agent as well as the agent:

| Fact                  | Here                                                                      |
| --------------------- | ------------------------------------------------------------------------- |
| `session.actor`       | the one acting now                                                        |
| `session.actor_chain` | every actor, the one acting now first: `["release-assistant", "planner"]` |
| `session.actor_depth` | how many there are: `1` when no one delegated to the agent                |

A token whose chain has more than four levels, the links a delegated grant chain may have, or any
level without a `sub` of 1 to 200 characters, is refused (`JWT_ACTOR_INVALID`).

Write a rule on the chain with care. On a list, `CONTAINS` and `IN` match when **any** actor
matches, which is what a refusal wants:

```yaml
- rule_id: identity-refuse-retired-orchestrator
  name: "Refuse any call delegated through the retired orchestrator"
  when: { field: context.session.actor_chain, operator: CONTAINS, value: "legacy-planner" }
  then: { action: AUTO_REJECT }
  priority: 985
```

`NOT_IN` on a list matches only when **no** actor is in it, so it cannot say "refuse any actor I
did not name". To allow only the delegations you name, refuse by depth and by position:

```yaml
- rule_id: identity-refuse-unknown-delegation
  name: "Allow an agent alone, or delegated by the planner; refuse every other chain"
  when:
    any:
      - { field: context.session.actor_depth, operator: GT, value: 2 }
      - all:
          - { field: context.session.actor_depth, operator: EQ, value: 2 }
          - { field: context.session.actor_chain.1, operator: NOT_IN, values: ["planner"] }
  then: { action: AUTO_REJECT }
  priority: 985
```

A Keycard token and a delegated grant are different things. The token is what the gateway decides
on: who acts, for whom. A delegated grant under that draft is what the authority issues after it
decides: bound to one action and one executor, short-lived and claimed once, with every level of
its chain bound to a link and checked. The gateway never treats a subject token as a grant.

## Limits

- The gateway checks tokens offline, against the Zone's keys. A session Keycard revokes is
  accepted until its token expires, so keep token lifetimes short.
- The token is checked when the call arrives and is not kept with a held call, so the hold ends
  when the token does, or the session it was exchanged for (the `expires_at` of the `202`), if that
  is before the intent expires. An approval after that runs nothing (`ESCALATION_NOT_HELD`), as
  the draft's §7 asks: an earlier admission alone is not current authority. A token Keycard
  revokes before it expires is not seen, offline.
- A local approval is the operator's word (`verified: false`). For an approver verified on their
  own device, and for rules such as "the approver is not the person the agent acts for", decide in
  Decionis with [Presence](../human-approval.md).
- Over MCP, the token is verified when MCP calls reach the gateway over HTTP. `agentsafe mcp` on
  stdio has no token to verify: its `--subject` is the operator's statement, and it states no
  actor.
