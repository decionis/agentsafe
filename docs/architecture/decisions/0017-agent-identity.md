# ADR 0017: The gateway verifies which agent is asking, before any policy is asked

Status: accepted as a preview, 2026-12-31.

## Problem

Every request through a gateway named one configured actor. A policy could not tell two agents
apart, evidence could not say which of them acted, and a request with no identity at all still
reached policy. The trusted executor has verified its callers since 0.3; the gateway had not.

Identity is not permission to act. It is the question that comes first: a policy asked about an
unknown caller has already been asked too much.

## Decision

1. **The agent presents its own identity provider's token** in `AgentSafe-Agent-Token`. The gateway
   verifies the signature, the exact issuer, the audience and the age, then finds the agent in a file
   the operator keeps. AgentSafe issues no identities.
2. **Each issuer has its own keys.** The token's `iss` selects the issuer, and only that issuer's keys
   can verify it, so one provider cannot speak for another.
3. **A token names its agent in one of two ways.** An agent's own token is matched by `subject`. A
   delegated token, with RFC 8693's `act`, is matched by `actor`. A delegated token never matches a
   `subject` entry. A provider that names the application in another claim, such as `azp`, puts it in
   people's tokens too, so `agentClaim` needs `agentToken`: a claim and value only an agent's own token
   has. Without that mark a person would be admitted as the agent. A claim every token carries is
   refused as a mark; whether another one marks anything is for the operator to check.
4. **Refused before policy.** No token, one that does not verify, an unknown agent, a suspended one,
   or an action outside the agent's list is the gateway's own refusal, `REFUSED` with a null verdict.
   Like a tenant key's, it holds in shadow and in enforcement. Reads need an identity too; the action
   list applies to governed actions only.
5. **`identity.required: false` with issuers is the way in.** A token that is presented must stand; a
   request with none goes on and is counted, so an operator can see who is left before requiring one.
6. **The agent is the intent's actor.** Its id replaces the configured actor, and `context.agent` states
   its owner, issuer and, for a delegated token, the person. All of it is inside the intent hash.
7. **Suspension does not wait for a token to expire.** The agents file is read on every request, and
   again as the last thing before an allowed action is sent, after any payment limit was asked. So
   suspending an agent, or taking a credential of its out of the file, also stops what is already held
   or being decided. What has been sent cannot be recalled. A file that cannot be read or does not check refuses every agent (`503`): falling
   back to the last good copy could undo a suspension.
8. **One agent's work is not another's.** Holds, their status and resume included, MCP sessions and the
   gateway's own record of idempotency keys belong to the agent that made them, for the person it
   acted for. A resume token alone
   resumes nothing.
9. **The request does not choose which payment limit applies.** A limit that names the gateway's actor
   type or `AI_AGENT` covers every payment, with a token or without. An `agent` limit counts the
   verified agent, or the gateway's own actor when there is none, and never an agent the request names.

## Limits of the preview

- **With `required: false`, an agent can leave its token out.** Suspension and `allowed_actions` then
  bind only agents that present one, and a caller has two `agent` budgets: its own, and the gateway's.
  The gateway says so at start.
- A hold made without a token cannot be resumed with one, so holds should drain before agents start
  sending tokens.
- An idempotency key is forwarded as the agent sent it. An upstream that remembers keys may still
  answer one agent with another's result.
- Tokens only. Client certificates and static keys stay with the trusted executor.
- A token is a bearer for its lifetime. Whoever holds it is the agent until it expires or the agent is
  suspended.
- `agentsafe mcp` over stdio reads no token, since one process serves one agent on one machine.
- Hosted tenants and acceptance runs refuse the setting.
- `subject:` sessions are separate: they say which customer a call is for. A session token is not tied
  to an agent, so another agent that holds it can present it.
