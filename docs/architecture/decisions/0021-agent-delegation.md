# ADR 0021: Work handed from one agent to another carries no more authority than any of them has

Status: accepted as a preview, 2027-01-01. Builds on [ADR 0017](./0017-agent-identity.md).

## Problem

A planner agent hands a task to a payment agent. The identity provider writes that down: the payment agent is
in the token's `act`, and the planner in the `act` nested inside it. The gateway read only the first. So a planner
that may not pay could have it done by an agent that may, and suspending the planner stopped nothing it had
already handed on. That is a confused deputy, with every credential valid.

## Decision

1. **Every agent in the chain must be in the agents file and active.** One that is not refuses the request
   before policy is asked.
2. **Authority only narrows.** An action must be in `allowed_actions` of every agent in the chain.
3. **The chain can begin with an agent.** When the file lists the token's `sub`, as an `actor` or as a `subject` that
   holds a `sub`, that agent is part of the chain and is not stated as a person. A value two agents share is
   refused.
4. **At most four agents,** the most subject sessions read. A longer chain, or one with a level that cannot be
   read, is refused whole. So is a level naming an issuer other than the token's.
5. **All of it is asked again before sending,** from the chain in the intent, as it is for the acting agent. A
   delegated hold from before the chain was stated is not sent, since it cannot say who was in it.
6. **Work belongs to its chain.** Holds, retries and MCP sessions made through one chain are not another's, though
   the same agent is acting.
7. **Policy reads the chain** at `context.agent.chain`, `context.agent.depth` and `context.agent.delegators`.

## Where this departs from RFC 8693

RFC 8693 §4.1 says actors in a nested `act` are informational, and must not be considered in access control
decisions. This does consider them, and only to refuse: nothing is allowed because of an earlier actor that
would not be allowed without one. A provider that lists parties which are not your agents, such as a proxy,
needs each of them in the agents file.

## Alternatives

- **Leave it to policy.** A policy can read the chain, but one that forgets to would be open, and suspension would not
  reach what is already held.
- **A setting to turn it off.** Then the unsafe reading is one line away, and a token gives no sign of which applies.
- **Tokens of our own for each hop.** AgentSafe issues no identities. Delegation between companies is issued and
  revoked by Decionis.

## Limits

- The chain is what the identity provider wrote. An agent that gives another its own token is not seen as a hop, and
  a `sub` that is an agent, and is not in the file by that value, reads as a person. So taking such an agent out of the file is
  weaker than suspending it, and the guide says to suspend.
- Microsoft Entra writes no `act`, so no chain.
- A payment limit on `agent` counts the acting agent, not the ones behind it.
