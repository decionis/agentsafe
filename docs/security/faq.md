# Security FAQ

The questions a security engineer asks before letting an agent write through AgentSafe, answered
from what the repository ships and tests. Each answer links the page that holds the detail.

## Why not read-only roles, scoped tokens or IAM?

Use them: they are the floor. A role or a scope says who may call an API. It does not look at the
call. An agent allowed to issue refunds holds a token as valid for a refund of 25 as for one of
25,000, and an agent allowed to write to a database runs `DELETE FROM sessions WHERE expired` and
`DELETE FROM users` with the same credential. AgentSafe decides on the exact action: the tool and
its arguments, or the HTTP method, path and body, against your policy, before the action runs.
Give the agent the narrowest credential that still does its work, and put the policy in front of
what that credential allows ([what a preset can and cannot do](../quickstart/presets.md#what-a-preset-can-and-cannot-do)).

## How is a prompt-injected agent kept from going around it?

Not by asking the model. AgentSafe treats the agent as an untrusted caller and relies on three
chokepoints, strongest first ([bypass resistance](../bypass-resistance.md)):

1. **The system of record refuses** an instruction the authority never claimed, where it verifies
   AgentSafe's signed request.
2. **The agent never holds the credential.** The gateway holds the upstream's credential
   (`gateway.upstreamCredential`), presents it on every forward and drops any the agent sends.
3. **The network** sends the agent's traffic only through AgentSafe. That is declared in
   [`deploy/`](../../deploy), enforced by the cluster, and checked from the agent's zone by
   `agentsafe probe-containment`.

A call that is approved runs once, on a single-use grant bound to the exact request: changing one
byte after the decision makes it another intent
([claim and finalize](../authority/claim-finalize.md)).

## Can text in a web page, an email or a database row talk the policy round?

No model reads the policy. Rules are evaluated by a policy kernel, a WebAssembly module, from a
policy you sign with your own key; the same call and the same policy give the same decision. What
the kernel cannot do is understand intent: SQL and shell rules match text, so they catch an
agent's mistakes, such as a `DELETE` with no `WHERE`, but they are not a parser that holds against
input built to slip past them. That is why the presets anchor every allow rule, refuse chaining,
and send anything they do not recognise to a person
([presets](../quickstart/presets.md#what-a-preset-can-and-cannot-do)).

## What does it add to each call?

In the [overhead benchmark](../benchmarks/overhead.md), on loopback, the gateway added 0.8 ms at
the median to a read it passes through, and 3.0 ms to a governed write, the decision included; at
p99, 0.8 ms and 10.4 ms. That is one run on a shared runner; the weekly runs show how it varies. A
call that waits for a person waits only for itself.

## How is the record protected?

Each decision, approval and execution is a line on a hash-chained evidence stream: every line
carries the hash of the one before, so removing or changing a line breaks the chain where it
happened. `agentsafe verify chain <file>` checks a stream offline and names the first break
([evidence](../authority/evidence.md)). With Decionis deciding, each decision also has a signed
Decision Dossier that anyone can verify offline ([Decision Dossiers](../decision-dossiers.md)).
A local approval is recorded as the operator's word (`verified: false`), never as a verified
person.

## How does it differ from a code sandbox?

A sandbox limits what code can do to the machine it runs on. It does not judge what the code does
through a connection it was given: an agent in a sandbox with a database password can still drop
a table over the network. Run untrusted code in a sandbox, and send its calls to databases, APIs
and SaaS tools through AgentSafe. The two answer different questions.

## How does it differ from a guardrail on the model's text?

A text guardrail reads what goes into and out of the model. It helps with tone, leaked data and
off-topic answers, and it is usually a classifier or a second model, so it can be wrong and can
itself be steered. AgentSafe reads the structured call the agent makes, at the point it would take
effect, and decides by rules you can read, test and sign. Use a guardrail for what the model says,
and AgentSafe for what the agent does.

## What happens when the policy or the authority cannot answer?

The call does not run. The gateway does not start on a policy bundle it cannot verify, and names
why ([local policy](../quickstart/localpolicy.md#when-it-refuses-to-start)). When the authority
cannot be reached, it fails closed: the write is not forwarded (`AUTHORITY_UNAVAILABLE`, never a
`BLOCK`). Failing open is a setting you write, for the gateway or for one route, and every call it
lets through is marked ungoverned in the response, the report and the evidence
([failure policy](../gateway/failure-policy.md)). To start without risk, run in
[shadow](../shadow-mode.md): every call runs and each line says what your policy would have
decided.
