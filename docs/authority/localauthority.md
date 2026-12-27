# `agentsafe authority`: the SDKs' grant path on your own policy

The Decionis SDKs for Java, .NET and Node ask for a grant before an action runs, claim it once, and
report what happened. `agentsafe authority` answers those calls in your own network, on a policy
you signed: the policy kernel decides, the grant is held in the process, and every decision, claim
and outcome is linked on an evidence chain you can verify. No account, and nothing is sent to
Decionis. It runs on premises and in an air-gapped network as it does on a laptop.

It answers the part of the execution-authority API the SDKs call:

| Route                                                                           | What it does                                                                 |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `POST /v1/authority/grants` (`/v1/authority/enforce-and-bind`)                  | Decides one intent. An enforced `ALLOW` carries a single-use grant.          |
| `POST /v1/authority/grants/{grantId}/claims` (`/v1/execution/claim-token`)      | Claims the grant, once, for the exact intent it was issued for. Leases 30 s. |
| `POST /v1/authority/grants/{grantId}/receipts` (`/v1/execution/finalize-token`) | Records the outcome: `COMMITTED`, `FAILED` or `INDETERMINATE`.               |
| `GET /v1/authority/escalations/{id}`                                            | A held escalation as it stands; once approved, the decision with its grant.  |
| `POST /v1/protocol/evaluate-decision`                                           | The gate's plain decision, as `@DecionisGate` and `enforce` ask it.          |
| `GET /_agentsafe/healthz`, `GET /_agentsafe/readyz`                             | Liveness and readiness, without a key.                                       |

Answers follow the hosted contract: the same status codes, body shapes and reason codes
(`PROTOCOL_OUTCOME_*`, `POLICY_MATCHED`, `POLICY_ACTION_*`; `NONCE_REPLAY_DETECTED`,
`GRANT_ID_MISMATCH`, `GRANT_BINDING_MISMATCH`, `INTENT_HASH_MISMATCH`, `CLAIM_LEASE_EXPIRED`,
`AUTHORITY_IDEMPOTENCY_CONFLICT`, `MANAGED_ESCALATION_NOT_FOUND`). The Decionis OpenAPI stays the
contract; this is a subset of it.

## Start it

```sh
agentsafe policy init                  # policy.yaml: the starter thresholds
agentsafe policy sign policy.yaml      # policy.jws, policy.jwks.json and policy.key
openssl rand -base64 48 > api.key && chmod 600 api.key

agentsafe authority --policy-bundle policy.jws --trust-jwks policy.jwks.json \
  --api-key-file api.key --mode ENFORCEMENT --evidence-dir "$PWD/evidence"
```

It starts in `SHADOW` unless told otherwise: it decides and records, and issues no grant, so
`enforceAndExecute` runs nothing. A request that asks for `SHADOW` is never granted either.

In the container image, from the first release that carries it, the command is the same:

```sh
docker run --rm --name agentsafe-authority -p 127.0.0.1:8080:8080 \
  -v "$PWD:/etc/agentsafe:ro" -v agentsafe-evidence:/var/lib/agent-safe \
  -e AGENTSAFE_LISTEN=0.0.0.0:8080 -e AGENTSAFE_MODE=ENFORCEMENT \
  -e AGENTSAFE_AUTHORITY_API_KEY_FILE=/etc/agentsafe/api.key \
  -e AGENTSAFE_EVIDENCE_DIR=/var/lib/agent-safe/evidence \
  -e XDG_CONFIG_HOME=/var/lib/agent-safe/config \
  ghcr.io/decionis/agentsafe authority \
  --policy-bundle /etc/agentsafe/policy.jws --trust-jwks /etc/agentsafe/policy.jwks.json
```

`/var/lib/agent-safe` is the only path the process may write, and a named volume mounted there
starts owned by the image's user (`65532`). The evidence and the approval channel both live on it:
`XDG_CONFIG_HOME` puts the channel there, so `agentsafe approve` works through `docker exec` (see
below). Without it the authority still decides and grants; it logs `LOCAL_APPROVAL_UNAVAILABLE`
once at start, and a hold then lapses unanswered.

The key file must be readable by the process's user alone (mode `0400` or `0600`), or by root and
the process's group, as a Kubernetes Secret volume mounts it. A rotated key takes effect without a
restart.

## Call it from Java

```java
ExecutionAuthorityClient authority = ExecutionAuthorityClient.builder()
    .baseUrl("http://127.0.0.1:8080")
    .apiKey(Files.readString(Path.of("/run/secrets/agentsafe-api-key")).trim())
    .allowInsecureLoopback(true)
    .build();

EnforcedExecution<Payment> outcome = authority.enforceAndExecute(request, grant -> ledger.pay(order));
```

This is `com.decionis:decionis-java` as published (0.3.0), unchanged: the same client that talks to
Decionis. The SDK speaks plain HTTP only to a loopback address, so run the authority beside the
application (a sidecar in the same pod, or the same host), or put TLS in front of it.

## Hold an escalation for a person

When the policy escalates and the request asks for a managed escalation
(`ManagedEscalation.Request.managed()` in Java), an authority in `ENFORCEMENT` holds it instead of
asking Decionis Presence. The answer is the hosted one: `ESCALATE`, no grant, and a
`managed_escalation` locator whose status is `AWAITING_APPROVER`. The application waits on it as it
would on Decionis:

```java
AuthorityDecision pending = authority.issueGrant(request);
ManagedEscalation.View view = authority.waitForAuthorization(request, pending);
if (view.status() == ManagedEscalation.Status.GRANT_READY) {
  GrantRedemption grant = authority.claimGrant(
      view.decision().executionToken(), request, view.decision(), request.intentId());
  // run once, then recordReceipt
}
```

A person on the machine the authority runs on answers it, as for the gateway:

```sh
agentsafe approve 1cab1153-8ba9-4f13-81b1-bf07e6e48bcd --as alice
# Approved by alice: 1cab1153-… runs once when the waiting application claims its grant.
agentsafe deny 1cab1153-8ba9-4f13-81b1-bf07e6e48bcd --as alice
```

The command finds the authority through `approvals/<port>.json`, which the authority writes when it
starts in `ENFORCEMENT` and removes when it stops; the route answers a loopback peer with that
file's token and nothing else. In the container started above, run it inside, with the image's own
node (it has no shell):
`docker exec agentsafe-authority /nodejs/bin/node /app/dist/Cli.js approve <id> --as alice`. An
approval issues the grant the waiting application claims (`GRANT_READY`); a denial ends the wait
with `REJECTED`. Either is chained as `LOCAL_APPROVAL`, naming the approver as the operator gave it,
`verified: false`. The approver and verification the request asked for are recorded on the hold
(`AUTHORITY_ESCALATION_HELD`), and none of them is verified: a local approval is the operator's
word, not a Presence proof.

Hosted, a managed escalation may wait up to seven days. The policy kernel decides no intent that
lives longer than five minutes, so here a hold lasts as long as its intent, five minutes at most;
after that the application is told `EXPIRED`. An authority in `SHADOW` holds nothing and answers a
managed escalation `503 MANAGED_ESCALATION_UNAVAILABLE`.

## The gate's decision

`DecionisClient.enforce` and `@DecionisGate` call `POST /v1/protocol/evaluate-decision`. Point the
client's `baseUrl` at the authority and the same policy answers: `APPROVE`, `ESCALATE` or
`REJECT`, which the SDK reads as `ALLOW`, `ESCALATE` or `BLOCK`. The policy sees the decision type as
the action, the client's `action` map (less `type`) as its parameters and `actor.id` as the actor.
It is a decision only: no grant is issued, so nothing about it is single use. Use
`enforceAndExecute` where an action must run at most once.

## Run more than one replica

By default grants, decisions and holds live in the process (`--store memory`): run one. To run
several behind a load balancer, share a Postgres database:

```sh
agentsafe authority schema | psql "$DATABASE_URL"      # once: three tables
agentsafe authority ... --store postgres --database-url-file /run/secrets/agentsafe-db-url
```

Single use rests on conditional writes, so a grant issued by one replica is claimed on any, once,
and a hold is answered once wherever it is answered. The tables are namespaced by organization, and
`--table-prefix` names another prefix. The database holds live grants and their tokens until they
lapse (a few minutes), so protect it as you protect the API key. Give each replica its own
`--evidence-dir`: each chain records what that replica did, so one grant's claim and outcome may be
on another replica's chain than its decision.

## When it cannot decide, it fails closed

Nothing is granted on a guess. Each of these is a `503`, which the SDK treats as an authority error:
`enforceAndExecute` runs nothing (`AUTHORITY_ERROR`), and `enforce` throws.

| When                                                                                 | Answer                                     |
| ------------------------------------------------------------------------------------ | ------------------------------------------ |
| The policy cannot be asked: the bundle has expired, or the kernel refuses the intent | `503 EXECUTION_AUTHORITY_UNAVAILABLE`      |
| The store cannot be reached, or the memory store is full                             | `503 EXECUTION_GRANTS_UNAVAILABLE`         |
| An outcome cannot be written to the evidence chain; nothing is recorded, send again  | `503 EXECUTION_AUTHORITY_UNAVAILABLE`      |
| An escalation is asked of an authority in `SHADOW`                                   | `503 MANAGED_ESCALATION_UNAVAILABLE`       |
| `agentsafe approve` while the store cannot be reached                                | `503`, reason `LOCAL_APPROVAL_UNAVAILABLE` |

It refuses to start when the store cannot be reached, and `/_agentsafe/readyz` answers `503` once it
is stopping.

## What it does not do

- **Evidence only Decionis can verify.** A person's Presence proof or a producer's signed signal is
  answered `AUTHORITY_EVIDENCE_INVALID`; an observed effect at the receipt,
  `EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE`.
- **Verify an approver.** A local approval names whoever answered; Presence, approval tiers and
  approval chains stay with Decionis.

## The evidence

Each decision (`EDGE_DECISION`), claim (`AUTHORITY_GRANT_CLAIMED`), outcome
(`EDGE_EXECUTION_FINALIZED`), hold (`AUTHORITY_ESCALATION_HELD`) and answer (`LOCAL_APPROVAL`) is a
line on the `agent-safe.authority-events/1` chain, in
`evidence.jsonl` under `--evidence-dir` (else on standard output), with the process's start and
stop. The outcome line is written before the outcome is stored; if another receipt for the same
claim was stored first, an `AUTHORITY_RECEIPT_REFUSED` line follows it, so the chain never claims
an outcome that was not recorded. A restart goes on from the last line. Check it with:

```sh
agentsafe verify chain evidence/evidence.jsonl
```

The lines carry ids, hashes, verdicts and reason codes; never an action's parameters.

See [the CLI reference](../reference/cli.md#agentsafe-authority) for every option.
