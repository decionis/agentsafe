# `agentsafe authority`: the SDKs' grant path on your own policy

The Decionis SDKs for Java, .NET and Node ask for a grant before an action runs, claim it once, and
report what happened. `agentsafe authority` answers those calls in your own network, on a policy
you signed: the policy kernel decides, the grant is held in the process, and every decision, claim
and outcome is linked on an evidence chain you can verify. No account, and nothing is sent to
Decionis. It runs on premises and in an air-gapped network as it does on a laptop.

It answers the bound path of the execution-authority API, the part
`ExecutionAuthorityClient.enforceAndExecute` calls:

| Route                                                                           | What it does                                                                 |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `POST /v1/authority/grants` (`/v1/authority/enforce-and-bind`)                  | Decides one intent. An enforced `ALLOW` carries a single-use grant.          |
| `POST /v1/authority/grants/{grantId}/claims` (`/v1/execution/claim-token`)      | Claims the grant, once, for the exact intent it was issued for. Leases 30 s. |
| `POST /v1/authority/grants/{grantId}/receipts` (`/v1/execution/finalize-token`) | Records the outcome: `COMMITTED`, `FAILED` or `INDETERMINATE`.               |
| `GET /_agentsafe/healthz`, `GET /_agentsafe/readyz`                             | Liveness and readiness, without a key.                                       |

Answers follow the hosted contract: the same status codes, body shapes and reason codes
(`PROTOCOL_OUTCOME_*`, `POLICY_MATCHED`, `POLICY_ACTION_*`; `NONCE_REPLAY_DETECTED`,
`GRANT_ID_MISMATCH`, `GRANT_BINDING_MISMATCH`, `INTENT_HASH_MISMATCH`, `CLAIM_LEASE_EXPIRED`,
`AUTHORITY_IDEMPOTENCY_CONFLICT`). The Decionis OpenAPI stays the contract; this is a subset of it.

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
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD:/etc/agentsafe:ro" -v agentsafe-evidence:/var/lib/agent-safe \
  -e AGENTSAFE_LISTEN=0.0.0.0:8080 -e AGENTSAFE_MODE=ENFORCEMENT \
  -e AGENTSAFE_AUTHORITY_API_KEY_FILE=/etc/agentsafe/api.key \
  -e AGENTSAFE_EVIDENCE_DIR=/var/lib/agent-safe/evidence \
  ghcr.io/decionis/agentsafe authority \
  --policy-bundle /etc/agentsafe/policy.jws --trust-jwks /etc/agentsafe/policy.jwks.json
```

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

## What it does not do yet

- **Escalations.** An `ESCALATE` is answered as the verdict, with no grant, so nothing runs. A
  request that asks Decionis to hold it (`escalation.mode: MANAGED`) is answered
  `503 MANAGED_ESCALATION_UNAVAILABLE`. Holding it for `agentsafe approve` comes next.
- **`evaluate-decision`**, the unbound call `@DecionisGate` makes today. Use the gateway, or
  `enforceAndExecute`, until it lands.
- **Evidence only Decionis can verify.** A person's Presence proof or a producer's signed signal is
  answered `AUTHORITY_EVIDENCE_INVALID`; an observed effect at the receipt,
  `EFFECT_OBSERVER_PROVENANCE_UNAVAILABLE`.
- **More than one replica.** Grants and single use are held in the process. Run one.

## The evidence

Each decision (`EDGE_DECISION`), claim (`AUTHORITY_GRANT_CLAIMED`) and outcome
(`EDGE_EXECUTION_FINALIZED`) is a line on the `agent-safe.authority-events/1` chain, in
`evidence.jsonl` under `--evidence-dir` (else on standard output), with the process's start and
stop. A restart goes on from the last line. Check it with:

```sh
agentsafe verify chain evidence/evidence.jsonl
```

The lines carry ids, hashes, verdicts and reason codes; never an action's parameters.

See [the CLI reference](../reference/cli.md#agentsafe-authority) for every option.
