# Java and Spring Boot

Banks and finance teams build on Java. You do not need an SDK to put AgentSafe in front of a
Java agent's writes: the gateway speaks HTTP, so the agent's tool sends each write to the gateway
instead of the service, and reads the gateway's answer. With your own signed policy there is no
Decionis account and nothing leaves your network, so the same setup runs on-prem and air-gapped.
[`examples/springboot`](../../examples/springboot) is a Spring Boot payments service with the
agent's tool and tests that run the gateway in a container.

## Introduction

Two pieces, one on each side of the gateway:

- **The agent's tool** sends its write to the gateway and turns the answer into what a model
  reads: it ran, it waits for a person (with the hold id), or it was refused and should not be
  tried again. [`PaymentTool`](../../examples/springboot/src/main/java/com/decionis/examples/payments/agent/PaymentTool.java)
  is one call through Spring's `RestClient`.
- **The service** refuses whatever did not come through the gateway. The gateway sends
  `AgentSafe-Gateway-Token` on every request it forwards and drops any value a caller sends;
  [`GatewayTokenFilter`](../../examples/springboot/src/main/java/com/decionis/examples/payments/GatewayTokenFilter.java)
  compares it in constant time. No Decionis grant is involved, so this works with no route out.

Run the gateway in front of the service on your own policy:

```bash
agentsafe policy init --preset payments
agentsafe policy sign policy.yaml
printf '%s' "$(openssl rand -base64 32)" > gateway.token && chmod 0600 gateway.token
AGENTSAFE_GATEWAY_TOKEN_FILE="$PWD/gateway.token" agentsafe proxy \
  --upstream http://localhost:8081 --port 8080 --mode enforcement \
  --policy-bundle policy.jws --trust-jwks policy.jwks.json
```

Start the service with `PAYMENTS_GATEWAY_TOKEN_FILE` naming the same file, and point the tool at
`http://localhost:8080`. A payment over 10,000 minor units waits for a person:
`agentsafe approve <hold_id>` on the gateway's machine runs it once.

## Testing with Testcontainers

[`com.decionis:agentsafe-testcontainers`](../../java/testcontainers) runs the gateway in a
container for a test, on a policy it signs for the run with a key made for it. No Node, no CLI
and no account on the test machine; JUnit and TestNG both work.

Add it as a test dependency:

```xml
<dependency>
  <groupId>com.decionis</groupId>
  <artifactId>agentsafe-testcontainers</artifactId>
  <version>0.1.0</version>
  <scope>test</scope>
</dependency>
```

```kotlin
testImplementation("com.decionis:agentsafe-testcontainers:0.1.0")
```

```java
Testcontainers.exposeHostPorts(port);
try (AgentSafeContainer agentsafe = new AgentSafeContainer()
    .withPolicyPreset("payments")
    .withUpstream("http://host.testcontainers.internal:" + port)
    .withGatewayToken(token)
    .withMode(AgentSafeContainer.Mode.ENFORCEMENT)) {
  agentsafe.start();
  PaymentTool tool = new PaymentTool(agentsafe.getGatewayUrl());
  ToolResult held = tool.pay(50_000, "INV-1");          // waits for a person
  agentsafe.approve(held.holdId(), "reviewer");         // runs it once
  assert agentsafe.verifyEvidence().succeeded();        // the record verifies offline
}
```

## Explanation

- **Why the service checks a token, not a grant.** A grant from Decionis is verified against
  Decionis's keys ([Verifying Provider Profile](../authority/verifying-provider.md)); with your own
  policy and no account, the gateway's token is what tells the service a request came through the
  gateway. It says the request passed the gateway, not that it was allowed: run the gateway in
  enforcement, and keep the service reachable from the gateway alone.
- **Why the tool reads headers.** A forwarded answer is the service's own body with
  `agentsafe-execution: FORWARDED`; an answer the gateway gives itself (held, refused) carries
  `agentsafe-state` and a JSON body with `reason_codes` and, for a hold, `hold_id`.
- **Air-gapped.** The image carries the policy kernel and fetches nothing. Mirror
  `ghcr.io/decionis/agentsafe:<version>` into your registry by digest and name the mirror with
  `AGENTSAFE_IMAGE`; sign the policy on-prem. Testcontainers itself pulls its helper images
  (`testcontainers/ryuk`, and `testcontainers/sshd` for `exposeHostPorts`): mirror them too, or set
  `hub.image.name.prefix` in `~/.testcontainers.properties`.

## Reference

| `AgentSafeContainer`                | Meaning                                                                                   |
| ----------------------------------- | ----------------------------------------------------------------------------------------- |
| `withPolicyPreset(name)`            | a preset `agentsafe policy init` writes, `payments` by default; signed for the run        |
| `withPolicy(yaml)`                  | your own policy YAML; signed for the run                                                  |
| `withSignedPolicy(bundle, jwks)`    | a bundle you signed yourself, and its JWKS                                                |
| `withUpstream(url)`                 | the service the gateway protects; required                                                |
| `withGatewayToken(token)`           | sent to the service as `AgentSafe-Gateway-Token`; copied in as a secret the image accepts |
| `withMode(SHADOW or ENFORCEMENT)`   | shadow by default                                                                         |
| `getGatewayUrl()`                   | where the agent sends its writes                                                          |
| `approve(holdId, as)`, `deny(...)`  | `agentsafe approve` or `deny` inside the container                                        |
| `getEvidence()`, `verifyEvidence()` | the chained evidence, and `agentsafe verify chain` on it                                  |

The image is `ghcr.io/decionis/agentsafe:1.7.0` unless `AGENTSAFE_IMAGE` or the `agentsafe.image`
system property names another.

## Troubleshooting

- **The tests are skipped.** No Docker is reachable. Set `AGENTSAFE_REQUIRE_DOCKER=true` in CI so
  a missing Docker fails the build instead.
- **The gateway refuses to start with `CONFIG_SECRET_FILE_MODE` or `_OWNER`.** A token file
  mounted by hand must belong to the image's user (65532) with mode `0400`, or to root with group
  65532 and mode `0440`. `withGatewayToken` does this for you.
- **The service answers `401 NOT_THROUGH_GATEWAY`.** The request did not come through the gateway,
  or the two hold different token files.
