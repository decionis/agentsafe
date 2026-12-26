# Spring Boot: a payments service behind AgentSafe

A Spring Boot payments service an agent writes to through the AgentSafe gateway, on your own
signed policy: no Decionis account, nothing leaves the machine.

- [`PaymentTool`](./src/main/java/com/decionis/examples/payments/agent/PaymentTool.java): the
  agent's tool. It sends the payment to the gateway and returns what a model can act on: paid,
  waiting for a person (with the hold id), or refused.
- [`GatewayTokenFilter`](./src/main/java/com/decionis/examples/payments/GatewayTokenFilter.java):
  the service refuses any request without the gateway's `AgentSafe-Gateway-Token`, so the agent
  cannot go around the gateway.
- [`PaymentsThroughAgentSafeTest`](./src/test/java/com/decionis/examples/payments/PaymentsThroughAgentSafeTest.java):
  the gateway in a container ([`agentsafe-testcontainers`](../../java/testcontainers)) on the
  `payments` preset, signed for the run. Up to 10,000 minor units runs once; over 10,000 waits for
  a person, runs once after `approve`, and a second approval is refused; over 100,000 is refused;
  a call around the gateway is refused; the evidence verifies offline.

## Run the tests

Docker running, Java 17 or later:

```bash
mvn -B -f ../../java/testcontainers/pom.xml install
mvn -B verify
```

## Run it by hand

See [Java and Spring Boot](../../docs/frameworks/java.md#introduction): sign a policy, start
`agentsafe proxy` in front of the service with a gateway token, and start the service with
`PAYMENTS_GATEWAY_TOKEN_FILE` naming the same file.
