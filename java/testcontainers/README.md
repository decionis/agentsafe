# AgentSafe for Testcontainers

`com.decionis:agentsafe-testcontainers`: the AgentSafe gateway as a Testcontainers container, for
tests of a service an agent writes to. It decides on your own policy, signed for the run with a key
made for it, so a test needs no Decionis account, no Node and no CLI, and sends nothing anywhere.
Java 17; works under JUnit and TestNG.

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
  // the agent's writes go to agentsafe.getGatewayUrl()
}
```

[Java and Spring Boot](../../docs/frameworks/java.md) has the whole page, and
[`examples/springboot`](../../examples/springboot) a service tested with it.

## Build and test

```bash
mvn -B install
```

The container tests skip when no Docker is reachable; `AGENTSAFE_REQUIRE_DOCKER=true` makes that
a failure. `AGENTSAFE_IMAGE` runs another image: a mirror, or one built from this repository with
`docker build -f packages/agentsafe/Dockerfile -t agentsafe:dev .`.
