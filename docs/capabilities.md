# Technical capabilities

Action authorization infrastructure for AI agents, in two parts:

- **AgentSafe,** the open-source runtime for Decionis Control. It stands where an agent's action meets the
  system it acts on, and lets only an allowed action through, once. You run it. Apache-2.0.
- **Decionis Control,** the commercial service. It decides, runs approvals with verified people, signs the record
  and manages policy for an organization.

AgentSafe works without Decionis: it can decide on your own signed policy, with nothing sent to us. Decionis adds what
an organization needs to govern many agents and the people who approve them.
[Where the line is, and why](../OPEN-CORE.md).

This page describes AgentSafe 1.11.0 and Decionis Control in January 2027. Each row links to the page that
holds the detail.

| Word         | Means                                                        |
| ------------ | ------------------------------------------------------------ |
| Available    | Released and supported                                       |
| Preview      | Released; its settings can change in a minor release         |
| Beta         | Open to use, and not finished                                |
| Private beta | Opened by Decionis for each customer                         |
| Reference    | Built and tested here, and not yet run against a live system |

## How an action is decided

1. AgentSafe captures the exact action: the tool and its arguments, or the method, path and body. It hashes them
   into an [intent](../spec/intent/v1/README.md). A request it cannot read one way only, such as JSON that names a field twice, is refused.
2. It checks who is asking, when [agent identity](./gateway/agent-identity.md) is on.
3. Policy answers: run it, hold it for a person, or refuse it. The policy is yours, decided in the process, or
   Decionis's.
4. An allowed action gets a grant for that intent alone, used once. Changing a byte makes it another intent.
5. AgentSafe sends the action, notes what happened, and writes the record.

If no answer comes, nothing is sent, unless you wrote otherwise for that route
([failure policy](./gateway/failure-policy.md)).

## Where it enforces

All of these are in AgentSafe.

| Place                                                         | What it governs                                                                                 | Status    |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | --------- |
| [HTTP gateway](./gateway/http-interception.md)                | Writes to an API, with no change to the agent or the API                                        | Available |
| [MCP server](./authority/mcp-server.md)                       | Tool calls to any MCP server, over stdio or HTTP                                                | Available |
| [Network interception](./gateway/transparent-interception.md) | Outbound traffic of a pod or container: reports every destination, governs the hosts you name   | Available |
| [In the agent's code](./frameworks/govern-tool.md)            | One tool in the Vercel AI SDK, OpenAI Agents SDK or LangChain                                   | Available |
| [CI workflows](./govern.md)                                   | A step in GitHub Actions, GitLab CI, Jenkins or another runner                                  | Available |
| [Trusted executor](./reference/executor.md)                   | Actions carried out by a separate process that holds the credentials                            | Available |
| [Provider-side verifiers](./authority/verifying-provider.md)  | The receiving system refuses what was never authorized: Envoy, Kong, Spring, ASP.NET Core, Rust | Available |
| [SOAP and XML](./gateway/xml.md)                              | Shows policy the fields of an XML request, and forwards its bytes unchanged                     | Available |
| [EVM transactions](./evm/README.md)                           | What an on-chain transaction does, compared with what was authorized                            | Reference |

## Identity and delegated authority

| Capability                                                                                              | AgentSafe                                                                                                                                                                                                                                                                                                                                                                                                      | Decionis Control                                                                                                                                                                                              |
| ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Verify which agent is asking](./gateway/agent-identity.md)                                             | Preview. Tokens from up to ten of your identity providers; an unknown or suspended agent is refused before policy                                                                                                                                                                                                                                                                                              |                                                                                                                                                                                                               |
| Identity providers, read by rules of their own                                                          | Preview. What ran live: [Microsoft Entra](./gateway/entra.md) for applications and people, not yet its agent identities; [Keycloak](./gateway/keycloak.md) in full; [Auth0](./gateway/auth0.md) in full, [by a contributor](https://github.com/decionis/agentsafe/issues/756#issuecomment-8290410982); [Okta](./gateway/okta.md) for a signed-in person, not yet for an agent. Others can use general settings |                                                                                                                                                                                                               |
| [Active Directory and SAML](./gateway/keycloak.md#active-directory-ldap-kerberos-and-saml)              | Through a provider that speaks to them, such as Keycloak. SAML was tried that way; Active Directory, LDAP and Kerberos were not                                                                                                                                                                                                                                                                                | Single sign-on for your people by OIDC or SAML, from the Team plan up                                                                                                                                         |
| [Agent to agent, in one organization](./gateway/agent-identity.md#when-one-agent-hands-work-to-another) | Preview. Work handed on can do only what every agent in the chain may do, up to four agents. The provider has to record the chain: Okta and Auth0 do, Entra does not, and Keycloak only in a preview of its own                                                                                                                                                                                                |                                                                                                                                                                                                               |
| [Company to company](https://docs.decionis.com/delegation-spec)                                         | Verifies a delegated grant at the receiving system                                                                                                                                                                                                                                                                                                                                                             | One company gives another's agent limited authority. It can only narrow as it is passed on, goes at most three deep below the first grant, and can be revoked. Giving it needs a paid plan; using it does not |
| [Short-lived credentials for your API](./gateway/upstream-tokens.md)                                    | Preview. Fetched once an action is allowed, as the gateway or for the agent or person                                                                                                                                                                                                                                                                                                                          |                                                                                                                                                                                                               |
| [MCP clients sign in](./gateway/mcp-sign-in.md)                                                         | Preview. OAuth, with the token checked on every request and never passed on                                                                                                                                                                                                                                                                                                                                    |                                                                                                                                                                                                               |
| [Keep the credential from the agent](./bypass-resistance.md)                                            | Available. The gateway holds it and presents it; a replaced file is used without a restart                                                                                                                                                                                                                                                                                                                     |                                                                                                                                                                                                               |
| [Customer sessions](./gateway/subject-sessions.md)                                                      | Available. Ties an agent to the one customer it is serving                                                                                                                                                                                                                                                                                                                                                     |                                                                                                                                                                                                               |

AgentSafe issues no identities. Your provider says who the agent is.

## Policy and decisions

| Capability                                                           | AgentSafe                                                                                                                                          | Decionis Control                                                                                                  |
| -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Decide                                                               | Available. [Your own signed policy](./quickstart/localpolicy.md), in the process, with no account                                                  | Hosted decisions, or [next to your service](https://docs.decionis.com/edge-enforcement) from a signed bundle      |
| Write policy                                                         | Available. YAML, with [presets](./quickstart/presets.md) for coding, infrastructure, containers and edge, support, databases, tickets and payments | Policy Writer turns plain English into rules a person reviews; drafts from a spreadsheet or from observed traffic |
| Try it before it enforces                                            | Available. [Shadow mode](./shadow-mode.md) records what would have happened                                                                        | [Shadow reports](https://docs.decionis.com/shadow-reports) across a workspace                                     |
| Test and release a policy                                            | Signing, and a key you trust                                                                                                                       | Approved test cases, a shadow stage, independent reviewers, signed releases, rollback                             |
| [Spending limits over time](./gateway/exposure.md)                   | Available, with Decionis: reserves before a payment is sent and refuses one over the limit                                                         | Keeps the ledger, per vendor, agent or organization                                                               |
| [Target has changed since the decision](./authority/target-state.md) | Available, where the executor or profile can read a version                                                                                        | Policy decides on the version                                                                                     |
| [Text guardrails](./gateway/guardrails.md)                           | Available. Amazon Bedrock Guardrails' verdict as a fact policy can read. A body it could not read whole is reported as such, and not as a pass     |                                                                                                                   |
| Use an existing policy engine's answer                               |                                                                                                                                                    | [OpenID AuthZEN](https://docs.decionis.com/authzen-interoperability) answers as an input                          |
| Stop everything                                                      | Stop the gateway, or suspend an agent                                                                                                              | A kill switch for the organization                                                                                |

## Approval by a person

| Capability            | AgentSafe                                                                                                                                                      | Decionis Control                                                                  |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Hold an action        | Available. Held in memory, or encrypted on disk so another replica can continue it                                                                             | Holds and follows it until it is answered                                         |
| Who answers           | Available. `agentsafe approve` or `deny` [on the gateway's machine](./quickstart/localpolicy.md#approve-or-deny-a-hold). The name is recorded and not verified | A verified person, by passkey. Nobody approves their own request                  |
| Where they answer     | The command line                                                                                                                                               | The console; Slack, Microsoft Teams and Webex, each in beta                       |
| More authority needed |                                                                                                                                                                | [Steps up](https://docs.decionis.com/step-up) through the tiers your policy names |
| Checked again         | Available. The agent, and the exact action, just before an approved action is sent                                                                             | Policy, signals and approval, when the grant is claimed                           |

## Evidence

| Capability              | AgentSafe                                                                                                              | Decionis Control                                                                                              |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Record of each decision | Available. A [hash-chained log](./audit-events.md) you keep                                                            | A signed [Decision Dossier](./decision-dossiers.md)                                                           |
| Check it without us     | Available. Offline [verifiers](./decision-dossiers.md) and public test vectors                                         | Published keys, and a public page to verify a dossier                                                         |
| What happened after     | Available. [Done, not done, or unknown](./execution-outcomes.md); AgentSafe never retries an unknown outcome by itself | Recorded in the dossier, and reconciled                                                                       |
| For your own systems    | Available. OpenMetrics, and JSON lines                                                                                 | Paid plans: OpenTelemetry spans to your collector, the decision log in your own Azure storage, evidence packs |
| After an incident       | Available. An [evidence bundle](./incident-response.md) that verifies offline                                          |                                                                                                               |

## Running it

| How                                                      | Who runs what                                                       | Status                                                 |
| -------------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------ |
| AgentSafe alone                                          | You run the gateway on your own policy. Nothing is sent to Decionis | Available                                              |
| AgentSafe with Decionis                                  | You run the gateway; Decionis decides                               | Available                                              |
| [Hosted gateway](./install/hosted.md)                    | Decionis runs both                                                  | Shadow mode by invitation; enforcement in private beta |
| [Self-managed Decionis](https://decionis.com/on-premise) | You run both, under a commercial license                            | Private beta                                           |

AgentSafe installs from npm, as one executable, with Homebrew, `.deb` and `.rpm` packages, a container image and a Helm
chart ([install](../README.md#install)). Decionis has SDKs for Node.js, Python, Java and .NET.

## Speed

- **AgentSafe** added 3.0 ms at the median and 11.6 ms at the 99th percentile to a governed write. That run was version
  1.8.1 at 200 requests a second on one CI machine, with a stand-in deciding on the same machine. It leaves out the
  network and the time Decionis takes. [The benchmark](./benchmarks/overhead.md), which runs weekly.
- **Decionis** aims for 99% of decisions within 500 ms and 99.9% availability over 30 days. These are
  [targets, not measurements](https://docs.decionis.com/service-levels).

Where a round trip costs too much, decide in the process.

## What it does not do

- **It cannot govern what goes around it.** If an agent holds your API's credential or has another route, it can skip the
  gateway. [Three ways to close that](./bypass-resistance.md).
- **It does not inspect a direct database connection.** It governs SQL sent through a tool or an API. The hosted
  [TCP relay](./gateway/hosted-tcp-relay.md) controls connections, not statements.
- **Policy and your API can still read two things differently:** names that differ only in letter case, and numbers of more than about
  15 digits. [What policy is shown](./gateway/http-interception.md).
- **It is not a sandbox, a secrets vault or an identity provider,** and it does not replace least privilege.
- **It does not judge whether an allowed action was wise.** It applies the policy you wrote.
- **Reads pass without a policy decision,** unless you turn on a check for them. Agent identity does apply to them.
- **AgentSafe has no web console.** You configure it in a file.

The [threat model](../THREAT-MODEL.md) and [security FAQ](./security/faq.md) go further.
