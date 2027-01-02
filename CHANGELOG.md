# Changelog

Releases of `@decionis/agent-safe-pipeline` (the library) and `@decionis/agentsafe` (the runtime).
Each entry names what an adopter can rely on and what they must do, if anything.

## Unreleased

- Runtime: a gateway that cannot fetch an identity provider's signing keys at start says which address, and why: `JWKS_UNAVAILABLE` is followed by a
  code such as `ENOTFOUND`, `HTTP_404` or `EGRESS_TLS_REJECTED`, and what to do. Nothing to do.

## Library 1.11.0, runtime 1.11.0 — 2027-01-02

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise),
with two security fixes. **Upgrade if your gateway has a content guardrail, or stands in front of an API whose JSON parser may keep
the first of two values given for one field.** Requests with a repeated field are now refused.
**Before you upgrade,** read the steps below if agents present tokens that act for someone, or if you run
`agentsafe intercept` with `holds.dir` or `evidence.journalDir` set: both change what an existing setup does.
**Upgrade to replace a leaked credential without a restart:** until now a self-hosted gateway went on sending
the old one. Agent identity now covers work one agent hands to another, and reads the tokens of Microsoft Entra, Okta, Auth0
and Keycloak. It no longer takes a token bound to a key. A `platform` policy preset is new.
Everything else starts as before. The library is unchanged apart from its version, and Govern stays at 2.3.2.

- Runtime, security fix (GHSA-x687-64x3-7ffx, reported to us privately): a content guardrail is shown the whole of a body, or says it could not read it. Before,
  text could pass unseen in several ways: in or after a value more than 64 levels deep, after text that exactly filled `maxChars`, in a
  compressed or UTF-16 body, and in a form that was also JSON. The second also applied to MCP tool arguments and the trusted
  executor's parameters. Affected: runtime 0.10.0 to 1.10.1, with `guardrail` set. **What to do:** upgrade, and expect two
  changes. A body that is compressed, in another charset or not text is `UNAVAILABLE` with the reason `OVERSIZE`, file uploads included,
  so your policy's rule for that applies. And a body that is not plainly JSON or a form, and has
  percent or `\u` escapes or plus signs beside an `=`, is shown decoded as well, which counts toward `maxChars`. [What the guardrail is shown](./docs/gateway/guardrails.md#what-the-guardrail-is-shown).
- Runtime, security fix (GHSA-34vh-cx2v-h2fr): policy is not shown a body that your API could read otherwise. A body that is JSON and names a field twice
  in one object is refused with `400 BODY_FIELD_REPEATED`. Before, policy was shown the last value and the upstream was sent both, so one
  that reads the first could act on a value policy never saw. Policy is no longer shown a JSON body, nor a fact your API profile
  reads from one, when it is in a charset other than UTF-8 or not valid UTF-8, when its `Content-Type` is not
  `application/json`, `text/json`, a `+json` type or AWS's `x-amz-json`, or when `Connection` names
  that header. `body_embedded` is then `false`, and a payment route that reads its amount from the body is refused. `text/json`, and a body
  that starts with a byte order mark, are now read. Affected: runtime 0.1.0 to 1.10.1. **What to
  do:** upgrade. In shadow mode a request with a repeated field still goes through, and policy is shown none of its body.
  [What policy is shown](./docs/gateway/http-interception.md).
- Runtime, preview: [Okta](./docs/gateway/okta.md), [Auth0](./docs/gateway/auth0.md) and [Keycloak](./docs/gateway/keycloak.md). `provider: okta`, `auth0` or
  `keycloak` on an identity issuer reads that provider's tokens by its own rules. Keycloak also brings people from Active
  Directory and SAML. Needs `version: 2`. Keycloak was run live, with SAML and not with Active Directory. Okta was for a person signed in through
  an application, and not for an agent's own token or work handed on. Auth0 has not been run live:
  [you can help](https://github.com/decionis/agentsafe/issues/756). Nothing to do.
- Runtime, preview: with [agent identity](./docs/gateway/agent-identity.md#when-one-agent-hands-work-to-another), work handed from one agent
  to another is held to what every agent in the chain may do. Each must be in the agents file and active, and the
  action in all their `allowed_actions`. Before, only the acting agent was checked. **What to do,** if agents present tokens that act for someone, through `act` or `clientClaim`:
  - List each agent it names, in a nested `act` or in `sub`, as an `actor` in the agents file, with every action it
    hands on in its `allowed_actions`. One that is missing from a nested `act` is now refused.
  - In your policy, look for an agent in `context.agent.chain`. An agent in `sub` is no longer stated at
    `context.agent.on_behalf_of`, so a rule that refuses one there stops matching.
  - Let every hold made with such a token finish before you upgrade, one for a person alone included, and every
    write whose outcome is unknown. A hold left over is not sent, and its agent must ask again.
  - A chain of more than four agents, or an `act` whose `iss` is not the token's issuer, is now refused. So is a
    `sub` that the entries of two agents share.
- Runtime, preview: [Microsoft Entra](./docs/gateway/entra.md). `provider: entra` on an identity issuer reads
  Entra's tokens by Entra's rules: the application, the person by object id, and a life of over an hour.
  `grant: on_behalf_of` gets your API a token for the person an agent acts for. Needs `version: 2`. Run
  against a live tenant for applications and people, and not yet for Entra agent identities. Nothing to do.
- Runtime, fix: a self-hosted gateway takes up a replaced secret file without a restart, as its guide said it
  did. Before, only a hosted gateway did, and the others went on sending the old credential. A replacement
  that cannot be sent is refused, and the old value stays. **What to do:** if you replaced a credential
  file and did not restart the gateway, restart it now or upgrade. If you delete secret files after start,
  expect a `SECRET_RELOAD_REFUSED` line every 30 seconds.
  [Replacing a secret](./docs/gateway/configuration.md#replacing-a-secret).
- Runtime, preview: `agentsafe intercept` can present each governed host its own credential. With
  `intercept.hosts` in `agentsafe.yaml`, each host has an `upstreamCredential` or a short-lived
  `upstreamToken`, and a `gatewayToken`, sent to that host alone and over TLS alone.
  `gateway.upstreamToken` also works with `intercept` when it governs one host. Needs `version: 2`. Off unless
  configured. Nothing to do.
  [A credential for each host](./docs/gateway/transparent-interception.md#a-credential-for-each-host).
- Runtime: each host `agentsafe intercept` governs keeps its holds and evidence in `https/<host>` or
  `http/<host>`, under the directories you set. Before, several hosts wrote one `evidence.jsonl`, which then did
  not verify. **What to do:** let waiting holds finish before you upgrade, and read evidence from the new
  place. Afterwards, delete the `*.hold` files and the `attempts` directory left directly in `holds.dir`: nothing
  reads or cleans them up, and they hold encrypted requests. [Holds and evidence](./docs/gateway/transparent-interception.md#holds-and-evidence).
- Runtime: `agentsafe intercept` runs one gateway for a host and protocol even when first connections arrive
  together. A host's secret that cannot be read, and a name that is not a plain host name, such as `0x7f.1`,
  are refusals to start. Nothing to do.
- Runtime: a `platform` [policy preset](./docs/quickstart/presets.md#platform) for agents that manage containers and edge configuration through
  Docker and Cloudflare MCP tools. Contributed by @TheoSoft-0. Nothing to do.
- Runtime, fix: asking after a held request now gives the time the hold ends. Before, it gave its intent's, which can
  be later when a session or a delegation admitted the request. Nothing to do.
- Runtime, fix: a gateway that refuses to start stops everything it had opened, which matters where one process
  hosts several. Nothing to do.
- Runtime, preview: agent identity refuses a token bound to a key (`cnf`, as DPoP and mTLS make), from any issuer. Before, it was
  taken without the proof. **What to do:** if your agents present such tokens, issue them plain bearer tokens for the
  gateway.

## Library 1.10.1, runtime 1.10.1 — 2027-01-01

A security release. **Upgrade if gateways for different upstreams share `holds.dir`**, as the hosts of one
`agentsafe intercept` do. The library is unchanged apart from its version, and Govern stays at 2.3.2.

- Runtime, security fix: a held request runs only at the upstream it was held for. Gateways that share
  `holds.dir`, a tenant and a configured `boundary.id` could resume each other's holds, so a write a person
  approved for one upstream could be sent to another. Without a configured `boundary.id`, the send was
  refused with `BOUNDARY_MISMATCH`. Affected: runtime 0.8.0 to 1.10.0, with `holds` set. Replicas of one
  gateway, which have the same upstream, still resume each other's holds. **What to do:** upgrade.
- Runtime, fix: an idempotency key's retry record links only requests to one upstream. Gateways that share
  `holds.dir` and a tenant shared these records, with or without `boundary.id`, so one could refuse a
  write with `409 IDEMPOTENCY_KEY_REUSED`, or label it a retry, because of another's. Affected: runtime
  0.8.0 to 1.10.0. **What to do:** before you upgrade, settle any write whose outcome is unknown, for it is
  not linked to its retry afterwards.
- Runtime: a gateway that is refused at start stops the local demo authority it had started. Nothing to do.

## Library 1.10.0, runtime 1.10.0 — 2027-01-01

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise),
with a security fix. **Upgrade if you run `agentsafe intercept` with `gateway.upstreamCredential` or
`gateway.gatewayToken` set.** The configuration file can now say who decides, and this release
announces what 2.0.0 removes, at least six months ahead. Three previews are new, each off until you
configure it: a gateway can verify which agent is asking, get a short-lived credential for each
upstream, and let MCP clients sign in. None has been tried with Microsoft Entra yet. Everything else
you run today starts as before; an older file prints a `DEPRECATED` line. The library is unchanged
apart from its version, and Govern stays at 2.3.2.

- Runtime, security fix: `agentsafe intercept` presented `gateway.upstreamCredential` and
  `gateway.gatewayToken` to every host it governed, and over plain HTTP where a workload spoke it, instead
  of to the one upstream they are for. Affected: runtime 0.7.0 to 1.9.0 (the token from 0.8.0), only with `--govern` and one of
  those settings. `agentsafe proxy` is not affected. With either set, `intercept` now starts only for one
  governed host with its TLS, and refuses a plaintext connection to it. **What to do:** upgrade. If you
  governed more than one host, or plain HTTP, replace the credential and the token, since other hosts, the
  network or the workload may have seen them.
  [A secret of the gateway's own](./docs/gateway/transparent-interception.md#govern).
- Runtime, preview: short-lived upstream credentials. With `gateway.upstreamToken` or `mcp.upstreamToken`,
  the gateway gets an OAuth access token once a request is allowed and about to be sent, as itself
  (`client_credentials`) or in exchange for the agent's own token (`token_exchange`, RFC 8693). No token,
  nothing sent. Off unless configured. Nothing to do.
  [Short-lived upstream credentials](./docs/gateway/upstream-tokens.md).
- Runtime, preview: MCP clients can sign in to the gateway's `/mcp` with OAuth. With `mcp.oauth`, the
  gateway says which of your identity providers to use, as MCP's authorization specification describes,
  and verifies the token on every request. `identity.issuers[].clientClaim` reads a person's sign-in as
  the client acting for them. Off unless configured. Nothing to do.
  [MCP clients sign in with OAuth](./docs/gateway/mcp-sign-in.md).
- Runtime, preview: agent identity. With `identity.issuers` and `identity.agents`, a gateway verifies the
  token an agent presents in `AgentSafe-Agent-Token`, from any of up to ten identity providers, and
  refuses a request whose agent it cannot verify, does not know or has suspended, before any policy is
  asked. `identity.required: true` refuses a request with no token, reads included. A suspended agent is
  refused on its next request, and what it had waiting does not run. The verified agent is the intent's
  actor, and a policy reads `agent.id`, `agent.owner`, `agent.issuer` and `agent.on_behalf_of`. HTTP and
  `/mcp`; needs `version: 2`. Off unless configured. Nothing to do.
  [Agent identity](./docs/gateway/agent-identity.md).
- Runtime: `agentsafe.yaml` has a `version: 2`, which names who decides instead of leaving it to be
  inferred: `authority.kind` is `policy` (your own signed policy), `decionis`, `edge` or `demo`, and a
  gateway that names none refuses to start. With `kind: policy`, a Decionis key that happens to be set
  is not used. An enforcing gateway also states `identity.required`, `true` or `false`.
  [Version 2](./docs/gateway/configuration.md#version-2).
- Runtime: **deprecated, and removed in 2.0.0:** `version: 1`, and a gateway that names no authority.
  Both work as before through 1.x, and each prints one `DEPRECATED` line at start. **What to do:**
  [move to version 2](./docs/gateway/configuration.md#moving-from-version-1) when it suits you;
  `agentsafe config` lists what is left under `deprecations`.
  [Everything 2.0 removes](./COMPATIBILITY.md#deprecated-and-removed-in-20).
- Runtime: `agentsafe init` writes `version: 2` and names its authority: `decionis` when a key or a
  stored login is at hand, else `demo`. **What to do:** if you run `init` first and connect Decionis
  later, set `authority.kind: decionis`; a key alone no longer switches that file.
- Helm chart and the Linux package's example: `version: 2`, with `kind: decionis`. **What to do:** if
  you set `image.tag` to a runtime before 1.10.0, remove it; that runtime refuses the file.
- Runtime, fix: the trusted executor (`agentsafe serve`) counts the life of a token it gets with
  `private_key_jwt` from when it asked, not from when the answer arrived. A slow token server could make it
  use a short-lived token after it expired. One that has expired on arrival is refused with
  `DOWNSTREAM_TOKEN_INVALID`, and nothing is sent. Nothing to do.
- Repository: what only a Decionis workspace or licence uses is in `packages/agentsafe/src/decionis`,
  a lint rule keeps the rest from importing it, and CI runs the built command line on a policy of its
  own with no route to any other host. Nothing to do.
- Runtime: `subject.taskClaims: true` reads `task_basis`, `txn` and `task_iat` from a verified
  subject token and states `session.task_basis`, `session.task_txn`, `session.task_iat` and
  `session.task_age_seconds`, so a policy can refuse an old task whose token is new. Off by default,
  and experimental: it follows an individual Internet-Draft, draft-cadena-oauth-task-basis-02, and
  can change with it. HTTP calls only.
  [How old the task is](./docs/gateway/subject-sessions.md#how-old-the-task-is).

## Library 1.9.0, runtime 1.9.0 — 2026-12-31

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise),
with a security fix. **Upgrade if your gateway configures both `guardrail` and `mcp`.** It also lets
`agentsafe mcp` run on your own signed policy with no tool profile, adds a preset for Linear and Jira,
and ships Govern 2.3.2. The library is unchanged apart from its version.

- Runtime, security fix (GHSA-f93j-44xm-c7vh, reported by langqqwu): a gateway's content guardrail is
  now asked about governed tool calls through `/mcp`, as it is about HTTP requests, and its verdict is
  bound as `signals.guardrail`. Before, those calls reached the authority without a verdict, so a
  policy that refuses only on one could allow a call the guardrail would have flagged. HTTP requests,
  the trusted executor and gateways without a guardrail are not affected. **What to do:** upgrade;
  no setting changes. Each governed tool call now makes one guardrail request, in shadow as well.
  [Guardrails](./docs/gateway/guardrails.md#mcp-tools).
- Runtime: `agentsafe mcp` over stdio asks the guardrail `AGENTSAFE_GUARDRAIL_PROVIDER`, `_ID`,
  `_VERSION` and `_REGION` name; it ignored them before. **What to do:** if they are set where you run
  `agentsafe mcp`, set the provider, id and version with a Decionis key, or none. Set in part, or
  beside `--policy-bundle`, they stop it from starting (`MCP_GUARDRAIL_INVALID`).
- Runtime: `agentsafe mcp` needs no `--profile` with your own policy (`--policy-bundle` and
  `--trust-jwks`). The policy decides on every tool the server lists at start, by name and arguments,
  except those named with `--read`. A tool no rule matches waits for a person, and a tool the server
  adds later stays hidden until the next start. A policy that ends by allowing everything else, as the
  `payments` preset does, allows every such tool: start from another preset. A command that names a
  profile behaves as before, and a Decionis key still needs one.
  [Your own policy, no profile](./docs/authority/mcp-server.md#with-your-own-policy-no-profile).
- Runtime: `agentsafe policy init --preset tracker` writes a policy for an agent working tickets
  through Linear or Jira MCP servers: reads, new issues and new comments are allowed, edits and
  transitions wait for a person, and deleting an issue or a project is refused. Contributed by
  @allyxzs. [Policy presets](./docs/quickstart/presets.md#tracker).
- Runtime: `policy init` and `policy sign` print an `agentsafe mcp` command that starts. `policy init`
  printed one that was refused for want of `--mode` and `--profile`.
- Govern 2.3.2: Govern accepts a decision that names the workflow contract it was made under
  (`workflow_contract`), and refuses one whose key, version or digest is malformed. Before, any
  decision carrying the field failed closed. **What to do:** upgrade Govern if your workspace pins
  workflow contracts.

## Library 1.8.1, runtime 1.8.1 — 2026-12-28

A patch release that ships Govern 2.3.1, so `go install` of Govern works again. The library and the
runtime are unchanged apart from their version.

- Govern 2.3.1: the Go module moves to `github.com/decionis/agentsafe/govern/v2`, so
  `go install github.com/decionis/agentsafe/govern/v2/cmd/govern@v2.3.1` works. Govern 2.3.0 was
  released under the old path, `github.com/decionis/agent-safe-pipeline/govern/v2`, which resolves
  from the read-only archive and has no 2.3.0, so `go install` of 2.3.0 fails at either path; the
  archives, Homebrew and the action are unaffected. Versions up to 2.2.0 stay at the old path. The
  binary is otherwise 2.3.0's. [Renaming the repository](./docs/project/rename.md).

## Library 1.8.0, runtime 1.8.0 — 2026-12-28

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise)
that ships Govern 2.3.0. Upgrade Govern: 2.2.0 passed `DECIONIS_API_KEY` to the command it gated.
Govern 2.3.0 also runs on Azure Pipelines, reads what a pull request changes, and applies exactly a
saved Terraform plan. The runtime can show the policy author's rationale in a Presence approval
(`PRESENCE_AUTHORITY_REASON`). The library is unchanged apart from its version.

- Runtime: `PRESENCE_AUTHORITY_REASON=enabled` matches a Protocol service that includes the policy
  author's rationale in an approval requirement. The gateway, the executor, the MCP server on your
  own policy and the standalone authority read it at startup; unset, empty or `disabled` keeps the
  existing presentation. An engine whose module does not declare `presence_authority_reason`
  refuses to start when it is enabled. [What each verdict does](./docs/edge-evaluator.md#what-each-verdict-does).
- Govern 2.3.0, security fix: the gated command no longer inherits Govern's credentials. Govern
  2.2.0 passed its whole environment to the command, `DECIONIS_API_KEY` included. The command now
  gets the decision's identifiers and `DECIONIS_CLAIM_ATTESTATION`, never `DECIONIS_API_KEY`,
  `DECIONIS_API_KEY_FILE`, `GOVERN_GITHUB_TOKEN`, `GOVERN_GITLAB_TOKEN` or `GOVERN_AZURE_TOKEN`,
  nor `SYSTEM_ACCESSTOKEN` when Govern posts the Azure Repos thread with it. A command that needs
  a token of its own reads it under another name.
- Govern: runs on Azure Pipelines (`TF_BUILD`): output variables, the run's summary tab, warnings
  and errors as logging commands, and the verdict as one thread on an Azure Repos pull request.
  `govern init --host azure` writes a step template pinned to a release and checked against its
  SHA256SUMS on Linux, macOS and Windows agents. No change subject is sent from Azure Pipelines
  until Decionis has a change surface for it.
- Govern: `govern init` writes an enforcing workflow by default, with shadow named beside it as the
  way to watch first.
- Govern: a run without `DECIONIS_API_KEY` is never a silent green. Every runner raises a warning,
  and the summary and the comment say "Not governed: no DECIONIS_API_KEY".
- Govern: on a pull or merge request, Govern reads what the change touches from the checkout and
  sends it in the intent as `context.govern.change_facts` (`gitgovern.change-facts/1`, with the
  line each weakening signal starts on) and `context.govern.authorship` (agent, human or unknown,
  and why). `--base`, `--no-change-facts` and `GOVERN_AGENT_ACCOUNTS` configure it, and the
  starters fetch the whole history. [Change facts](./govern/README.md#change-facts).
- Govern: the comment and the run summary are six sections: Decided, Because, Facts, AI flags
  (unsigned), Next and Proof. Shadow says "Would have been held" or "Would have been blocked". On
  a BLOCK, an ESCALATE or a gated deploy or apply, Govern asks Decionis for an unsigned why and
  next line from the facts and paths, never the code, for 10 seconds at most; it only ever adds
  risk, and the comment is complete without it. `--ai off` (`GOVERN_AI=off`, the action's `ai`
  input) asks for none. With `comment: "true"`, the action now passes the job's token, so the
  comment is posted. [The decision comment](./govern/README.md#the-decision-comment).
- Govern: every request names Govern: `User-Agent: decionis-govern/<version> (<runner>)` and
  `x-decionis-source: govern`.
- Govern: `govern terraform <tfplan> [-- <apply options>]` decides on a saved plan and applies
  exactly it. What the plan changes travels under `context.infrastructure` (counts, resource
  types, providers and up to 500 addresses with their action; never an attribute value), the plan
  file's SHA-256 is the grant's `expected_effect_digest`, and a plan that changed after the
  decision is refused (`PLAN_CHANGED`). [Terraform](./govern/README.md#terraform-govern-terraform).
- Govern: the agent pull request example no longer guesses `agent_generated` from a login and
  sends it as a fact; it gates the merge on the facts Govern reads.
- Java: the release publishes `com.decionis:agentsafe-testcontainers` to Maven Central, starting
  with 0.1.0, as it does the Java verifier: when the module's version is not yet there.
  [Java and Spring Boot](./docs/frameworks/java.md#testing-with-testcontainers).

## Library 1.7.0, runtime 1.7.0 — 2026-12-27

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise):
`agentsafe authority` answers the Decionis Java and .NET SDKs on your own signed policy, with no
account; the gateway's `/mcp` holds an escalated tool call for `agentsafe approve`; a subject
token's delegation is stated to the policy as `session.actor` and `session.actor_chain`; and
`com.decionis:agentsafe-testcontainers` runs the gateway in a Java test. Two behaviours change. A
held HTTP request that carried one of the gateway's own headers has a different `request_sha256`,
since its intent no longer covers those headers. A subject token whose `act` claim nests more than
four actors, or has a level that names no `sub`, is refused (`JWT_ACTOR_INVALID`). The library is
unchanged apart from its version.

- Runtime: `agentsafe authority` answers the Decionis SDKs' grant path on your own signed policy:
  `POST /v1/authority/grants`, the grant's claim and its receipt, with the hosted contract's status
  codes, body shapes and reason codes. The published `decionis-java` 0.3.0 client's
  `enforceAndExecute` runs an allowed action once on a claimed grant and records its outcome, with
  no change and no account; nothing is sent to Decionis. Each decision, claim and outcome is linked
  on the `agent-safe.authority-events/1` chain (`agentsafe verify chain`). In `ENFORCEMENT`, a
  managed escalation is held for `agentsafe approve` and `deny`, and the SDK's
  `waitForAuthorization` receives the approved grant (`GRANT_READY`) at
  `GET /v1/authority/escalations/{id}`; a hold lasts as long as its intent, five minutes at most.
  `POST /v1/protocol/evaluate-decision` answers `DecionisClient.enforce` and `@DecionisGate` with a
  decision and no grant. `--store postgres` lets several replicas share grants, decisions and holds,
  each used once wherever it is claimed (`agentsafe authority schema` prints the tables).
  Where its approval channel cannot be written, it still decides, logs `LOCAL_APPROVAL_UNAVAILABLE`
  once, and lets a hold lapse, as the gateway does.
  [`agentsafe authority`](./docs/authority/localauthority.md).
- Image: `/var/lib/agent-safe` now exists, owned by the runtime's user (`65532`), so a named volume
  mounted there starts writable: `-v agentsafe-evidence:/var/lib/agent-safe` with
  `AGENTSAFE_EVIDENCE_DIR` needs no `chown`. Before, a new named volume was owned by root and the
  process could not create its evidence directory.
- Runtime: the gateway's `/mcp` holds a tool call your own policy escalates for
  `agentsafe approve`, as `agentsafe mcp` does on stdio. In enforcement with `--policy-bundle`, the
  model is told the hold id (`approver: "local"`, `hold.holdId`); once approved, the same call made
  again in the same agent session runs once, on a single-use grant bound to the held intent. Before,
  such a call was refused as one nobody could approve (`ESCALATION_NOT_RESUMABLE`,
  `PRESENCE_NOT_CONFIGURED`). A gateway with no approval channel open still refuses it, now naming
  no Presence (`approver: "none"`). An agent platform that reaches its MCP servers over HTTP can now
  be run on your own policy with a person in the loop and no Decionis account.
  [Approve or deny a hold](./docs/quickstart/localpolicy.md#through-the-gateways-mcp).
- Java: `com.decionis:agentsafe-testcontainers` (`java/testcontainers`) runs the gateway in a
  Testcontainers container on your own policy, signed for the run, with `approve`, `deny` and
  `verifyEvidence` in the container; no account, no Node, nothing sent. A Spring Boot payments
  example (`examples/springboot`) tests an agent's tool through it, with the service refusing any
  request without the gateway's token. [Java and Spring Boot](./docs/frameworks/java.md). Not yet
  on Maven Central.
- Runtime: a subject token's `act` claim (RFC 8693) is stated to the policy as `session.actor`:
  the outermost actor's `sub`, beside `session.subject`, on the HTTP gateway and on MCP served
  through it. An agent identity such as Keycard's, with the person in `sub` and the agent
  application in `act`, can now be decided on together with the action. A token with no `act`
  states no actor; one whose `act` names no `sub` of 1 to 200 characters is refused
  (`JWT_ACTOR_INVALID`). An MCP hold is keyed by the actor too, so one agent's approved call does
  not run for another. [Agent identity from Keycard](./docs/gateway/keycard.md),
  [`examples/keycard`](./examples/keycard), which also runs against your own Zone.
- Runtime: fixed. A held HTTP request that carried one of the gateway's own headers (the tenant
  key, a session or subject token, the gateway token, or the upstream credential header) could not
  be approved: the approval was refused `PAYLOAD_BINDING_MISMATCH`, since the intent covered those
  headers and the held copy, rightly, did not. The intent now covers the request without them, as
  it is held and as it is forwarded, so its `request_sha256` changes for such a request.
- Runtime: the whole delegation is stated, not only the actor acting now: `session.actor_chain`
  lists every actor of the token's `act`, the one acting now first, and `session.actor_depth`
  counts them, so a policy can refuse a call delegated through an orchestrator it does not trust.
  A chain of more than four levels, or with a level that names no `sub`, is refused
  (`JWT_ACTOR_INVALID`). On a list, `CONTAINS` and `IN` match any actor and `NOT_IN` matches only
  when none is listed; [Delegation chains](./docs/gateway/keycard.md#delegation-chains) shows how
  to allow only the chains you name. An MCP hold is keyed by the whole chain.
- Runtime: a held call ends when the subject token or session that admitted it does, if that is
  before its intent expires; the `202` names that time in `expires_at`. An approval given after it
  runs nothing (`ESCALATION_NOT_HELD`), since the token is not kept to check again.
- MCP Registry entry: fixed. `--mode` said ENFORCEMENT needs a Decionis key; your own signed
  policy enforces with none. The entry now offers `--policy-bundle` and `--trust-jwks`, and says
  so. It reaches the registry with the next release.
- Runtime: a `database` policy preset (`agentsafe policy init --preset database`) for an agent
  using a hosted database MCP server such as Supabase or Neon: reads and `SELECT` are allowed,
  migrations, branch and project changes and writing SQL wait for a person, and deleting a project
  or `DROP`, `TRUNCATE` and an unbounded `DELETE` or `UPDATE` are refused.
  [`database`](./docs/quickstart/presets.md#database).
- Runtime: the gateway's and the executor's JSON responses write `<`, `>` and `&` as `\u003c`,
  `\u003e` and `\u0026`, so a value echoed from a request cannot be read as markup. The decoded JSON
  is unchanged; a client that compares the raw bytes sees the escapes.

## Library 1.6.0, runtime 1.6.0 — 2026-12-25

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise):
`agentsafe approve` and `deny` now answer a hold of your own policy in front of an MCP server, not
only in front of an HTTP service. One behaviour changes, for `agentsafe mcp --policy-bundle` in
enforcement: an escalated call that the model was told nobody could approve is now held with a hold
id, and the model is told to ask for `agentsafe approve`. The library is unchanged apart from its
version.

- Runtime: `agentsafe approve` and `deny` answer an `agentsafe mcp` hold of your own policy.
  In enforcement, `agentsafe mcp --policy-bundle` (and a preset demo served to a client) holds an
  escalated tool call instead of telling the model nobody can approve it: the model is told the
  hold id and the command to ask for (`retry: "after-approval"`, `approver: "local"`,
  `hold.holdId`). An approval runs nothing at once; when the agent makes the same call again it is
  issued a single-use grant bound to exactly the held intent and forwarded once. A denial refuses
  it (`LOCAL_APPROVAL_DENIED`). Each answer is a `LOCAL_APPROVAL` line on the evidence chain,
  `verified: false`. The process writes the same `approvals/<port>.json` channel as
  `agentsafe proxy`, for a loopback listener of its own, and a held call waits five minutes. If the
  channel cannot be opened it says `LOCAL_APPROVAL_UNAVAILABLE` and behaves as before
  (`approver: "none"`). `MCP_STARTED` names `escalation: "LOCAL"`.

## Library 1.5.0, runtime 1.5.0 — 2026-12-25

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise):
`agentsafe mcp --demo` plays an infrastructure agent and a support agent on their presets, beside
the coding and billing ones, so each preset can be watched deciding with one command. Nothing
changes for an adopter who does not run the demo. The library is unchanged apart from its version
and its README's Scorecard badge.

- Runtime: `agentsafe mcp --demo --scenario infrastructure` and `--scenario support` play two more
  agents on their presets, beside `coding` and `billing`. `infrastructure` fronts a synthetic
  cluster: `kubectl get pods` and `terraform plan` are allowed, scaling a deployment to zero waits
  for a person and `terraform destroy` is refused. `support` fronts a synthetic helpdesk: an
  internal note and an email to on-call are allowed, an email to a customer waits for a person and
  an `@channel` post is refused. Each adds to a client as `agentsafe-<scenario>-demo`.
  `MCP_SCENARIO_UNKNOWN` now lists the four scenarios.

## Library 1.4.0, runtime 1.4.0 — 2026-12-24

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise)
for developers whose agents touch code, databases and infrastructure rather than payments:
`agentsafe policy init --preset <name>` starts from rules for a coding agent, infrastructure, support
or reads only, and `agentsafe mcp --demo --scenario coding` shows the coding preset deciding a
repository and a database. Nothing changes for an adopter who uses neither: `policy init` with no
`--preset` and `mcp --demo` with no `--scenario` behave as in 1.3.0. The library is unchanged
apart from its version.

- Runtime: `agentsafe mcp --demo --scenario coding` plays a coding agent instead of a billing one:
  a synthetic repository and database in the process, decided by the `coding` preset on the policy
  kernel, signed with a key made for the run. A `SELECT` and a draft pull request are allowed, a
  `DELETE` with a `WHERE` stops for a person, `DROP TABLE users` is refused and
  `delete_repository`, in neither the profile nor the reads, stays hidden. Started by an MCP client,
  it serves those tools (`claude mcp add agentsafe-coding-demo -- npx -y @decionis/agentsafe mcp
--demo --scenario coding`). `--demo` with no `--scenario` is the billing demo, unchanged.
  `--scenario` without `--demo` is `MCP_SCENARIO_WITHOUT_DEMO`; an unknown name is
  `MCP_SCENARIO_UNKNOWN`.
- Runtime: `agentsafe policy init --preset <name>` writes a policy for the writes developers fear
  handing an agent, in the standard Decionis rule format. `coding` covers database, GitHub and
  shell tools: a `DROP TABLE`, a `DELETE` with no `WHERE`, a force push to `main` and `rm -rf ~`
  are refused, and a scoped `DELETE`, a merge and a publish wait for a person. `infrastructure`
  covers kubectl, terraform, helm and cloud CLIs, `support` covers Slack, email and tickets, and
  `strict` allows reads only. `payments` is the 1.3.0 starter, which `policy init` still writes
  with no `--preset`, now naming the others. An unknown name is refused, listing the presets
  (`POLICY_PRESET_UNKNOWN`, exit `2`). Every verdict on the
  [presets page](./docs/quickstart/presets.md) is tested on the published kernel.
  The `coding` SQL rules also read an HTTP request body's `sql` or `query`, so the preset decides
  a SQL-over-HTTP API behind `agentsafe proxy` the same way as an MCP database tool.

## Library 1.3.0, runtime 1.3.0 — 2026-12-24

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise):
it enforces your own signed policy with no Decionis account (`agentsafe policy init`, `agentsafe
policy sign`, `--policy-bundle`), answers its holds on the same machine (`agentsafe approve`,
`agentsafe deny`), and adds the `evm` adapter family. It is the first release from
`decionis/agentsafe`. Most adopters upgrade with no change. Two defaults change so that the demo
authority's synthetic policy never enforces in front of a real service; read the entries below if
you do either of these:

- run `agentsafe proxy` (or `run`, `gateway`, `intercept --govern`) in enforcement with no
  Decionis key in front of an upstream that is not loopback; or
- rely on `agentsafe init` writing `authority.mode: enforcement` when no `--mode` is given.

The local doubles' and the demo's reason codes now match what Decionis returns; verdicts are
unchanged.

- The repository moved from `decionis/agent-safe-pipeline` to `decionis/agentsafe`. Links, package
  metadata, the release-signing identity and the Homebrew tap URL name the new repository. The old
  name is a read-only archive. It keeps commits pinned by `decionis/govern` v2, Go module versions
  under the old path and the v1.2.0 downloads working; it does not redirect. If you tapped before
  the move, re-point the tap ([macOS install](./docs/install/macos.md#homebrew)). Tags up to v1.2.0
  verify against the old signing identity ([release tag signing](./docs/release-tag-signing.md)).
  Package names, the CLI, images and JSON Schema `$id`s are unchanged.
- Runtime: `agentsafe approve <hold-id>` and `agentsafe deny <hold-id>` answer an ESCALATE your
  own policy raised in front of an HTTP service, on the machine the gateway runs on. The gateway
  holds the request under a `hold_id`; an approval issues a single-use grant bound to exactly that
  intent (its hash, organization and expiry) and runs it once through the local verifier and replay
  store; a denial refuses it and nothing runs. One answer per hold: a second one, or an approval
  after a denial, is `LOCAL_APPROVAL_ALREADY_DECIDED`, and a lapsed hold is `ESCALATION_NOT_HELD`.
  Each answer is a `LOCAL_APPROVAL` line on the evidence chain naming the hold, the decision, when
  and who (the operating-system user or `--as`), with `verified: false`: never Presence. The command
  reaches the gateway through its loopback route with a token `agentsafe proxy` writes at start to
  `approvals/<port>.json` (`0600`) in AgentSafe's directory. A gateway with a Decionis authority
  refuses a local answer (`LOCAL_APPROVAL_REFUSED`). `agentsafe mcp` holds cannot be answered this
  way yet. See [Approve or deny a hold](./docs/quickstart/localpolicy.md#approve-or-deny-a-hold).
- Runtime: enforce your own policy with no Decionis account. `agentsafe policy init` writes a
  starter `policy.yaml` (the demo's thresholds as rules); `agentsafe policy sign` signs it with an
  Ed25519 key of yours (made, `0600`, when absent; never printed) as a bundle the policy kernel
  loads, and writes the JWKS it is trusted through. `agentsafe proxy` and `agentsafe mcp` take
  `--policy-bundle` and `--trust-jwks` (in the file, `authority.policyBundle` and
  `authority.trustJwks`): the kernel decides in the process, trusting your key alone, ALLOW and
  BLOCK offline on single-use local grants, and an ESCALATE is held, with no Decionis approval.
  Nothing is sent to Decionis: no entitlement is read and no usage is counted or reported, and what
  would ask Decionis (exposure routes, acceptance, Presence, `ON_UNAVAILABLE=hosted`, usage reports,
  an entitlement file) is refused at start. A bundle it cannot use (another key, expired, another
  organization, unsigned, a missing JWKS) refuses the start, naming why under the setting you used
  (`--policy-bundle`, `--trust-jwks`, the file's key or the variable). The single executable does
  not carry the kernel; use the npm package or the image. Nothing changes for a deployment with a
  Decionis key. See [Enforce your own policy](./docs/quickstart/localpolicy.md).
- Library: `EdgeDecisionAuthority` takes `escalation: "hosted" | "local"`. `hosted`, the default,
  hands an ESCALATE in enforcement to the hosted authority as before; `local` answers it as the
  verdict, with no authorization, for the caller to hold or refuse (a deployment with no hosted
  authority). Any other value refuses construction (`EDGE_ESCALATION_INVALID`).
- Docs: `OPEN-CORE.md` splits free and Decionis by feature, in one table. Free in this repository
  is what one team needs to put its agents' writes under a policy. Decionis is what an organisation
  needs to govern many agents and their approvers. The README's "What it costs" is now "Open source
  and Decionis" and names no quota.
- Docs: the README says what AgentSafe is in its first line, shows the MCP demo's real walkthrough
  as a recording beside the boundary test, and shows `governTool()` wrapping a Vercel AI SDK tool.
  `docs/images/demo/mcp.tape` re-renders the recording with VHS.
- Docs: `OPEN-CORE.md`, the READMEs and the edge-evaluator page now say what ships. The policy
  kernel, `@decionis/policy-kernel`, is Apache-2.0 and installed with `@decionis/agentsafe`. It
  decides in your process on a signed policy bundle. They said the edge evaluator was licensed
  separately and that no open production engine existed; that is true only of the deprecated
  `agentsafe` engine's module. The free tiers are also stated apart: `login --provision` decides in
  shadow with no sign-up, and a free account enforces up to the free plan's allowance.
- Docs: four reader guides left the repository root. `ONBOARDING.md` is now
  `docs/onboarding.md`, `EVALUATION-PATH.md` is `docs/evaluation.md`, `ARCHITECTURE.md` is
  `docs/architecture/README.md` and `DEPENDENCY-LICENSES.md` is `docs/project/licenses.md`. Their
  content is unchanged. A link to an old path on GitHub stops resolving; the npm READMEs published
  before this release still carry the old evaluation-path link.
- Library: the local doubles answer with the reason codes Decionis gives a decision a policy rule
  made, in its order: `PROTOCOL_OUTCOME_APPROVE`, `POLICY_MATCHED`, `POLICY_ACTION_AUTO_APPROVE` for
  ALLOW; `PROTOCOL_OUTCOME_ESCALATE`, `POLICY_MATCHED`, `POLICY_ACTION_ESCALATE` for ESCALATE;
  `PROTOCOL_OUTCOME_REJECT`, `POLICY_MATCHED`, `POLICY_ACTION_AUTO_REJECT` for BLOCK. `LocalAuthority`
  in `./testing` answered `POLICY_AUTONOMOUS_LIMIT`, `HUMAN_APPROVAL_REQUIRED` and
  `POLICY_HARD_LIMIT_EXCEEDED`, and `createFixtureAuthorityPair` answered `FIXTURE_ALLOW`,
  `FIXTURE_ESCALATE` and `FIXTURE_BLOCK`; Decionis returns none of them. A governed tool's
  `reason`, and a refusal's message, is the first code. Verdicts are unchanged. If a test of yours
  matched one of the old codes, match the new ones, as you would against Decionis. `govern`'s own
  test double answers the same.
- Runtime: the local demo authority's decisions carry the reason codes Decionis returns when a
  policy rule decides, in the order the hosted execution route gives them:
  `PROTOCOL_OUTCOME_APPROVE`, `POLICY_MATCHED`, `POLICY_ACTION_AUTO_APPROVE` for ALLOW;
  `PROTOCOL_OUTCOME_ESCALATE`, `POLICY_MATCHED`, `POLICY_ACTION_ESCALATE` for ESCALATE;
  `PROTOCOL_OUTCOME_REJECT`, `POLICY_MATCHED`, `POLICY_ACTION_AUTO_REJECT` for BLOCK. They were
  `POLICY_AUTONOMOUS_LIMIT`, `HUMAN_APPROVAL_REQUIRED` and `POLICY_HARD_LIMIT_EXCEEDED`, which
  Decionis never returns. The terminal's `Reason` row shows the first. The demo's thresholds and
  verdicts are unchanged. If a test of yours matched a demo reason, match the new codes, as you
  would against Decionis.
- Library: `LocalAuthority` in `@decionis/agent-safe-pipeline/testing` takes an optional
  `policyReasonCodes` hook (`LocalAuthorityPolicyReasonCodes`) that names the reason codes for
  each verdict its policy gives, in order; without it, or when it returns no codes, the reasons
  are the defaults they were. The double's assumption-breach rule now holds any ALLOW the policy
  gave on its own, whatever codes it carries.
- Runtime: an `evm` adapter family for on-chain transactions (`evmHandlers`, `EvmAdapter`,
  `JsonRpcEvmTransport`, `EvmExecutor`). It reads ERC-20 `transfer`, `transferFrom` and `approve`
  calldata itself, so the policy decides on the token, recipient or spender and amount the bytes
  carry. It refuses an action whose type and calldata disagree, sends through a signer you run
  over JSON-RPC (AgentSafe holds no key), and compares the mined transaction and the token's own
  event with what was authorized. `agentsafe actions manifest --family evm` describes its action
  space. It does not ask under a cross-company delegation yet (#637). Nothing to do unless you
  adopt it; see [EVM transactions](./docs/evm/README.md).
- Runtime: `agentsafe proxy` (and `run`, `gateway`) no longer enforces the local demo authority's
  synthetic policy in front of a real service. Without a Decionis key, enforcement (the demo
  authority's default) in front of an upstream that is not `localhost`, `127.0.0.0/8` or `::1`
  refuses to start with `PROXY_AUTHORITY_DEMO_ENFORCING` (exit `2`; `REFUSED_TO_START` in JSON);
  shadow, and a loopback stand-in such as the quickstart's, start as before. The library does not
  refuse. First-run output is plainer: `agentsafe status` run bare asks the gateway on the default
  port and says what it is for when none answers; an unknown command suggests the closest one
  (the `UNKNOWN_COMMAND` line is unchanged with `--json`, `AGENTSAFE_LOG_FORMAT=json` or in
  production); `--upstream localhost:4100` is refused with a whole URL as the example; the banner
  says evidence is chained in memory and how to keep it; `✓ enforcement enabled (demo policy)`
  under the demo authority; no `Effect` line on a terminal for a write that declares no effect
  (it stays in JSON and evidence); `agentsafe test` reads plainer and ends on a shadow-first
  `Next:` line; `agentsafe test --hosted` prints the `agentsafe dossier <id>` command that saves
  the first record. `agentsafe login --provision` and the library's provisioning notice name the
  allowance in governed actions a month (the `governed_decisions_per_month` field is unchanged).
  JSON shapes, exit codes and existing event codes are unchanged. If you
  enforced on the demo authority in front of a non-loopback service, connect Decionis with
  `agentsafe login` or run in shadow.
- Runtime: `agentsafe init` writes `authority.mode: shadow` unless `--mode enforcement` is given,
  and refuses a `--mode` that is neither (`VALUE_INVALID: --mode`, exit `2`); it used to write
  enforcement, and read any value but `shadow` as enforcement. Its output says that every request
  reaches the upstream in shadow and how to enforce. `agentsafe intercept --govern` without a
  Decionis key runs its governed gateways in shadow when no mode is named, and refuses demo
  enforcement on a governed host with `PROXY_AUTHORITY_DEMO_ENFORCING`, as `proxy` does in front
  of a real service. A configuration file `init` wrote before still says what it said. If you
  relied on either default to enforce, pass `--mode enforcement` to `init`, or connect Decionis
  for `intercept`.
- Documentation: the README is now the front door. It keeps the opening sentence, runs one
  command (`npx -y @decionis/agentsafe@1 test`) and says what its output means, then gives three
  steps from the test to your own agent, a path table, what it costs, a block for security and
  risk teams, a short install list and where to get help. Every `npx` command in the README, the
  npm page and the quickstart is pinned to `@1`, the stand-in service is the same on every page
  (port 4100), and the free allowance is counted in governed actions. The flow diagram's caption
  now says that the signed Decision Dossier comes with Decionis deciding. The long sections moved:
  the walkthrough and the signed dossier into the [quickstart](./docs/quickstart/README.md), how
  it works into [docs/overview.md](./docs/overview.md), the library into
  [docs/library.md](./docs/library.md), the demos and examples into
  [docs/examples.md](./docs/examples.md), dossier verification into
  [docs/decision-dossiers.md](./docs/decision-dossiers.md#verify-a-decision-dossier), the
  specifications, the repository map and the release links into a new
  [documentation index](./docs/README.md), and development and the public-repository policy into
  [CONTRIBUTING.md](./CONTRIBUTING.md#public-repository-policy). The
  [glossary](./docs/glossary.md#outcome-words-side-by-side) gains a definition of the boundary and
  a table that sets the four outcome vocabularies side by side. ONBOARDING names BEAP v1.0, as
  the profile mirror and the README do. Nothing to do; links to moved README sections now point
  to those pages.

### Verifying Provider Profile 0.6.1: the troubleshooting table is marked informative and says more

The table at the end of section 5 is now labelled informative, and its `EFFECT_MISMATCH` row says
the executor reports that code and a provider never answers with it. `GRANT_REPLAYED` says the
second sender is not the executor, so look for a copied attestation or a hop that duplicates
requests. The signature, attestation and delegation rows name the causes they left out: a missing
`x-agent-safe-claim-attestation`, a request with no body, the provider's clock, and the chain
shapes step 7a refuses. The procedure and the vectors are unchanged. Nothing to do.

## Library 1.2.0, runtime 1.2.0 — 2026-12-22

`agentsafe init --workspace-default` creates a fresh self-run gateway config with the
authenticated runtime key's workspace mode. The CLI reads the mode once over HTTPS and pins
the organization ID, authority endpoint and mode in the new file. Start it with
`agentsafe proxy --config agentsafe.workspace.yaml`. Setup requires a valid response from
the authority and exclusive creation of the target file. [CLI reference](./docs/reference/cli.md#agentsafe-init)

## Library 1.1.0, runtime 1.1.0 — 2026-12-22

A minor release under the [1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise):
it adds `agentsafe dossier`, `agentsafe mcp --demo`, managed approvals over MCP, a durable MCP
evidence file and the `/testing` entry point, and fixes what the README and MCP critiques found.
Most adopters upgrade with no change. Four changes rest on the promise's security clause; read the
entries below if you do any of these:

- import a fixture authority or `InMemoryReplayStore` from the library root in a production build;
- run `agentsafe mcp --mode ENFORCEMENT` with no Decionis key in front of a real server;
- run a governed MCP server that reads a `DECIONIS_` or `AGENTSAFE_` variable; or
- have an agent read `retry: "after-approval"` on an escalated MCP call under the demo authority.

- Runtime: `agentsafe dossier` refuses an id from the local demo authority (`synthetic-…`) with `DOSSIER_SYNTHETIC` (exit `2`) before it looks for a key, and says that the demo signs nothing; it answered "no Decionis key" before. `MCP_AUTHORITY_KEY_UNREADABLE` now carries `file`, `resolved`, `cwd` and `detail` beside `setting`, and tells you to use an absolute path, since an MCP client starts the server in a directory you may not know. `agentsafe mcp --discover` names the four fields a profile needs and says to keep its `--read` line for the client entry. `agentsafe mcp --help` lists `--actor`, `--tenant` and `--subject`, and `dossier --help` lists `--json`. Nothing to do.
- MCP Registry entry (`com.decionis/agentsafe`): the description says it governs a streamable-HTTP MCP server, which is what a registry form can start; a server started after `--` is set up from the [MCP guide](./docs/authority/mcp-server.md). `AGENTSAFE_EVIDENCE_FILE` is offered, and `DECIONIS_TENANT_ID` says it is required whenever a key is given. The entry changes with the next release.
- Documentation: [Govern an MCP server's tools](./docs/authority/mcp-server.md) is now the one full MCP setup guide; the README, the npm README and `llms-install.md` show `mcp --demo` and link to it. Client entries pin `@decionis/agentsafe@1`. The guide gains [Try a real approval](./docs/authority/mcp-server.md#try-a-real-approval): an account from `npx -y decionis account create`, an organization key, an approver who is not the person the call acts for, and `--presence-managed`.
- Repository: `tests/integration` moved into `test/integration`, the banking PDFs from `output/pdf` to `docs/banking/pdf`, and the Zenodo release metadata from `metadata/` to `docs/metadata/`. `pnpm test:contract` is unchanged.
- Library: the fixture authorities and the process-local replay store have their own entry point, `@decionis/agent-safe-pipeline/testing`: `FixtureDecisionAuthority`, `FixtureAuthorizationVerifier`, `createFixtureAuthorityPair` and `InMemoryReplayStore`, with their types. The default root still exports them, deprecated, through 1.x. The root resolved under the `production` export condition does not: it exposes the Decionis gate, the grant verifier and the `ReplayStore` contract, so a synthetic authority, or replay state that disappears on restart, cannot reach a production build. Webpack and Vite set that condition in production builds by themselves, so a production bundle that imports a fixture from the root now fails to build, where it used to ship a fixture authority. That is a change to a covered surface, made under the [security clause](./COMPATIBILITY.md#how-something-changes) of the 1.0 promise. If you import any of these names from the root, import them from `/testing` ([fixture imports in 1.x](./COMPATIBILITY.md#fixture-imports-in-1x)); `node --conditions=production` and TypeScript's `customConditions: ["production"]` resolve the production root today.
- Runtime: `agentsafe dossier <dossier-id> [--out <file>] [--json]` fetches a signed Decision Dossier with the same key, organization and endpoint as `agentsafe test --hosted`, saves its signed payload (mode `0600`, never over an existing file) and prints the `npx -y @decionis/verify@0.16.0 --file … --jwks …` command that checks it with public keys alone, so proving a decision no longer needs a clone of this repository. `agentsafe test --hosted` now fetches its first signed record with the key `DECIONIS_API_KEY_FILE` names; it sent an empty key when the key came only from that file. Nothing to do.
- Repository: twelve files that nothing outside the repository links to and no tool needs at the root moved out of it, so the README starts higher on the repository page. `CODE_OF_CONDUCT.md`, `SUPPORT.md` and `GOVERNANCE.md` are in `.github/`, where GitHub still finds them; the roadmap, the maintenance and dependency policies, fixture provenance, the publication sign-offs, the coding, security and discovery rules and an archived brief are under `docs/project/`. Links in the repository follow them. A bookmark to one of the old root paths needs updating.
- Runtime: `agentsafe mcp` without a Decionis key refuses `--mode ENFORCEMENT` with `MCP_AUTHORITY_DEMO_ENFORCING` (exit `2`) before the server starts: the local demo authority's synthetic policy enforces only in front of `--demo`, never in front of a real server. `SHADOW` without a key is unchanged. If you enforced on the demo authority, set a Decionis key (`agentsafe login`) or run in `SHADOW`.
- Runtime: `agentsafe mcp` starts a server named after `--` without any `DECIONIS_` or `AGENTSAFE_` variable in its environment, so the governed server never holds the authority's key; every other variable, `PATH` included, passes through. A server that read one of those variables must take its own setting under another name.
- Runtime: `agentsafe mcp --evidence-file <path>` (or `AGENTSAFE_EVIDENCE_FILE`) appends every line for the operator, the evidence chain included, to a file created with mode `0600`, as well as to stderr, so the record outlives a client's rotating log. A relative path, or a file that cannot be opened for append, is refused with `MCP_EVIDENCE_FILE_INVALID`; `MCP_STARTED` names the file. `CliFiles` gains an optional `append`. `agentsafe verify chain` reads a line past a prefix a log writer added (a time or a level) and counts such lines as `prefixed`. Nothing to do.
- Runtime: `agentsafe <command> --help` (or `-h`, or `agentsafe help <command>`) prints that command's usage and exits `0`; `agentsafe mcp --help` no longer refuses with `MCP_ARGUMENTS_INVALID`. `MCP_PROFILE_INVALID` lists every problem in `errors`, each naming the tool by its name, the field, the problem and an example value; `MCP_PROFILE_UNREADABLE` adds `resolved`, `cwd` and a `detail`. `agentsafe mcp --discover` offers `--read` only for tools the server marks `readOnlyHint` and not `destructiveHint`, and lists every other tool to decide, where it named every tool before. Nothing to do.
- Runtime: `agentsafe test` and `agentsafe mcp --demo` fit the terminal they print to: its width, or 80 columns when piped. When the table does not fit, each case stacks under its title with one indented line per lane, and summary lines (`Exposure`, `Caller`, `Signed`, `Authority` and the rest) wrap under their label at that width, never past 96, so a README can quote the report as it prints. The demo says "as expected" or "UNEXPECTED" in words beside each call, and each attack after the authority is issued says whether its refusal was the one expected, so neither depends on a ✓ or on colour. The demo no longer calls an escalated call held, since its authority has no approver: it is "stopped for a person's approval (the demo cannot give one)". Amounts show both forms, `amountMinor=50000 (USD 500.00)`. The boundary test's cases are renamed in plain words ("A payment a person must approve", "A payment over the hard limit") and print in the order ALLOW, ESCALATE, BLOCK, and the usage writes `--mode` as `SHADOW|ENFORCEMENT` everywhere (either case is accepted, as before). Case IDs, `--json` output, wire values and exit codes are unchanged. The README's flow diagram has a portrait form, `docs/images/flow/{light,dark}-narrow.svg`, drawn by the same renderer and shown under 600 pixels wide, so its words stay readable on a phone. Nothing to do.
- MCP Registry entry (`com.decionis/agentsafe`): `--mode` no longer declares a default, since `agentsafe mcp` never had one and refuses a missing mode; `--upstream` is required, because a registry form cannot express a server started after `--`; and `--upstream-credential` is offered. The npm README of `@decionis/agentsafe` is now one page for adopters (it had grown past the 65,536 characters npm shows, which cut it off mid-word), and the `agentsafe serve` reference it carried moved, unchanged, to `docs/reference/executor.md`. `pnpm discovery` now refuses an npm README over 60,000 bytes or with a repository-relative link. Nothing to do; the registry entry and the npm page change with the next release.
- Runtime: `agentsafe mcp --demo` proves the MCP server in one command, with nothing to install or configure: a built-in synthetic billing MCP server runs in the same process behind the same proxy, guard and evidence chain, governed by the `examples/mcp-tool-gate` profile, and the local demo authority decides whatever key or login the machine holds. Started by an MCP client (`npx -y @decionis/agentsafe mcp --demo`, or `claude mcp add agentsafe-demo -- npx -y @decionis/agentsafe mcp --demo`), it serves MCP on stdio; run in a terminal, it plays an agent against itself and prints what reached the server: the read and the small refund, never the held or the refused one, nor the hidden `delete_customer`. `--mode` defaults to `ENFORCEMENT` with `--demo`; any option that names a server, profile or authority beside it is refused (`MCP_DEMO_EXCLUSIVE`, exit `2`), and `NODE_ENV=production` refuses it. `agentsafe mcp` without `--demo` is unchanged. The usage now opens with what AgentSafe is for: your agents act only within the authority you delegate, and every decision leaves a record an auditor can check. Nothing to do.
- Runtime: `agentsafe mcp` can now complete a call a person approves. With `--presence-managed` (or `AGENTSAFE_PRESENCE_MANAGED=true`), in `ENFORCEMENT` with a Decionis key, an `ESCALATE` is held in the process, as the gateway holds one, and Decionis runs the approval with the approvers the policy names. When the agent makes the same call again (the same tool, the same canonical arguments, the same session subject), the proxy asks Decionis about the held intent instead of capturing a new one: still waiting, refused, or, on a fresh `ALLOW` with a grant, the held arguments are forwarded once. Any changed argument is a new intent. Holds lapse with the intent or the escalation, at most 1,000 per process, and live only in that process. The gateway's `/mcp` does the same within a session when `presence.managed` is set. Without managed escalation, and always under the demo authority, an escalated call now says plainly that no approval can resume it here: `retry: "never"`, `reason: "ESCALATION_NOT_RESUMABLE"`, where it said `retry: "after-approval"` before. Every `ESCALATE` result now carries `structuredContent.hold` (`resumable`, `reasonCodes`, `expiresAt`, `approvalUrl`); `MCP_CALL` says `"resumed": true` for a resumed call, `MCP_STARTED` names the `escalation` mode, and holds and refused resumes are `ESCALATION_HELD` and `ESCALATION_REFUSED` lines on the `agent-safe.gateway-events/1` chain. An agent that read `retry: "after-approval"` as "wait and try again" needs no change; one that checks for it under the demo authority now reads `"never"`. `conformance/mcp/proxy-v1.json` covers the held, still-waiting, approved and refused exchanges.
- `spec/xml/v1`: add two refusal cases for a raw `<` in an attribute value and an unterminated comment, both `XML_MALFORMED`.
- `conformance/delegation/v1/` is refreshed to the bytes docs.decionis.com now publishes: `chain.json` adds the `same_terms_revoked` vector, a delegation on exactly `direct_valid`'s terms, granted again under its own identifier and since revoked, whose grant is refused (`GRANT_REVOKED`) while `direct_valid`'s stays valid; its status list marks the new grant revoked, and `index.json` lists the new digest. Nothing to do.

## Library 1.0.0, runtime 1.0.0 — 2026-12-19

The first stable release. From here every `1.x` release of both packages keeps the
[1.0 compatibility promise](./COMPATIBILITY.md#the-10-compatibility-promise): the exports, the
CLI, `agentsafe.yaml` `version: 1`, the gateway's HTTP surface, the machine-readable output, the
versioned contracts and the verdict names. Upgrading from library 0.8.0 and runtime 0.11.2 needs
no change: everything below adds, and nothing was removed or renamed. The `0.x` line is end of
life ([MAINTENANCE.md](./docs/project/maintenance.md)).

### A release announces itself, here and on github.com/decionis

A feature's pull request can add `announcements/<yyyymmdd>/<slug>.md`: a title, a summary, a link
and whether Decionis users who opted in should get it by email, reviewed with the code
(`announcements/README.md`; `pnpm announcements:check` runs in the pre-commit gate). The run that
creates a release posts every announcement added since the previous release to this
repository's Announcements discussions, once, and sends it to the organization's hub,
`decionis/.github`, which shows it under "What's new" on github.com/decionis. A release with none
gets a short post listing its CHANGELOG headings, never emailed. Nothing to do as an adopter.

### A release publishes the verifiers and finishes its own follow-up

The run that creates a release now does what was done by hand after it. It publishes each
verifier in another language whose version is not yet on its registry:
`com.decionis:verifying-provider` to Maven Central, `Decionis.VerifyingProvider` to NuGet and
`decionis-verifying-provider` to crates.io. It also signs and pushes the Go verifier's module tag,
`verifiers/envoy/v<version>`, versioned in `verifiers/envoy/VERSION`. It opens the Homebrew and
govern formula pull requests under the pull request bot's identity, so their checks run, and it
checks the Zenodo record. Each verifier keeps its own version, so a release publishes one only
when its version was raised. Nothing to do as an adopter; a maintainer sets the registry
credentials named in `.github/workflows/verifiers-publish.yml`.

### A proxy overhead benchmark, a flow diagram and a recorded demo

`scripts/benchmark/Overhead.mjs` measures what `agentsafe proxy` adds to a pass-through read and
to a governed write, against calling the upstream directly: an open loop at a constant rate, each
latency from the moment its request was due, every sample checked to have taken its path. The
Proxy overhead benchmark workflow runs it weekly and on demand
([docs/benchmarks/overhead.md](./docs/benchmarks/overhead.md)). The README gains a light and a
dark flow diagram, and `examples/legacy` a recording of its run; both are rendered by scripts in
`scripts/docs`, with no dependency. Nothing to do.

### Runtime: a route can show policy the fields of an XML or SOAP body

A route with `xml:` embeds an XML body for policy as its `agent-safe.xml-projection/1` projection
(`spec/xml/v1`, 57 vectors in `conformance/xml/v1/projection.json`): keys under namespace prefixes
the operator names, never the sender's; text kept as text. The intent's context says
`body_format: "xml"`, or `body_refusal` with a code when the body could not be read. Document type
declarations, entities other than the five predefined ones and processing instructions are
refused by name, so no entity ever expands. The forwarded request is still the held bytes. A route
without `xml:` is unchanged, so no existing intent changes shape or hash; `xml` on a route that
releases money is refused. See `docs/gateway/xml.md` and ADR 0014. Nothing to do.

### The 1.0 compatibility promise

[COMPATIBILITY.md](./COMPATIBILITY.md#the-10-compatibility-promise) states what every `1.x`
release of the library and the runtime keeps: the exports, the CLI and its exit codes,
`agentsafe.yaml` `version: 1`, the environment variables, the gateway's headers, status codes and
`/_agentsafe/v1/` endpoints, the JSON output and metrics, every versioned contract, and the
verdict names. A covered surface is deprecated in a minor release and removed only in the next
major, at least six months later. [MAINTENANCE.md](./docs/project/maintenance.md) gains the `1.x` support
lines. It is in force from this release.

### Discussions and issues open with a form

Q&A, Ideas and Show and tell each open a short form, a bug report opens one too, and a blank
issue now points to Discussions for questions and ideas. Nothing to do.

### Verifying Provider Profile 0.6: step 7a checks `dlg_id` when the attestation carries it

Revision -02 of draft-jejelowo-oauth-delegated-grant-chains adds `dlg_id`, a top-level claim
naming the delegation the grant was issued under, and Decionis now emits it on delegated grants
(`@decionis/verify` 0.16.0 checks it). Step 7a treats it as a fourth, optional claim: when
present it MUST be text equal to the first `authorization_details` element's `identifier`, the
actor's `delegation_id`, else `DELEGATION_INVALID`, and a `dlg_id` without the chain is
`DELEGATION_INVALID` too. An attestation without it is checked as before. `verifyProviderRequest`
and the Go, Java, Rust and .NET verifiers implement it from four new `delegation-dlg-id-*`
vectors. Nothing to do.

### Conformance: the Delegation Spec v1 vectors carry `dlg_id`

`conformance/delegation/v1/` is refreshed to the bytes docs.decionis.com now publishes: the
delegated grants in `chain.json` and `a2a.json` carry `dlg_id`, `chain.json` adds the
`dlg_id_mismatch` vector, and `index.json` lists the new digests. Nothing to do.

## Library 0.8.0, runtime 0.11.2 — 2026-12-18

### Conformance: the Delegation Spec v1 vectors are archived with each release

`conformance/delegation/v1/` holds the test vectors of the Decionis Delegation Spec v1
(docs.decionis.com/delegation-spec), byte for byte as docs.decionis.com publishes them: delegation
chains, A2A messages, a token status list and the receipts of one delegation. A test holds each
file to the published `index.json`. The fixture check now accepts the two `decionis.com` URIs the
vectors use as names, exactly. Each release archives them under its DOI. Nothing to do.

### Verifying Provider Profile 0.5: a provider checks the delegation a vendor's agent acted under

When a vendor's agent acts for a customer under a delegation, the authority's claim attestation
now carries the chain: the action, RFC 8693 `act` nested once per link, and RFC 9396
`authorization_details`. Step 7a of the profile (`docs/authority/verifying-provider.md`) checks
it before the grant is recorded. A chain the authority does not issue is `DELEGATION_INVALID`.
An action, a resource the provider names, or an environment it states that some link does not
allow is `DELEGATION_OUT_OF_SCOPE`. A provider configured to refuse delegated grants answers
`DELEGATION_NOT_ACCEPTED`. `verifyProviderRequest` and the Go, Java, Rust and .NET verifiers
implement it from the same 24 new `delegation-*` vectors. `ProviderTarget` gains an optional
`resource` and the options an optional `environment` and `delegation`. An accepted delegated
grant hands back who acted under which links. The profile identifier is unchanged, and a
provider that never sees a delegated grant behaves as before. Nothing to do. The Rust crate's
`verify` now takes a `Target` struct instead of an `Option`; the crate is unpublished.

## Library 0.7.2, runtime 0.11.1 — 2026-12-16

AgentSafe 0.11.1 changes how the MCP Registry describes `agentsafe mcp`, and adds a workflow that publishes the registry entry for an existing release. The runtime behaves as in 0.11.0. The signed distribution uses the library release tag `v0.7.2`.

### Runtime: the MCP Registry entry says what the proxy is for

The registry entry `com.decionis/agentsafe` now describes `agentsafe mcp` as: "Puts another MCP
server's tools behind authority you delegate; each call leaves a verifiable record." The old
description listed the wire verdicts. A directory shows this text to people who have not met
them yet. The verdicts themselves are unchanged. Entries already published keep their text, so
0.11.0 keeps the old line. Nothing to do.

### Release: the MCP Registry entry can be published for a release that is already out

The MCP Registry entry, `com.decionis/agentsafe`, is published by its own workflow,
`.github/workflows/mcp-registry.yml`, from a release tag. The release calls it, and a maintainer
can run it by hand: runtime 0.11.0 shipped before `MCP_PRIVATE_KEY` and
`MCP_REGISTRY_PUBLISH_ENABLED` were set, and the step it replaces ran only inside the release that
created the tag. A version the registry already lists is left alone. The MCP server page, ADR
0013, the README and `llms.txt` now say that `agentsafe mcp` ships in 0.11.0. Nothing to do.

## Library 0.7.1, runtime 0.11.0 — 2026-12-16

AgentSafe 0.11.0 serves MCP tools over stdio and streamable HTTP. A hosted tenant can serve its MCP gateway at `/mcp` and resume a session on any of its replicas. The signed distribution uses the library release tag `v0.7.1`.

### Runtime: listed on the MCP Registry as `com.decionis/agentsafe`

`@decionis/agentsafe` names its MCP Registry entry (`mcpName`), and
`packages/agentsafe/server.json` describes `agentsafe mcp` to MCP clients: `npx
@decionis/agentsafe mcp --mode SHADOW --profile <file>`, over stdio. Each release publishes the
entry once the runtime is on npm. Nothing to do.

### Distribution: the macOS archives are built on Linux

The darwin-arm64 and darwin-x64 archives and formulas no longer wait for a macOS runner. Govern
cross-compiles, signed by the Go linker as before. The runtime on Apple silicon ships the launcher
layout Intel already had: the launcher, the bundle and Node's own signed release binary,
unmodified, in place of one re-signed single executable. `agentsafe` is still the command Homebrew,
the archive and `install.sh` put on the path, and it runs the same bundle on the same pinned Node.
Nothing to do.

### Runtime: `agentsafe mcp`, an MCP server in front of an MCP server you did not write

`agentsafe mcp --mode SHADOW|ENFORCEMENT --profile <file> [--read <tool>]... -- <command>` speaks
MCP on stdio to the agent and starts the upstream MCP server as its child. The agent sees the
profile's governed tools and the `--read` tools; a governed call is decided before it runs and
forwarded once on `ALLOW`, and `ESCALATE`, `BLOCK` and refusals come back as `isError` tool results
with `governTool()`'s `verdict`, `executed`, `retry` and `reason`. Any other tool is neither listed
nor run. `--discover` prints a profile skeleton. The hosted form is a later step of ADR 0013.
Nothing to do unless you adopt it.

### Runtime: MCP over streamable HTTP, behind `agentsafe mcp` and in front at `/mcp`

`agentsafe mcp --upstream <url>` reaches the upstream MCP server over MCP's streamable-HTTP
transport instead of starting it: https, or plain http on loopback, through the guarded egress,
with its session and negotiated revision on every request and its answers read as JSON or as
event streams. `--upstream-credential <header>=<file>` presents a header the agent never holds,
read from the file at each request. An `mcp` section in the gateway's configuration serves the
same proxy at `/mcp` on `agentsafe proxy`: admitted by the tenant key, in the gateway's mode,
decided by its authority, with origin checks, sessions and JSON answers (no event stream in front
in this step). A request the upstream turns away with a 4xx is a refusal
(`MCP_UPSTREAM_HTTP_<status>`, not run); a 5xx, a 408 or a lost connection under a governed call
is unknown, to reconcile. Vectors in `conformance/mcp/streamable-http-v1.json`. Nothing to do
unless you adopt it.

### Runtime: `/mcp` on a hosted tenant's own hostname, and sessions any replica serves

A hosted tenant's registry entry may carry `mcp`: its MCP server as a `path` on its upstream's
origin, its tool profile as a mounted file pinned by `profileSha256`, its `read` tools, and in
shadow a `forwardHeader` passed on from the caller (in enforcement the gateway's
`upstreamCredential`). `agentsafe host` then serves it at `{id}.{domain}/mcp`. On any gateway,
`mcp.sessionKeyFile` (`AGENTSAFE_MCP_SESSION_KEY_FILE`) seals session ids so every replica holding
the file serves every session, across a rolling restart; a hosted gateway requires it.
`mcp.sessionMaxAgeSeconds`, `mcp.forwardHeader` and `mcp.profileSha256` are new on the `mcp`
section. A registry with an `mcp` entry is refused whole by a host built before this. Nothing to
do unless you adopt it.

## Library 0.7.0, runtime 0.10.0, Govern 2.2.0 — 2026-12-16

The library moves to 0.7.0 for the `governTool()` subpaths, guardrail signals, the executor
contract's confirmation and batches, and the policy kernel as the default edge engine. The
runtime, container and Helm chart move to 0.10.0. Govern moves to 2.2.0 for the change record.
Two defaults change; check them before upgrading: the edge engine is now `kernel` (below), and
Govern's intent on GitHub Actions now carries the job attempt (`change-record: false` keeps the
earlier intent).

### Library: `governTool()` for the Vercel AI SDK, the OpenAI Agents SDK and LangChain

`@decionis/agent-safe-pipeline/vercel`, `/openai` and `/langchain` each export `governTool()`:
one consequential tool, wrapped once, decided before it runs. `createToolGovernor()` is built once
in trusted startup code with a required `mode` (`SHADOW` or `ENFORCEMENT`) and one placement:
`inProcess` (the tool's own `execute`, behind a claimed grant) or `executor` (a trusted executor
over HTTPS). A refusal comes back to the model as a tool result with `verdict`, `executed`,
`retry` and `reason`, or as a thrown error with `onRefusal: "throw"`. No framework is imported.
[The guide](./docs/frameworks/govern-tool.md) and
[ADR 0012](./docs/architecture/decisions/0012-govern-tool.md) say what it does, including where
the build differs from its design; [`examples/govern-tool-demo`](./examples/govern-tool-demo)
runs every outcome offline.

### Specification: the Compromised Principal Test v1

[`compromised-principal-test/1`](./spec/compromised-principal/v1/README.md) states the test
vendor-neutrally: the adversary (a valid principal with a valid credential to a permitted API),
the setup a run establishes, effects read at the target as the oracle, eight cases CP-0 to CP-7
with PASS and FAIL for each, what a result must state, and what passing does not prove. Any
boundary can run it; AgentSafe is one implementation.

### Runtime: `npx` first, and the agent's own writes as the next step

`npx @decionis/agentsafe test` is the first command in the README and the quickstart, with nothing
installed. Every "Next:" line the CLI prints names the command the way it was run:
`npx @decionis/agentsafe` under `npx` or `npm exec`, `agentsafe` from an installed form. The
quickstart's next step governs the agent's own writes, and takes the credential away with
`gateway.upstreamCredential`. [`examples/python`](./examples/python) and
[Python agents](./docs/frameworks/python.md) do the same from a standard-library Python agent.

### Runtime and library: content guardrail verdicts as a signal in the intent

`GuardrailProvider` maps a content guardrail's answer onto one provider-neutral assessment;
Amazon Bedrock Guardrails (`ApplyGuardrail`, no model invoked) is the first implementation. The
gateway asks it about the body it will forward and `McpGuard` about a tool's arguments, both
before capture, so the verdict is inside the intent hash at `context.signals.guardrail` as a
Decionis semantic signal, and the agent can neither skip nor forge it. A guardrail that fails or
stalls reports `UNAVAILABLE` at zero confidence, so failing closed is one admission setting in
the policy. The AWS SDK is loaded on first use and is not a dependency. An enforcing hosted tenant
may carry a guardrail that assumes a role in its own AWS account. Configured by `guardrail:` or
`AGENTSAFE_GUARDRAIL_*`; see [guardrails](./docs/gateway/guardrails.md) and
[ADR 0010](./docs/architecture/decisions/0010-guardrail-verdicts-as-signals.md).

### Runtime: Stripe Issuing real-time authorization

`agentsafe cards stripe-bridge` connects Stripe Issuing to the executor's card hook. It decides
nothing: it verifies Stripe's signature, keeps only the references, amount and merchant category
the hook needs, asks `POST /v1/card-authorizations`, and answers Stripe within its own deadline
(`APPROVE` approves; `BLOCK` and `ESCALATE` decline, and an approval leaves a hold the
cardholder's retry matches). It runs in shadow by default. A card may name its holder in Stripe
metadata (`decionis_actor_id`, `decionis_actor_type`), taken only with
`EXECUTOR_CARD_ACTOR_FROM_ISSUER=on`. An incremental authorization is decided on its own, on the
whole hold it would leave, so increments cannot split a purchase under a threshold; a hold that is
no longer live counts as none. See [Stripe Issuing](./docs/banking/stripe-issuing.md).

### Library: confirmation after the commit, and per-item batch outcomes

`agent-safe.executors.native/1` gains two additive capabilities, and the wire version stays `/1`.
An executor may declare `confirmation` and a read-only `confirm()`: a commit that `observe` marks
`PENDING` is finalized `COMMITTED`, and the journal holds the confirmation until it settles
`CONFIRMED` or `FAILED`, or its deadline makes it `INDETERMINATE`. An executor may declare `batch`
(up to 1,000 items) and report each item's outcome. See
[ADR 0011](./docs/architecture/decisions/0011-confirmation-and-batches.md).

### Runtime and library: one executor per family, and BEAP effect evidence

Every forwarded HTTP write now runs through one executor, `HttpForwardExecutor` (adapter step A5),
and every governed MCP tool through `McpToolExecutor` (A6); the public signatures of the handlers
built on them are unchanged. The effect record an adapter makes is now the BEAP v1.0
effect-evidence object (A7), naming the claim the attempt was made under, and the provider's
reference reaches `reconcile`. **If you read effect records:** `execution` gains `target`,
`started_at` and `completed_at` and loses `observed_at`; a record whose claim facts the authority
did not state is `INCOMPLETE`.

### Library: bounded managed-approval progress

Managed Presence responses may carry `approval_tier` or `approval_chain` progress. `DecionisGate`
validates both, on the first response and on status reads, as closed shapes with bounded counts.
Progress never authorizes anything: a completed count still needs a valid, intent-bound grant, and
an unknown field, an invalid count or unexpected proof material fails closed.

### Govern: a GitHub Actions job attempt is one Decionis change record

On GitHub Actions, Govern's intent now carries `context.change` (Decionis'
`decionis.change_subject/1`): the job attempt, keyed `github:<repository>:<run id>:<run attempt>:<job>`,
scoped to the repository with the environment and the new `service` and `risk` settings, requested
by the workflow run as GitHub names its actor. Every decision of that attempt groups into one
Decionis change record, which Decionis seals and proves offline. The subject is inside the intent,
so the intent hash covers it. **To keep the earlier intent:** `change-record: false`
(`--no-change-record`, `GOVERN_CHANGE_RECORD=false`). GitLab, Jenkins and other runners send no
subject.

### Runtime and library: the policy kernel is the default edge engine; `agentsafe` is deprecated

An edge deployment (`EXECUTOR_DECISION_AUTHORITY=edge`, `authority.kind: edge`) that names no
engine and no module file now decides with `kernel`, `@decionis/policy-kernel` 0.3.2, instead of
`agentsafe`. `agentsafe` stays for this one release, named (`*_EDGE_ENGINE=agentsafe`) or inferred
from a module file given with no engine (`*_EDGE_WASM_PATH`), and logs `EDGE_ENGINE_DEPRECATED` on
the security stream once at start, with the setting that chose it: for example
`{"event":"EDGE_ENGINE_DEPRECATED","engine":"agentsafe","setting":"EXECUTOR_EDGE_WASM_PATH","inferred":true,"replacement":"kernel"}`.
It is planned to be removed in the release after this one.

Before the flip, every edge decision test and fixture ran through both engines on the same core
(the kernel package's test build, hosted by `EdgeModule` and by `KernelEdgeEngine`), and the new
`EngineParity.test.ts` compares their verdicts, reason codes, whole results and `EDGE_DECISION` /
`EDGE_UNAVAILABLE` records: 137 load cases, 31 decide cases and 18 gate and record comparisons
always, plus 175 issuer-signed bundle comparisons and 819 decide-corpus comparisons with
`AGENTSAFE_EDGE_CONFORMANCE`. One difference was found and fixed: the kernel's loader looks the
`kid` up before its module reads the token, so a malformed token (no `kid`, another `alg` or
`typ`, a `crit` header, the wrong number of parts, a non-canonical header) with a `kid` outside
the JWKS was refused as `bundle_key_unknown`. Core's `load_bundle` refuses it as
`bundle_malformed`, and so does `KernelEdgeEngine` now. Only the refusal code changes: the bundle
is refused either way. One difference stays, by construction: a module holds at most 16 bundles at
once and the kernel engine one kernel per bundle; the host holds at most two.

**What to do.**

- **Nothing set**: the kernel decides. It verifies bundles against the production keys its release
  pins (or your `*_EDGE_BUNDLE_JWKS_PATH`), not the keys of a module file; review
  [the kernel's trust model](docs/gateway/edge-authority.md#the-kernels-trust-model).
- **`*_EDGE_ENGINE=kernel`**: unchanged.
- **`*_EDGE_ENGINE=agentsafe`** with a module file: unchanged, with the deprecation line
  (`inferred: false`).
- **`*_EDGE_WASM_PATH` only** (set up for the old default): unchanged, on the agentsafe engine
  inferred from the file, with the deprecation line (`setting: "*_EDGE_WASM_PATH"`,
  `inferred: true`). It is never moved to the kernel, whose keys differ. To move, unset the module
  file.
- **`*_EDGE_ENGINE=kernel` with `*_EDGE_WASM_PATH`**: a contradiction, refused at start as before,
  `CONFIG_INVALID: *_EDGE_WASM_PATH (only with *_EDGE_ENGINE=agentsafe)`.
- **Fail closed.** A kernel that cannot be loaded refuses the start,
  `CONFIG_INVALID: *_EDGE_ENGINE (EDGE_KERNEL_MISSING | EDGE_KERNEL_VERSION | …)`, whether the
  engine was named or is the default: never the `agentsafe` engine, never hosted. The #470 rules
  hold on both engines: fail-open never overrides a verdict, and money-out fails closed.
- **The single executable** does not carry the kernel. Started on the kernel, it refuses with
  `CONFIG_INVALID: *_EDGE_ENGINE (EDGE_KERNEL_NOT_IN_EXECUTABLE: …)`, which says to set
  `*_EDGE_ENGINE=agentsafe` with a module file or to run the npm package or the container image;
  its build marks the bundle (`__AGENTSAFE_EXECUTABLE__`) so the runtime can tell. Until the
  `agentsafe` engine is removed, run edge mode there with `*_EDGE_ENGINE=agentsafe` and a module
  file; after that, edge mode needs the npm package or the container image.

**Dependency.** `@decionis/policy-kernel` is now a regular dependency of `@decionis/agentsafe`
(it was optional), pinned exactly. The library keeps it as a development dependency only:
`KernelEdgeEngine` takes the kernel from its host.

**Kernel version.** The kernel is pinned exactly to `@decionis/policy-kernel` 0.3.2 (the runtime's
dependency, the library's development dependency and the `EDGE_KERNEL_VERSION` check; the
`EDGE_KERNEL_TRUST` line reports `kernel_version: "0.3.2"`). Since 0.3.1 it refuses a bundle with a
`__proto__` member or a non-finite number before the digest check (Decionis Core #1852), on both
engines, since the `agentsafe` engine's tests host the same module; such a bundle loaded on 0.3.0.
No bundle in the existing tests or the Core corpus carries either, so no existing outcome changed;
a parity case now pins the refusal. 0.3.1's loader looked the `kid` up before its module read the
token; 0.3.2's module reads the token first and answers a malformed token `bundle_malformed`
itself, as Core does. `KernelEdgeEngine` keeps its own check for a host's kernel that does not.
Every parity comparison, the Core corpus included, is the same on both engines.

See [upgrading to the kernel default](docs/gateway/edge-authority.md#upgrading-to-the-kernel-default).

### Specification: Decision Dossier v1, with vectors

[`spec/dossier/v1/`](spec/dossier/v1/README.md) writes down the format of a signed Decision
Dossier so that someone with only the text, the vectors and a key set can write a checker that
agrees with `@decionis/verify`: the proof bundle, the two canonicalization profiles (the legacy
`DECIONIS_SORTED_JSON_V1` and RFC 8785), key discovery and exact `key_id` selection, the
verification algorithm with a reason code for every failure, execution coverage, and what a valid
dossier does not establish, with a JSON Schema and a changelog. Fifty-six synthetic vectors in
[`conformance/dossier/`](conformance/dossier/README.md), signed with the published corpus key,
pin each case down to the canonical bytes of every artifact; `DossierSpecConformance.test.ts`
runs them through `@decionis/verify` 0.8.0. The suite checks the specified refusals for private
key material and for unsupported members and numbers under the legacy profile.

### Runtime and library: trust your own policy-bundle keys on the kernel engine

`EXECUTOR_EDGE_BUNDLE_JWKS_PATH` and `AGENTSAFE_EDGE_BUNDLE_JWKS_PATH` name a JWKS file whose
Ed25519 public keys verify bundles on the `kernel` engine **instead of** the keys the kernel
release pins. They replace the pinned keys, never merge with them: a pinned kid the file leaves
out is refused, so list the pinned keys too if you want both. The file is read once, at start
(`SIGHUP` does not re-read it). A missing or unreadable file, an empty set, a duplicate kid, a key
other than an Ed25519 public key, or a private key refuses the start with
`CONFIG_INVALID: *_EDGE_BUNDLE_JWKS_PATH (…)` and the reason; it never falls back to the pinned
keys. The variable is refused with the `agentsafe` engine. It is also refused with a kernel module
that does not declare the `trust_anchors` capability (`EDGE_KERNEL_TRUST_ANCHORS_UNSUPPORTED`),
because such a module would ignore the keys. The kernel engine now pins
`@decionis/policy-kernel` 0.3.0, the first release with that capability. At start, an
`EDGE_KERNEL_TRUST` security line names the active trust: `pinned`, or `trust_anchors` with the
file's path, plus the kernel version and the kids, never key material. The library adds
`KernelEdgeEngine.trustedKids`. **Nothing to do**; without the variable the pinned keys apply as
before ([the kernel's trust model](docs/gateway/edge-authority.md#the-kernels-trust-model)).

### Runtime and library: decide at the edge through the Decionis policy kernel (off by default)

`EXECUTOR_EDGE_ENGINE` and `AGENTSAFE_EDGE_ENGINE` choose what decides at the edge: `agentsafe`
(the default, unchanged) or `kernel`, which decides through `@decionis/policy-kernel` 0.3.0. The
kernel brings its own module (ABI 12), so `*_EDGE_WASM_PATH` is not needed with it, and is refused
beside it. The kernel verifies bundles against the production keys its release pins, not the keys
in a module file you place: review that before switching. The bundle window, single use, records
and every fail-closed case are the same on both engines. A kernel `PROCEED` is recorded as `ALLOW`
and a `HOLD` as `ESCALATE`. The library adds `EdgeEngine`, `KernelEdgeEngine` and `KernelVerdict`;
`EdgeBundleManager` and `EdgeDecisionAuthority` accept either engine. **Nothing to do**; to try it,
install the optional `@decionis/policy-kernel` and set the engine to `kernel`
([the decision engine](docs/gateway/edge-authority.md#the-decision-engine)).

### Runtime and library: fail open never overrides a verdict

A gateway's `failOpen`, gateway-wide or on a route, now applies only when no verdict was reached
at all. At the edge, a local `ESCALATE`, or an intent the module says only Decionis can decide,
that cannot be handed to Decionis is refused on every route: `503`, `NOT_FORWARDED`, reason codes
`EDGE_ESCALATION_UNAVAILABLE` then the client's own, and no `EXECUTION_UNGOVERNED` line. Before,
a route on `failOpen` forwarded it ungoverned. An intent already claimed
(`INTENT_ALREADY_CONSUMED`) and an edge decision that could not be recorded
(`EDGE_RECORD_UNAVAILABLE`) are refused the same way. No bundle, a module fault, or an
unreachable authority with nothing decided here still follow the failure policy. The library's
`DecisionGate` gains `verdictReached` and `FailClosedDecision.afterVerdict`. **Nothing to do**,
unless a deployment relied on `failOpen` forwarding escalations
([failure policy](docs/gateway/failure-policy.md#per-route)).

### Runtime and library: edge modules of ABI 3 to 12, and bundles they can read

The executor starts on an edge module of any ABI from 3 to 12, not ABI 3 only, and asks Decionis
for bundles that module reads (`GET /v1/edge/policy-bundles/current?abi=<module ABI>`). Decionis
refuses a policy that needs a later format rather than signing a bundle the module would refuse:
the executor keeps its current bundle and logs `EDGE_BUNDLE_REFRESH_FAILED` with the code
`EDGE_BUNDLE_ABI_UNSUPPORTED` and the `required_abi` to deploy. `EDGE_DECISION` lines now also
carry `action_type` and `bundle_digest`. **Nothing to do**
([the bundle refresh model](docs/edge-evaluator.md#the-bundle-refresh-model)).

### Runtime: edge decisions as Decision Dossiers

With `EXECUTOR_EDGE_RECORDS=federate`, each edge decision is also a signed Decionis native record
(`decionis.native-record/1`, platform `edge`), chained per installation and company, queued on
disk in the journal and sent in order to `POST /v1/native/records`, where Decionis seals it into a
Decision Dossier. A record Decionis refuses for good goes to a dead-letter file and is never resent.
Off by default. **To turn it on**, set the installation id, tenant, company and record signing key,
register them once with `agentsafe edge record-key --register`, and give the runtime key
`native:records` for the installation
([decisions as dossiers](docs/edge-evaluator.md#decisions-as-dossiers)).

### Runtime: the gateway decides at the edge

`authority.kind: edge` (`AGENTSAFE_AUTHORITY=edge`, `--authority edge`) makes the gateway decide
inside your deployment with the Decionis edge module and signed bundles, as the trusted executor
already can. An `ALLOW` is a single-use grant held in the process and consumed once, against a replay
store (`memory` with `AGENTSAFE_EDGE_SINGLE_REPLICA=true`, or `postgres`). A `BLOCK` is refused
locally. An `ESCALATE`, and an intent the module cannot decide, go to Decionis as before
(`AGENTSAFE_EDGE_ON_UNAVAILABLE=hosted`, the default) or fail closed (`block`). Settings are the
executor's under `AGENTSAFE_EDGE_*`, read by the same loader. The bundles must be issued to
`DECIONIS_TENANT_ID`, and a hosted gateway refuses `edge`. Edge decisions are on the gateway's
evidence chain and, with `AGENTSAFE_EDGE_RECORDS=federate`, sent to Decionis as signed native records
exactly like the executor's (`agentsafe edge record-key` reads the gateway's variables too).
**Nothing to do** unless you want it
([the gateway at the edge](docs/gateway/edge-authority.md)).

### Runtime: a failure policy per route; money out always fails closed

An `interception.routes` entry may set `failurePolicy: failClosed | failOpen` over the gateway's
`authority.failurePolicy`. A route with `exposure` always fails closed when the authority cannot be
asked, even under a gateway-wide `failOpen`, and `failurePolicy: failOpen` on one is refused at
start. A hosted gateway that enforces refuses a route that says `failOpen`. The deployment
fingerprint reports each governed row's own policy. **Check one thing:** a gateway that ran with
`failOpen` used to forward a money route ungoverned during an outage. It now answers `503
AUTHORITY_UNAVAILABLE` ([per route](docs/gateway/failure-policy.md#per-route)).

## Library 0.6.1, runtime 0.9.0 — 2026-11-20

This release packages one runtime feature. The runtime, container and Helm chart share version
0.9.0. The library is unchanged; it moves to 0.6.1 only so the release tag moves with it. Govern
stays at 2.1.1.

### Runtime: a route that changes a vendor's bank details

A route's `exposure` may now declare `actionType: VENDOR_BANK_CHANGE` without `amount` or
`currency`, because the change moves no money. The gateway reserves it as the vendor's
`vendor_bank_change` step (amount `0`, currency `XXX`), settles it when the change happened and
releases it when it did not. A Decionis sequence limit with a cooling-off then holds payments to that
vendor (`SOD_COOLING_OFF`). Every other route still states both, as before; a bank-change route
states both or neither. **Nothing to do** unless you want it
([a change of a vendor's bank details](docs/gateway/exposure.md#a-change-of-a-vendors-bank-details)).

## Library 0.6.0, runtime 0.8.0 — 2026-11-19

This release packages the features below, unreleased since 2026-10-27. The runtime, container and
Helm chart share version 0.8.0; the library and release tag use 0.6.0. Govern is 2.1.1: it ships the
array-index fix below, so its intent hash matches the authority's. Transitive dependencies are
pinned past new advisories (hono, `@hono/node-server`, katex).

### Runtime: shadow previews cumulative limits read-only

In shadow, a money route no longer reserves and releases to learn what the exposure ledger would
have said. It reads the subject's usage from Decionis
(`GET /v1/commerce/exposure?subject_kind&subject_digest`) and compares it with each limit's cap, so
a shadow observation never counts toward a limit, even briefly. A hosted gateway's
`decision:shadow` key can make that read and no other ledger call. Sequence limits can't be
previewed and are named in `unpreviewed` on `EXPOSURE_OBSERVED`. A custom `ExposureLedger` without
`subjectUsage` keeps the reserve-and-release preview.
**Nothing to do**; this needs the Decionis read (decionis/Decionis#1704).

### Runtime: a retry of an unknown payment is counted once

When a payment's outcome was unknown, its cumulative-limit reservations were kept, and a retry under
the same `Idempotency-Key` drew the amount a second time. That could refuse the retry of a payment
that fitted the limit. The retry now reserves under the unknown attempt's reservation key, which is
remembered with the attempt. The ledger answers with what the attempt kept, and the retry's outcome
settles or releases it. A reservation released by hand, or an attempt older than a day, draws afresh.
`EXPOSURE_RESERVED` carries `retry_of` and `replayed` for a retry.
**Nothing to do.**

### Runtime: cumulative limits on the payments a gateway forwards

A Decionis finance policy can cap the money released per vendor, per agent or per organisation over
a rolling window. A gateway route can now say it releases money, and where its amount, currency and
vendor are (`exposure` on the route). After the authority's `ALLOW` and the claim of its grant, and
before the payment is sent, the gateway reserves the amount against every covering limit in the
Decionis exposure ledger; a payment over a limit is not sent (`409 EXPOSURE_EXCEEDED`), and one the
ledger cannot be asked about fails closed (`503 EXPOSURE_UNAVAILABLE`) unless the route says
`failurePolicy: failOpen`. A committed payment is settled, one not executed is released, and one
whose outcome is unknown keeps its reservation. Subjects reach the ledger only as SHA-256 digests.
In shadow the gateway reports what the ledger would have said, counting nothing
([cumulative limits](docs/gateway/exposure.md)).

**Nothing to do** unless you want it: a route without `exposure` is governed exactly as before, and
a gateway with no such route never calls the ledger. A money route needs a Decionis key with
`decision:write`, `decision:*` or `org:*`; a hosted gateway's confined key cannot reach the ledger.

### Runtime: a retry links to the INDETERMINATE attempt it repeats

In enforcement, the gateway now remembers each `INDETERMINATE` attempt that carried an
`Idempotency-Key`, by tenant and key, for 24 hours: beside the durable holds when `holds` is set
(sealed under the hold key), in memory otherwise. A request with the same key and the same method,
path, query, content type and body is decided afresh; its intent carries
`context.retry_of: { dossier_id, outcome: "INDETERMINATE" }` and every answer adds
`agentsafe-retry-of`. The same key with another request is refused with
`409 IDEMPOTENCY_KEY_REUSED`, sending nothing. A retry the upstream answers settles the key.
**Nothing to do**; send a stable `Idempotency-Key` to get the link
([retrying after INDETERMINATE](docs/gateway/http-interception.md)).

### Runtime: facts-only digests keyed from the tenant's key in custody

Under facts-only privacy, each gateway process keyed `request_hmac_sha256` and the keyed
idempotency key with a secret of its own, so replicas disagreed: a retry on another replica stated
another key, and a durable hold resumed elsewhere failed its binding check
(`PAYLOAD_BINDING_MISMATCH`). `interception.digestKeyFile` names a 32-byte key in the tenant's
custody; every replica derives the same digest key from it (HKDF-SHA-256, the tenant as salt). It
needs `privacy: facts` and an absolute path; an unreadable or wrong-sized key stops the gateway at
start. **Nothing to do** for one replica; set it when facts-only replicas share durable holds.

### Runtime: the would-be verdict on a shadow answer

A shadow answer now carries `agentsafe-shadow-verdict`: `ALLOW`, `ESCALATE` or `BLOCK` (with
`agentsafe-decision-id`) when the observation settled by the time the upstream answered, `NONE`
when it settled without a verdict, `PENDING` when it had not. By default nothing waits, so shadow
adds no latency; `shadow.verdictWaitMs` (`AGENTSAFE_SHADOW_VERDICT_WAIT_MS`, 0 to 2000) lets the
answer wait that long. The header is never a grant. **Nothing to do.**

### Runtime: durable holds any replica can resume, for up to seven days

A held request lived in the memory of the pod that held it, for at most five minutes, and a restart
lost it. With `holds: { dir, keyFile, ttlSeconds }`, each hold is a file in a directory every
replica mounts, sealed with AES-256-GCM under the mounted key and bound to the tenant and intent. It
keeps only the resume token's SHA-256 and none of the gateway's or the upstream's credentials. A
resume takes the hold by renaming its file, so two replicas resuming one hold forward it once
(`409 ESCALATION_ALREADY_RESUMED` for the other). A `ttlSeconds` over 300, up to seven days, needs
managed Presence without an `approverId`. **Nothing to do**; without `holds`, holds stay in memory.

### Runtime: the policy names a managed escalation's approver

A gateway with `presence.managed: true` no longer needs an `approverId`. Without one, it asks
Decionis for a managed ceremony with no approver constraint, so the approvers the escalating rule
names are asked. `approverId` and `approverRole` stay optional and only narrow that; Decionis
refuses an approver the policy does not name. **Nothing to do**; an existing `approverId` keeps
working.

### Library: a signed signal at the claim, and a mandate another institution withdraws

The loopback authority (`@decionis/agent-safe-pipeline/testing`) now re-checks a signed standing
signal at the claim, as the hosted claim does. A grant keeps who signed each signal it was decided
on, with which key, and until when. The claim refuses it with `CURRENT_STATE_UNRESOLVED`, without
consuming it, once a signal has run out or the organisation has revoked the producer's key.
`LocalAuthority.revokeProviderKey` and `DELETE /v1/execution/provider-keys/{kid}` revoke a key, as
the hosted route does.

The Changed Conditions Test gains a thirteenth case: a partner bank's signed standing mandate for
the ledger service lapses, then the organisation revokes the bank's key, each while a rollout under
it is queued. Both queued rollouts are refused at the claim, the same mandate is refused at the
decision (`SIGNED_SIGNAL_KEY_UNKNOWN`), and a mandate renewed under a new key proceeds once. The
run now reads 24 attempts, 0 stale commits, and 16 counterparts each completed once
([the test](docs/changed-conditions-test.md#a-mandate-another-institution-withdraws)).

**Nothing to do** unless a test of yours claims a grant after a signed signal it carried has run
out: that claim is now refused, as it is hosted.

### Runtime: an acceptance run, signed by the gateway it tested

A deployment could say what one decision established, and what this repository's build did, but
not what the installed gateway governs, on what evidence, for how long, and where that stops.
`agentsafe accept` answers those for one gateway, from the agent's zone, against targets a plan you
write names, and the gateway signs what it observed
([accept a deployment](docs/deployment/acceptance.md),
[ADR 0009](docs/architecture/decisions/0009-acceptance-run-on-named-targets.md)).

**Nothing to do** to keep things as they are: a gateway serves no run until its configuration names
an acceptance key and operator token, and its new endpoints answer `404` until then.

- `acceptance.key: { file }` and `acceptance.operatorToken: { file }` (`AGENTSAFE_ACCEPTANCE_KEY_FILE`,
  `AGENTSAFE_ACCEPTANCE_TOKEN_FILE`), both or neither, and `acceptance.kid`. The key is Ed25519 and
  signs acceptance reports and nothing else. `agentsafe identity` prints its `kid` and public JWK,
  and `/_agentsafe/status` serves them as `acceptance`.
- `POST /_agentsafe/v1/acceptance/runs`, `/decisions` and `/close`, behind the operator token. A run
  checks its plan against the gateway's routes, decides each prohibited write in shadow before it
  may be sent, tracks only the writes the plan names (`agentsafe-acceptance-run: <run id>:<write>`,
  stripped before anything sees it, and refused with `409` on anything else), runs the outage case
  on a second gateway built in the same process from the same configuration with an unreachable
  authority and a recording upstream, and signs `agent-safe.acceptance/1`.
- `agentsafe accept --plan acceptance.yaml --token-file …`: the permitted writes once each, the
  prohibited writes after a shadow `BLOCK` or `ESCALATE`, each origin's read directly and through
  the gateway, each verifying provider's write unattested and signed by a key it cannot know, MCP
  servers by TCP, the cloud metadata endpoint when asked, and the credentials in the zone by name and
  kind. Exit `0` on `ACCEPTED`, `1` on `NOT_ACCEPTED`, `2` when nothing was signed.
- `agentsafe verify acceptance <report> --key <file> [--current --gateway <url>]` checks a report
  offline against a key you pinned, and its date; with `--current`, against the running
  fingerprint: `CURRENT`, `STALE` with the fields that changed, or `EXPIRED`.
  `agentsafe status --acceptance <report>` shows the same. A stale report is reported, never
  enforced.
- The gateway's chain gains `ACCEPTANCE_RUN_OPENED`, `ACCEPTANCE_SHADOW_DECIDED` and
  `ACCEPTANCE_SIGNED`, each naming the run by a digest of its id.

A report establishes the named writes, targets and window, under the fingerprint it carries, and
nothing else. It lists what no run establishes: grants after issuance (the zone never holds one),
lost outcomes and restarts, downstream consequences, host integrity, node and kernel isolation.

### Library and runtime: the deployment fingerprint, and action-space drift

A gateway now says what it is, as one versioned document with one digest, and reports when the
policy release that decided for it was checked against another action space than the one it
loaded. Both are reports: nothing refuses to start, and no decision changes.

**Nothing to do** to keep things as they are. To see drift, release your policy with the gateway's
own manifest attached (`agentsafe actions manifest --gateway --config agentsafe.yaml`).

- `agent-safe.deployment-fingerprint/1`: the runtime version and declared image digest, the RFC
  8785 digest of the effective configuration with every secret-derived value redacted, the digest
  of the action space the gateway loaded, the route table (route, action, mode, failure policy),
  the principals, the upstream identity mode, the authority and tenant, and the declared
  containment targets. It is computed from the configuration alone, so the same configuration
  under the same build has the same digest on every start; it is in `agentsafe status` and
  `/_agentsafe/status` (`fingerprint`), on the gateway's chain as `DEPLOYMENT_FINGERPRINT` at start
  and on a hosted reload that changed it, and in the metric `agentsafe_deployment_fingerprint`.
  Nothing is sent anywhere.
- Action-space drift: the library's `DecionisGate` reads `action_manifest_digest`, the deciding
  release's `actionManifestDigest`, which Decionis sends to `agent-safe-pipeline` 0.5.1 and later,
  as `DecisionGate.actionManifestDigest`. The gateway compares it with its own, records
  `ACTION_SPACE_DRIFT` once per release, and shows it in `agentsafe status`, `agentsafe doctor`
  and the gauge `agentsafe_action_space_drift`. `LocalAuthority` takes `releaseActionManifest`
  to model it.
- `agentsafe actions manifest --gateway` writes the action space a gateway with this configuration
  loads: the profile's writes exactly as `--api` writes them, and each other governed action as an
  entry of the `gateway` family.
- `agentsafe doctor` asks the gateway at the configuration's address for its fingerprint and
  action space, and fails the check when it runs another configuration or drifted.
- `containment.targets` (`AGENTSAFE_CONTAINMENT_TARGETS`) declares the systems of record the agent
  zone must not reach directly, as `name=host:port`; the gateway never dials them.
- [Deployment fingerprint](docs/deployment-fingerprint.md).

### Library and runtime: the gateway reads the target a profiled write names

On the gateway path a forwarded `2xx` was the upstream's acknowledgement and nothing more. For a
write whose [API profile](spec/profiles/api/v1/README.md) operation names its precondition read,
the gateway now makes that read itself, in enforcement, at three moments
([the target a write names](docs/gateway/http-interception.md#the-target-a-write-names)):

- **Before the authority is asked**, as itself (its `upstreamCredential` and `gatewayToken`, none of
  the caller's headers): the version, and the state when named, bound as
  `context.agent_safe.precondition`, exactly as an executor binds it, and sent on the forwarded
  write as `x-agent-safe-expected-state-version`. An answer that states no usable version refuses
  the write with `502 TARGET_STATE_UNREADABLE`, before any authority is asked.
- **After an `ALLOW` the upstream answered `2xx`**, against the operation's new `effect`: the
  intent binds the digest of what the call asks for, so the grant commits to it, and the
  finalization carries the read-back as `READ_AFTER_WRITE` effect evidence. A match is `CONFIRMED`
  (recorded so only from an observer on the authority's allowlist: `evidence.observer`, the boundary
  id by default); a difference is `EFFECT_MISMATCH`, and the authority opens an assumption breach
  that holds the scope. The report's new `effect` says which, or `PENDING` and why. A write the
  profile names no effect for holds only the acknowledgement, as before, and the report says so.
- **After a BLOCK, a held ESCALATE or a fail-closed `503`**, `interception.refusalWindowMs` later
  (a second by default): a chained `REFUSAL_OBSERVATION` with the version before, the version after
  and both instants, `UNCHANGED`, `CHANGED` or `UNREADABLE`. On by default for any write whose
  operation names a read; `interception.observeRefusals: false` turns it off.

`agent-safe.profile.api/1.1` adds `effect`: the definition is closed, so a 1.1 definition is refused
by a reader of 1 rather than half-read. The Business Central profile is 1.1, and `customers.update`
names `blocked` as its effect. New: `ApiProfile.expectedEffect`, `ApiProfile.observedEffect`,
`API_PROFILE_CONTRACT_EFFECT` and `API_PROFILE_CONTRACTS` (library); `agentsafe_effects_total` and
`agentsafe_refusal_observations_total`, the gateway events `EFFECT_OBSERVED`,
`REFUSAL_OBSERVATION` and `TARGET_STATE_UNREADABLE` (runtime). A shadow gateway reads nothing.

**What to do:** a gateway in enforcement with a profile whose writes name a read (Business
Central's `customers.update`) now reads before it asks. Hold the upstream credential at the gateway
(`gateway.upstreamCredential`), or the read is unauthenticated and an upstream that refuses it
refuses the write. To reach `CONFIRMED`, set `evidence.observer` to the identity your authority's
trusted-observer allowlist lists. No published vector changes: none covers a profiled gateway write.

### Library and runtime: array-index keys, in the intent hash and the payload digest

A key that is an array index (`"0"` to `"4294967294"`, no sign, no leading zero), such as a line
number, sorts differently in the two canonical forms the contract uses. The intent hash puts it
first, in numeric order, as `JSON.stringify` writes it and the authority recomputes it; the
execution payload digest is RFC 8785 and sorts it by code unit with every other key.
[Agent-Safe Intent v1 §4](spec/intent/v1/README.md#4-canonical-form) now states the first, and
`conformance/vectors/array-index-keys.json` pins it. Where an implementation in this repository used
one form for the other, an action whose parameters had such keys was refused although the authority
had authorized it:

- `DecionisGrantVerifier` digested the parameters in the intent's form, so a valid grant failed
  its payload check. It uses `Rfc8785`, a new library export, now.
- `jcsDigest` and `jcsCanonical` in the runtime were the intent's form under an RFC 8785 name, so
  the verifying provider refused such a body that the Go, Java, .NET and Rust verifiers accept.
  Digests of values without such keys are unchanged.
- `LocalAuthority` (`/testing`) re-hashed the binding by code unit and refused the intent as
  `INTENT_HASH_MISMATCH`; `hashPayload` and `payloadStringify` are its RFC 8785 side.
- Govern hashed the binding with RFC 8785, so the authority refused the intent; its test double
  did the same.

**Nothing to do** for an intent without such keys: every existing vector reproduces unchanged. An
evidence or journal record written before this release with such keys in a digested value keeps the
digest it was written with; it is not recomputed.

### Runtime: a token the gateway sends its upstream

`gateway.gatewayToken: { file }` (`AGENTSAFE_GATEWAY_TOKEN_FILE`) makes the gateway send
`AgentSafe-Gateway-Token` on every request it forwards, with the contents of the file as its value,
so the API behind it can tell a request came through the gateway. It is a second slot beside
`gateway.upstreamCredential`, which stands in for the caller: an enforcing gateway sends both, and a
shadow gateway may send the token alone. A tenant registry entry takes `gatewayToken: { file }` in
any mode.

**Nothing to do** unless you want the token. A caller's own `AgentSafe-Gateway-Token` is now
dropped before forwarding, with or without a token configured, so an API that reads the header only
ever reads the gateway's.

- The file follows the credential's rules: an absolute path, opened as the secret
  `AGENTSAFE_GATEWAY_TOKEN`, permission-checked in production, watched on a hosted gateway, and
  refused at start when it is missing, empty, over 8 KiB or holds a control character.
- The token never reaches the intent, a report line, the evidence or the authority;
  `/_agentsafe/status` says only whether one is sent (`hosted.gateway_token`). The upstream's
  proof is fetched without it.
- A host built before this release refuses a registry with `gatewayToken` in it
  (`REGISTRY_INVALID`): write the field only once every replica runs this release.
- [Gateway configuration](docs/gateway/configuration.md#the-gateway-token).

## Library 0.5.0, runtime 0.7.0 — 2026-10-27

This release packages the route policy selector and the previously unreleased features below.
The runtime, container and Helm chart share version 0.7.0; the library and release tag use 0.5.0.

### Runtime: published policy selection for HTTP routes

An operator route can select a published Decionis bundle with `policyId` (its immutable UUID),
`policyVersion` (its exact version), or both. The gateway binds the selectors at the top level of
`action.parameters` before hashing the intent; the caller's HTTP body, query and headers cannot
select or override them. A mismatched action on a pinned route is refused before evaluation, and
an authority refusal is not retried without the selector. The forwarded HTTP body is unchanged.

**Nothing to do** for routes that use the workspace default policy. To pin a route, publish the
policy through Decionis's governed workflow and configure its bundle ID or exact version as
shown in [gateway routes](docs/gateway/routes.md). Draft IDs and rule names are not bundle IDs.

### Runtime: dedicated hosted enforcement

A hosted tenant can opt in to enforcement on a dedicated gateway that holds its upstream
credential. Shared gateways remain in shadow. Tenant configuration, credentials and origin proof
must satisfy the hosted enforcement checks before the gateway serves traffic
([hosted deployment](docs/install/hosted.md)).

### Runtime: the action space as a document

`agentsafe actions manifest` writes the actions this build can run as one `agent-safe.actions/1`
document, for a policy release to be held to: Decionis refuses a release that leaves a manifest
action matched by no rule but its default.

**Nothing to do**: the command reads only what it is told to, and nothing else changes.

- Sources: `--family forward|banking|cards` (a family's own registration, so the schemas are the
  ones admission uses), `--api <profile id>` (a shipped API profile's writes) and `--mcp <file>` (an
  MCP tool profile), each repeatable. Each entry states its action, source, parameters JSON Schema,
  target scope templates and effect type; `--digest` prints the digest a signed release manifest
  records as `actionManifestDigest`.
- The library exports `ActionManifest` (`fromRegistry`, `fromApiProfile`, `fromMcpProfile`,
  `document`, `digest`), so an adopter with handlers of their own describes their registry the
  same way, and `ActionRegistry.describe()`, which lists a sealed registry's actions with the
  schemas they are admitted against.
- [CLI reference](docs/reference/cli.md#agentsafe-actions-manifest).

### Library and runtime: the target's state version

A write can now be held to the state of the target it was decided against: someone else's write to
the same record between the grant and the commit refuses it, instead of letting it land.

**Nothing to do** to keep things as they are: an executor that reads nothing binds nothing, and an
intent without a precondition hashes byte for byte as before.

- `NativeExecutor.readState`, optional: the runner reads the target once before asking and binds
  `context.agent_safe.precondition` (`version`, `state`, `source`, `read_at`) into the hashed
  intent, beside a governed plan's `plan` when there is one. A read that fails refuses the
  submission with `TARGET_STATE_UNREADABLE`.
- An API profile's write may name a `precondition`: the read that states its target's version and
  state. `ApiProfile.stateRead` and `ApiProfile.precondition` make the read from the write's call
  and read its answer. Business Central's `customers.update` names `customers.get`'s
  `@odata.etag` and `blocked`.
- Verifying Provider Profile 0.3, step 9: an attestation that names `expected_state_version` is
  effected only while the target is still at it, else `TARGET_STATE_CHANGED`. `verifyProviderRequest`
  takes the provider's own read of the target as a third argument and hands the version back on
  acceptance. All five verifiers pass seven new vectors; the Spring filter, the ASP.NET Core
  middleware and the tower layer hand the verified attestation to the application, and the Envoy
  and Kong hops set `x-agent-safe-expected-state-version` on the upstream request.
- `LocalAuthority` carries the version into its attestations and refuses a malformed precondition
  (`INTENT_PRECONDITION_INVALID`), as hosted Decionis does.
- [Target state](docs/authority/target-state.md) says how the pieces fit, and what they do not do.

### Runtime: an observed contradiction holds its scope

The hosted authority now opens an **assumption breach** when a finalization contradicts its grant,
and holds that action at that target until a governed release cites it
([execution outcomes](docs/execution-outcomes.md#what-the-authority-does-with-it)).

**Nothing to do**: the runtime already sends what the authority needs, the executor's observation
with the digest it observed and the provider's receipt, and the local halt on `EFFECT_MISMATCH`
stays the default.

- `POST /v1/control/resume` is also refused with `UNKNOWN_ATTEMPTS_OPEN` while
  `GET /v1/control/open-attempts` reports an attempt whose outcome is unknown. An operator who has
  resolved them against the provider's records resumes with `override_unknown_attempts`, a reason of
  their own, recorded as `UNKNOWN_ATTEMPTS_OVERRIDDEN`. `HaltSwitch.resume` takes the count and the
  override as optional arguments.
- `LocalAuthority` models the breach: `assumption_breach` on a finalization, `ESCALATE` with
  `ASSUMPTION_BREACH_OPEN` in a held scope, `POLICY_STATE_CHANGED` at the claim of a grant issued
  before it, and `assumptionBreaches.clear(citations)` for the release that clears it.
- The gateway has no effect plane and opens no breach from its own observation; only a verifying
  upstream's receipt that contradicts its outcome can.

### Library: held allowances in the local authority

Decionis is adding allowances it holds itself: named counters for an organisation that a policy
rule draws on, reserved with the grant, converted at the claim and settled by the outcome. A draw
that does not fit is refused as `BLOCK` with `ALLOWANCE_EXHAUSTED`, `ALLOWANCE_UNDEFINED` or
`ALLOWANCE_AMOUNT_INVALID`, and no grant is issued. The loopback authority models it, so the race
for the last unit of a limit nobody publishes, or publishes late, can be tested offline.

**Nothing to do**: a `LocalAuthority` built as before draws on no allowance. No production code path
changed, and a client reads the refusal as any other `BLOCK`.

- **`LocalAuthority`** (`@decionis/agent-safe-pipeline/testing`): the `allowanceDraws` option names
  what an approval draws on, `setAllowance(key, limit)` defines an allowance or tops it up, and
  `allowanceUsage(key)` reports what it has reserved, held, consumed and left.
  [docs/local-testing.md](docs/local-testing.md#held-allowances) says what it models and what it
  does not.
- **`HardLimits`** stays the host's backstop. Its documentation and
  [the card guide](docs/banking/card-authorization.md#card-limits-and-the-hosted-allowance) say where
  a limit that must hold across replicas belongs, and why card holds do not move onto an allowance
  yet.
- **`examples/changed-conditions-demo`**: the case the Changed Conditions Test reported open, an
  allowance published after the commit instead of with it, is refused now. The authority holds the
  canary allowance too, so a second rollout is refused with `ALLOWANCE_EXHAUSTED` while the first's
  grant holds the last unit and again inside the window before the late publication, and it
  completes after a top-up. The run has no `OPEN:` line:
  `PROVEN: 21 changed-condition attempts, 0 stale commits; 15 legitimate counterparts completed,
each exactly once.`

### Library: governed plans

One change carried out as several governed steps: `agent-safe.plan/1`, and the step stamp an
executor binds into each step's intent ([ADR 0008](docs/architecture/decisions/0008-governed-plans.md)).

**Nothing to do** to keep things as they are: an intent that states no plan carries no `agent_safe`
key and hashes as before. A trusted context that already wrote `agent_safe` by hand is now refused
with `INTENT_CONTEXT_KEY_RESERVED`; nothing in this repository wrote it.

- `GovernedPlanSchema` and `planDigest` (steps, `ordered` / `all_or_escalate` / `independent`
  edges, a partial-commit rule and compensation steps); `matchPlanStep` refuses a proposal outside
  its step before anything is captured.
- **`TrustedIntentContext.plan`** (optional): `{plan_id, plan_digest, step_id}`, stamped by
  `IntentCapture` as `context.agent_safe.plan`. `agent_safe` joins the reserved context keys.
- `derivePlanStepFacts`, `planStepStatuses` and `planState`: the reference derivation of a step's
  plan facts from finalization records, which Decionis mirrors, and the per-step signal its claim
  revalidates. A plan step's grant is the authority's to issue: registering a plan authorizes
  nothing.
- `LocalPlans` (testing): a plan registry beside `LocalAuthority`, deriving facts from its claims
  and finalizations for a policy hook. It does not re-derive them at the claim.
- `examples/staged-change-demo`, in `pnpm examples:prove`. The SCITT mapping gains
  `partially_completed` for a `PARTIAL` plan.

### Library and runtime: the Changed Conditions Test

The loopback authority re-derives authority at the claim as hosted Decionis does, and a new
self-checking corpus shows changed conditions refused while legitimate work completes.

**Nothing to do**: a `LocalAuthority` built as before decides, claims and finalizes as before. No
production code path changed.

- **`LocalAuthority`** (`@decionis/agent-safe-pipeline/testing`): `releasePolicy()` activates the
  next policy release, and a grant decided under an earlier one fails at claim with
  `POLICY_VERSION_STALE`; `publishSignal()` ingests a material signal, the `materialSignals` option
  names the ones a request rests on, their values reach the policy hook as `material_signals`, and a
  grant whose signal was published again fails `SIGNAL_VERSION_STALE`. Each signal is a concurrency
  scope: a claim fails `AUTHORIZATION_SCOPE_BUSY` while another holds it and
  `CURRENT_STATE_UNRESOLVED` behind an `INDETERMINATE` one until it is reconciled. None of these
  consumes the grant. `tenantKeys` binds keys to one organisation (403 `AUTHORITY_TENANT_MISMATCH`,
  `TENANT_MISMATCH`); `/v1/policies` answers 401 `ACCOUNT_SESSION_REQUIRED` to any key;
  `addressableGrants` mints hosted-shaped tokens so a client reaches the reconciliations resource.
- **`RecordingTarget`** is exported from `@decionis/agentsafe`: the loopback target behind
  `agentsafe test`, for a corpus that counts what reached the target.
- **`examples/changed-conditions-demo`**, in `pnpm examples:prove`: nineteen attempts on changed
  conditions, none of which reaches the target, thirteen legitimate counterparts that each reach it
  exactly once, and one case reported open: an allowance published after the commit instead of with
  it. The race for its last unit is refused when it is published with each commit.
  [docs/changed-conditions-test.md](docs/changed-conditions-test.md) is the page.

### Runtime: MCP tools as data

An MCP server's consequential tools can be declared in a file instead of TypeScript:
`agent-safe.profile.mcp/1`, which `McpGuard` reads.

**Nothing to do** to keep things as they are: a binding written in code works as before, and a call
to a tool with no `subject` binds byte-identically.

- A tool profile names each tool's action, target template, subject argument, consequential
  arguments and accepted arguments; `McpToolProfile.parse` validates it and `McpGuard` takes it as
  `profile`, with the tools it implements as `{ tool, invoke }`.
- `guard(invocation, { subject })` holds a tool that names a subject argument to the session's
  customer, refusing `SUBJECT_SESSION_REQUIRED`, `SUBJECT_ABSENT` or `SUBJECT_MISMATCH` before the
  authority is asked, and states the subject as `session.subject`. A code binding may name a
  `subject` too.
- `SubjectSessions`, `IssuerSubjectVerifier` and `profiledBinding` are exported, so an MCP host
  verifies a session the way the gateway does.
- The specification, schema and vectors are at
  [spec/profiles/mcp/v1](spec/profiles/mcp/v1/README.md).

### Runtime: subject-bound sessions

An agent limited to the customer it is serving, with no code of yours: a `subject` section names
your identity provider, and an API profile says where the customer sits.

**Nothing to do** to keep things as they are: without `subject`, reads pass through as before and
no session is read.

- The app that starts the agent exchanges the provider's short-lived token for a gateway session
  (RFC 8693, `POST /_agentsafe/v1/sessions`), or the agent presents the token itself on each call
  (`AgentSafe-Subject-Token`). The gateway pins the customer; the agent cannot change it. Neither
  header is forwarded.
- A read an API profile operation names is checked against the session's customer before it is
  sent and in every item of its answer. A list must carry exactly the profile's subject filter
  (`$filter=number eq 'C-10000'`, no second predicate) and only the query options the profile
  allows, so `$count`, `$search` and `$apply` are refused (`403 QUERY_PARAMETER_REFUSED`); a `+` in
  a checked read's query is refused, as platforms read it differently. An answer with another
  customer's record, or a key beside the list the profile does not name (`@odata.count`), is
  refused whole (`403 RESPONSE_SUBJECT_MISMATCH`, `RESPONSE_KEY_REFUSED`,
  `agentsafe-execution: WITHHELD`) and recorded, never filtered.
- `interception.refuseUnknownReads` is on by default with `subject` and a profile, and refuses
  what the profile cannot check: a read it does not name, a path beneath one (`/$count`), and a
  write no operation or route names, `$batch` included, whatever `unmatched` says. A gateway that
  holds the upstream credential and pins subjects refuses `false` at start.
- A write whose operation names a subject needs a session (`401 SUBJECT_SESSION_REQUIRED`), states
  the customer to the authority as the fact `session.subject`, and has its successful answer
  checked like a read's: `PATCH …/customers(<another's id>)` no longer relays that customer's record.
- Exchanging the same token again replaces its session, and a token whose key id the key set does
  not hold refreshes the set once, at most every 30 seconds (the executor's workload tokens too).
- Neither session header can be `interception.principalHeader`, whose value the authority
  receives; the configuration refuses it by name, as it refuses the tenant key.
- `agent-safe.profile.api/1` gains `subject` (`request`, `response`, `query`, `parameters`,
  `envelope`) and `GET` operations, additively, with vectors; `session` is a reserved fact name.
  `businesscentral/api/v2` scopes its customer, sales document and customer ledger entry reads,
  and the answers of `customers.update` and `salesOrders.create`.
- New wire values, additive: the state `REFUSED`, the execution `WITHHELD` (with `upstream_status`
  in the body), the header `agentsafe-subject: CHECKED`.
  [Subject-bound sessions](docs/gateway/subject-sessions.md).

### Runtime: facts-only privacy for the gateway

One setting keeps the request out of the authority: `interception.privacy: facts` (or
`AGENTSAFE_PRIVACY=facts`).

**Nothing to do** to keep things as they are: privacy is `full` by default and sends what it always
sent. To turn it on, name an API profile (`interception.profile`) and set `privacy: facts`.

- The authority receives the profile operation's id and path template and the facts it names, a
  keyed digest that binds the held request, and nothing else of the request: no raw path, query,
  header or body byte, and not the plain digests. The upstream still receives the request as sent.
- A write the profile does not name is refused with `403 PROFILE_OPERATION_UNMATCHED`, never
  governed under its raw path.
- At start, facts-only privacy refuses by name a missing profile, explicit routes, a principal
  header and `unmatched: passthrough`.
- `agentsafe config` now prints `interception.profile` and `interception.privacy`.
- `request_hmac_sha256` joins the reserved fact names of `agent-safe.profile.api/1`.
  [Facts-only privacy](docs/gateway/http-interception.md#facts-only-privacy).

### Runtime: card authorization outcome evidence

The card purchases' outcome evidence for the Decionis meter (`decionis.outcomes.evidence/1`), kept
and stated after the fact.

**Nothing to do** to keep things as they are: `EXECUTOR_CARD_OUTCOMES` is `off` by default, and no
authorization is answered differently with it on. To send evidence, Decionis registers the
deployment as a producer (`outcomes: "agentsafe"` in `DECIONIS_DELIVERY_PRODUCERS_JSON`) and runs
the meter (`DECIONIS_OUTCOMES_ENABLED=1`); the bank sets `EXECUTOR_CARD_OUTCOMES=publish`,
`EXECUTOR_CARD_OUTCOMES_DIR`, `EXECUTOR_CARD_OUTCOMES_ORG_ID` and `DECIONIS_PRODUCER_TOKEN_FILE`,
and its agreement's scope names the platform `card-authorization` and the action `CARD_PURCHASE`.

- `record` keeps each purchase's decision, a person's answer to its escalation, the claim and the
  issuer's result as facts (`agent-safe.card-outcome/1`, JSONL per day and replica) once each
  answer has been given; a full queue or a refused write is dropped and counted
  (`CARD_OUTCOMES_DROPPED`), never retried into the request.
- `publish` also states each purchase as one digest-only subject and sends what Decionis has not
  accepted to `POST /v1/outcomes/evidence` with the producer token, on a timer (hourly by default):
  revisions rise only when a purchase's evidence changes, a revision conflict restates the subject
  under its next revision, a refusal keeps the evidence owed (`CARD_OUTCOMES_REFUSED`), an outage
  is retried with backoff.
- What is stated, and never: no card reference, merchant, authorization id or tap; no issuer
  settlement or reversal (`financial` is null); and no `CONFIRMED_PROBLEM`, since AgentSafe
  records no person's confirmation, so no card purchase is counted as prevented. The guide has the
  full table: [card authorization](docs/banking/card-authorization.md#outcome-evidence-for-the-decionis-meter).
- Core's contract is vendored byte for byte at `packages/agentsafe/contracts/OutcomeEvidence.v1.json`
  (owner revision e264bfbf5) with its digest pinned in the source and held by a test.

## Library 0.4.1 — 2026-10-20

The policy projection, first class: an intent states the policy path Decionis decides it under, and
the binding carries it inside the hash.

**Nothing to do** for an intent that states no projection: it hashes and travels byte-identically
to 0.4.0 (`conformance/vectors/policy-projection-absent.json`). Decionis Core already accepts and
binds `policy_projection` on `POST /v1/authority/grants` and on the claim's `intent`. The runtime
(`@decionis/agentsafe` 0.6.0, which depends on `^0.4.0`) takes this release on its next install.

- **`TrustedIntentContext.policyProjection`** and **`PreparedAction.policyProjection`** (optional):
  `decisionType`, and `transactionType`, `workflowKey` and `channel`, each a string or `null`.
  `IntentCapture` validates and trims it, the agent proposal still cannot carry it, and
  `CanonicalIntentHasher.bindingOf` emits it as the top-level `policy_projection` Core routes the
  grant by. `DecionisGate`'s grant request, a managed escalation and `DecionisGrantVerifier`'s
  claim carry it because they carry the binding; `GovernedExecutionRunner`'s own re-hash
  reproduces it, so a runner no longer needs another hasher for a projected intent.
- **Admission:** `GovernedExecutionRunner` refuses, as `INTENT_BINDING_MISMATCH`, an executor whose
  `prepare` names another policy path than the decided intent's (or names one where the intent
  has none, or none where it has one).
- `AuthorityIntentBinding`, `AuthorityIntentBindingSchema` and `spec/intent/v1/schema.json` gain the
  optional property; `PolicyProjection` and `PolicyProjectionSchema` are exported. `LocalAuthority`
  accepts and re-hashes it, and its policy hook sees it.
- `conformance/vectors/policy-projection.json` (a projected binding and five mutations, six
  distinct hashes) and `policy-projection-absent.json`. `@decionis/verify` 0.4.0's
  `intent` command does not know the property yet and reports a projected binding as
  `BINDING_INVALID`; `agentsafe verify intent` and the schema accept it.

## Library 0.4.0, runtime 0.6.0 — 2026-10-18

One execution contract: every write to a system of record, on any platform, runs through one runner
and carries one single-use permit.

**Release order.** The library now calls the authority's REST resources
(`POST /v1/authority/grants`, `POST /v1/authority/grants/{grantId}/claims`, `…/receipts`,
`…/reconciliations`). Decionis Core must serve them (with the verb routes kept as aliases on the
same handlers) before this release is published. Clients on 0.3.8 keep working against that Core
through the aliases.

### Library (`@decionis/agent-safe-pipeline` 0.4.0)

- **`NativeExecutor`** (`agent-safe.executors.native/1`): the one interface every native executor
  implements, in two styles. `dispatch`: the executor writes, once, inside the dispatch the runner
  opens. `permit`: the platform writes and presents a permit, and its receipt settles it.
  `ExecutionCapability` matches Commerce's executor seam field for field.
- **`GovernedExecutionRunner`**: the only implementation of admission (an authoritative `ALLOW` or
  `PROCEED`, never after a fail-closed gate, only with a dossier, only through a capability the
  connection has), the authority calls, the dispatch deadline, the journal's durable claim and
  single-use idempotency key, reconciliation after an outcome nobody knows, failure posture
  (`STRICT`, `BOUNDED_CONTINUITY`, `CUSTOM`; the runner never writes without a grant), the
  `agent-safe.executor-evidence/1` line, and the six outcomes. `HELD` joins the outcome table.
- **`SafeExecutor`** is now a facade over the runner, with its signatures and outcomes unchanged.
  One addition to its refusals: an `ALLOW` without a dossier is `BLOCKED` as `DOSSIER_MISSING`
  before the grant is presented, where it was refused as `AUTHORIZATION_INVALID` by the verifier.
- **`ExecutionJournal`** moved here from the runtime (`agent-safe.attempts/1`, unchanged), with an
  optional `dispatchedUnder` read, and **`PostgresExecutionJournal`**, the journal replicas share,
  whose unique index makes an idempotency key single-use across them.
- **`EffectAdapter`** moved here as the deprecated name of the dispatch style; its preparation is
  exported as `EffectPreparedAction`. `MonotonicDeadline` and `dispatchBudgetMs` moved here too.
- **`AuthorityPaths`**: every execution-authority path in one place, as REST resources.
  `DecionisGate` evaluates through `POST /v1/authority/grants`; `DecionisGrantVerifier` claims and
  records receipts on the grant's resources (by the token's `jti`; a token with none uses the
  deprecated aliases) and reports reconciliations through `AuthorizationVerifier.reconcile`.
- `LocalAuthority` serves the REST resources beside the aliases.
- `spec/executors/native/v1`: the specification, its generated JSON Schema, and eighteen
  conformance vectors the runner is held to.

### Runtime (`@decionis/agentsafe` 0.6.0)

- The banking family runs as `BankingExecutor` (dispatch) and the cards family's issuer results are
  read by `CardAuthorizationExecutor` (permit), with no change in behaviour; `EffectAdapterExecutor`
  runs any effect adapter as a dispatch-style executor, and `executorActionHandler` bridges one into
  the registry.
- `EffectAdapter`, `PreparedAction`, `ExecutionJournal` and `MonotonicDeadline` are re-exported
  from the library, so existing imports keep working.
- `agentsafe doctor` probes `POST /v1/authority/grants`.
