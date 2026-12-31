# Enforce your own policy, with no account

Write the rules yourself, sign them with a key of yours, and let AgentSafe enforce them in front of
your service or MCP server. Nothing here needs a Decionis account, a key or a network connection:
the policy kernel (`@decionis/policy-kernel`, the same core Decionis decides with, Apache-2.0)
decides inside the gateway's process, on a bundle it loads only because your key signed it.

What you get, and what you do not:

- **ALLOW and BLOCK are decided here, offline.** An `ALLOW` runs once, on a single-use grant held in
  the process; a `BLOCK` runs nothing.
- **An ESCALATE is held for you to answer.** Nothing runs until an operator on the same machine
  runs `agentsafe approve <hold_id>` or `agentsafe deny <hold_id>`. In front of an HTTP service an
  approval runs the held request once; through `agentsafe mcp`, or the gateway's `/mcp`, the agent
  is told the hold id, and an approved call runs once when the agent makes it again. See
  [Approve or deny a hold](#approve-or-deny-a-hold).
- **Nothing is sent to Decionis.** With no key there is no entitlement to fetch, no usage to count or
  report and no licence to check, and the gateway does none of them. The evidence chain is written
  where you keep it, as it always is.
- **The trust is exactly the file you name.** The kernel's pinned Decionis keys are replaced by your
  JWKS, never merged with them, so a bundle signed by anyone else, Decionis included, is refused.

## Get the command

You need Node.js 22.14 or later, and the npm package or the container image. The single
executable (Homebrew, the Linux packages) does not carry the kernel and refuses to start
(`EDGE_KERNEL_NOT_IN_EXECUTABLE`), saying to run the npm package or the container image.

```bash
alias agentsafe="npx -y @decionis/agentsafe@1"
```

## Write the policy

```bash
agentsafe policy init --preset coding
```

This writes `policy.yaml` from the `coding` preset, for an agent with database, GitHub and shell
tools: a `SELECT` is allowed, a `DELETE` or `UPDATE` with a `WHERE` waits for a person, and
`DROP TABLE`, `TRUNCATE` or a `DELETE` with no `WHERE` is refused, whether the SQL comes as an MCP
tool's `sql` or `query` argument or in an HTTP request body's. It also covers pull requests,
pushes and shell commands. [Policy presets](./presets.md) lists every rule and the other presets:
`infrastructure`, `support`, `database`, `tracker`, `strict` and `payments`.

With no `--preset`, `policy init` writes `payments`, the demo's refund thresholds as four rules.
Amounts are in minor units (cents), so `10000` is USD 100.00:

| Rule                             | When                           | Action                 |
| -------------------------------- | ------------------------------ | ---------------------- |
| `block-over-human-limit`         | an amount over 100000          | `AUTO_REJECT` (BLOCK)  |
| `escalate-over-autonomous-limit` | an amount over 10000           | `ESCALATE`             |
| `escalate-delete`                | the request's method is DELETE | `ESCALATE`             |
| `allow-the-rest`                 | anything else                  | `AUTO_APPROVE` (ALLOW) |

Rules are tried from the highest `priority` down, and the first that matches decides. An action
no rule matches is escalated, so keep a last rule that allows what you mean to allow. A rule reads
the captured intent: `context.agent_safe.action.type` is the action, and
`context.agent_safe.action.parameters` its parameters (for an HTTP request, `method`, `path`,
`query` and `body`; for an MCP tool, its arguments). The operators are `EQ`, `NEQ`, `STRICT_EQ`,
`STRICT_NEQ`, `GT`, `GTE`, `LT`, `LTE`, `IN`, `NOT_IN`, `EXISTS`, `CONTAINS`, `MATCHES`, `EQ_FACT`
and `NEQ_FACT`, and conditions combine with `all` and `any`.

## Sign it

```bash
agentsafe policy sign policy.yaml
```

The first time, this makes `policy.key`, an Ed25519 key readable by you alone (`0600`). Keep it: it
is never printed, and it is what makes the policy yours. Then it writes:

- `policy.jws`, the signed bundle, valid for 90 days (`--days`, at most 366);
- `policy.jwks.json`, the public half of your key, which the gateway trusts the bundle through.

Sign again whenever you change the rules; the key stays the same, so the JWKS does too. A policy
that does not check (an unknown operator, a duplicate `rule_id`) is refused, naming the rule, before
anything is signed. The bundle is in the format Decionis issues, so its issuer claim reads
`decionis`, as the kernel requires of every bundle; what makes it yours is the key.

## Run the gateway on it

In front of an HTTP service, in shadow first: every request goes through, and each line says what
your policy would have decided.

```bash
agentsafe proxy --upstream http://localhost:3000 \
  --policy-bundle policy.jws --trust-jwks policy.jwks.json
```

When the decisions look right, add `--mode enforcement`. The banner names the authority
`local/policy`, and each decision line (`EDGE_DECISION`) carries your key's `kid`.

In front of an MCP server, the same two options:

```bash
agentsafe mcp --mode enforcement --profile billing.profile.json \
  --policy-bundle /abs/path/policy.jws --trust-jwks /abs/path/policy.jwks.json \
  -- node billing-server.js
```

An MCP client starts the process in a directory of its own choosing, so give absolute paths there.

In a [version 2 configuration file](../gateway/configuration.md#version-2), say `authority.kind: policy`
and give the two files as `authority.policyBundle` and `authority.trustJwks` (absolute paths). Named
there, it stays your own policy even if `DECIONIS_API_KEY` is set. The edge variables say the same thing:
`AGENTSAFE_AUTHORITY=edge`, `AGENTSAFE_EDGE_BUNDLE_SOURCE=file`, `AGENTSAFE_EDGE_BUNDLE_FILE` and
`AGENTSAFE_EDGE_BUNDLE_JWKS_PATH`, with no `DECIONIS_API_KEY`.

<img alt="The terminal runs agentsafe policy init --preset coding and agentsafe policy sign, then starts agentsafe proxy in enforcement on the signed policy in front of a SQL-over-HTTP endpoint. SELECT count(*) FROM users is answered 200 with agentsafe-decision ALLOW, forwarded; DROP TABLE users is answered 403 with agentsafe-state BLOCK, not forwarded." src="../images/demo/localpolicy.gif" width="900">

## Approve or deny a hold

When your policy escalates a request, the gateway answers the caller `202` with
`execution: HELD` and a `hold_id`, and keeps the request. Nothing is forwarded until you answer,
on the machine the gateway runs on:

```bash
agentsafe approve 8e2a1ee7-6337-4837-988d-8b696bb6e343
# Approved by you: 8e2a1ee7-… ran once (upstream 200).
agentsafe deny 8e2a1ee7-6337-4837-988d-8b696bb6e343
# Denied by you: 8e2a1ee7-… was refused; nothing ran.
```

- **Approve** issues a single-use grant bound to exactly the held request (its intent hash, its
  organization and its expiry) and runs it once, through the same local verifier and replay store
  as any `ALLOW`. A changed request is a different intent, held and answered on its own.
- **Deny** refuses it; nothing runs.
- **One answer per hold.** A second answer, or an approval after a denial, is refused
  (`LOCAL_APPROVAL_ALREADY_DECIDED`); a hold past its expiry is gone (`ESCALATION_NOT_HELD`). A
  caller that resumes is told what happened; a resume never runs anything itself.
- **What is recorded.** Each answer is a `LOCAL_APPROVAL` line on the gateway's evidence chain,
  with the hold id, the intent hash, `APPROVED` or `DENIED`, when, and who: your operating-system
  user, or `--as <name>`. It is `verified: false`: the name is the operator's word, never Presence
  and never a verified person.

How the command reaches the gateway: `agentsafe proxy` on your own policy makes a token at each
start and writes it, with its loopback address, to `approvals/<port>.json` in AgentSafe's
directory (`$AGENTSAFE_HOME`, else `~/.config/agentsafe`), readable by your user alone (`0600`);
it removes the file when it stops. The command presents the token to the gateway's loopback route,
which answers no other address. With several gateways running, name one with `--port`. What this
proves is that the approver could read your user's files: an agent that runs as the same user
could too, so run the agent as another user, or in a container, when that separation matters.

### Through `agentsafe mcp`

`agentsafe mcp` on your own policy, in enforcement, holds an escalated tool call the same way. The
model is told the hold id and what to ask for: "Not run: the operator's own policy holds this
action for a person's approval (…). On the machine this server runs on, a person approves it with
`agentsafe approve <hold_id>` or refuses it with `agentsafe deny <hold_id>`; tell them so. Do not
retry until it is approved; then make the same call again, with the same arguments, and it runs
once." (`retry: "after-approval"`, `approver: "local"`, `hold.holdId`).

The agent is not waiting on the answer, so nothing runs when you approve:

```bash
agentsafe approve 8e2a1ee7-6337-4837-988d-8b696bb6e343
# Approved by you: 8e2a1ee7-… runs once when the agent makes the same call again.
```

<img alt="The terminal runs a stand-in MCP client against npx -y @decionis/agentsafe@1 mcp --demo --scenario coding. An execute_sql DELETE FROM users WHERE last_login before 2024 is not run: the model is told its hold id and to ask for agentsafe approve. npx -y @decionis/agentsafe@1 approve with that id, as reviewer, prints that it runs once when the agent makes the same call again. The agent makes the same call and it runs." src="../images/demo/mcpapprove.gif" width="900">

When the agent then makes the same call (the same tool, the same arguments after
canonicalization, the same session subject), it is issued a single-use grant bound to exactly the
held intent and forwarded once. Made again before you answer, it is still held; after a denial it
is refused (`LOCAL_APPROVAL_DENIED`); once it has run, the same call is a new decision, held again.
A changed argument is a different intent, decided afresh. A hold lasts five minutes, the longest
an intent may live; after that the same call is decided afresh. The process keeps at most 1,000
holds, in memory.

### Through the gateway's `/mcp`

The gateway's [`/mcp`](../gateway/configuration.md#mcp-mcp), for agents that connect over HTTP,
holds an escalated tool call on your own policy as `agentsafe mcp` does: the model is told the
hold id, and once you approve, the same call runs once when the agent makes it again. A hold
belongs to the agent session that made the call: the same call from another session (after the
client initializes again, for example) is a new intent, held on its own. It lasts as long as the gateway's intents (`intentTtlSeconds`, 120 seconds by default), and
lives in the gateway's memory, not in `holds.dir`, so a restart drops it. `agentsafe approve`
reaches the gateway through the channel file `agentsafe proxy` writes; the gateway answers both
its HTTP holds and its MCP holds there. Without that channel (a gateway started some other way),
the model is told plainly that nobody here can approve the call (`ESCALATION_NOT_RESUMABLE`,
`approver: "none"`), and it does not run.

`agentsafe mcp` writes its channel file the same way, under the port of a loopback listener of its
own, and removes it when the client stops it. In shadow nothing is held, so no channel is opened.
The preset demos (`mcp --demo --scenario coding`, `infrastructure` or `support`) do the same when
an MCP client starts them, so you can try an approval from Claude Code with nothing installed; the
terminal walkthrough asks no one.

Local approval answers your own policy only. With a Decionis key, escalations stay with Decionis,
and the gateway refuses a local answer (`LOCAL_APPROVAL_REFUSED`).

<img alt="The terminal posts DELETE FROM users WHERE last_login before 2024 to the gateway, which answers verdict ESCALATE, execution HELD and a hold_id. agentsafe approve with that hold id, as reviewer, runs it once (upstream 200); a second approval is refused with LOCAL_APPROVAL_ALREADY_DECIDED." src="../images/demo/approve.gif" width="900">

## When it refuses to start

The gateway does not start on a bundle it cannot use, and names why, under the setting you used:
`--policy-bundle` and `--trust-jwks`, the file's `authority.policyBundle` and
`authority.trustJwks`, or the variables.

| Refusal                                            | Meaning                                               |
| -------------------------------------------------- | ----------------------------------------------------- |
| `--policy-bundle (BUNDLE_KEY_UNKNOWN)`             | signed by a key the JWKS does not hold                |
| `--policy-bundle (BUNDLE_EXPIRED)`                 | past its `--days`; sign it again                      |
| `--policy-bundle (BUNDLE_AUDIENCE_MISMATCH)`       | signed for another organisation (`policy sign --org`) |
| `--policy-bundle (BUNDLE_RESPONSE_INVALID)`        | not a signed bundle                                   |
| `--policy-bundle (EDGE_KERNEL_NOT_IN_EXECUTABLE…)` | the single executable; run the npm package or image   |
| `--trust-jwks (no such file)` or `(no keys)`       | the JWKS is missing or empty                          |

`agentsafe mcp` refuses the same way, as `MCP_POLICY_INVALID` with the `setting`, the `reason` and,
for the single executable, a `detail`.

What asks Decionis is refused with your own policy, because there is no key to ask with: a route
with `exposure` (the exposure ledger), an acceptance run, Presence escalation
(`--presence-managed`, `presence.managed`), `AGENTSAFE_EDGE_ON_UNAVAILABLE=hosted`, usage reports
and an entitlement file.

## Moving to Decionis

Decionis decides with the same core. With a Decionis key (`agentsafe login`), the gateway uses the
bundle Decionis signs for your organization instead of yours, and a person can approve an
`ESCALATE` through Presence. See
[the gateway at the edge](../gateway/edge-authority.md) and the [quickstart](./README.md#connect-decionis).
