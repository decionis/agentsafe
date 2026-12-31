# ADR 0016: The configuration names its authority, and Decionis code has one place

Status: accepted, 2026-12-31.

## Problem

A gateway worked out who decides from what was lying around: a key in the environment, a stored
login, an endpoint, or nothing at all. The same file could mean your own policy on one machine and
Decionis on another. Setting `DECIONIS_API_KEY` beside your own signed policy changed what happened
to an escalation, with no change to the file.

The code had the same blur. Modules only a Decionis workspace or licence uses (login, dossier
download, entitlement, usage reports, record federation) sat among those every gateway needs, so
"AgentSafe works without Decionis" was a sentence and not something a reader could check.

## Decision

1. **`version: 2` requires `authority.kind`**: `policy`, `decionis`, `edge` or `demo`. A flag or
   `AGENTSAFE_AUTHORITY` may name it instead. A key or a login never does.
2. **`kind: policy` holds whatever else is set.** A Decionis key in the environment is not used.
3. **An enforcing gateway states `identity.required`.** Requiring a verified agent identity is
   planned and not built, so `true` is refused. Saying `false` now means no later release changes an
   operator's answer by changing a default.
4. **Version 1 keeps its meaning through `1.x`** and prints a `DEPRECATED` line. The notice is left
   out of the deployment fingerprint, since it does not change what the gateway does.
5. **`packages/agentsafe/src/decionis/` holds what only Decionis uses.** A lint rule refuses an
   import of it from the rest, except from the seven modules that assemble the process, which the
   rule names.
6. **CI runs the built command line with no route out.** `test/automation/WithoutDecionis.test.mjs`
   signs a policy and allows, refuses, holds, approves and verifies, with every outside lookup and
   connection refused and recorded, and a Decionis key set throughout.

## What was left as it is

- **`agentsafe mcp` still finds its authority from what is set.** It has no configuration file, and
  no `--authority` option to name one with.
- **One package.** A second would add a release and a version matrix, and prove nothing the lint
  rule and the test do not.
- **The clients of the published contract stay in the library.** `DecionisGate` and
  `DecionisGrantVerifier` implement the open interfaces and hold no policy.
