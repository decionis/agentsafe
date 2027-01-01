# ADR 0019: the interceptor presents each governed host its own secret

Status: accepted as a preview, 2027-01-01. Builds on [ADR 0005](./0005-governing-in-the-interceptor.md) and
[ADR 0018](./0018-short-lived-credentials.md).

## Problem

`agentsafe intercept` runs a gateway for each governed host from one configuration. A credential in that
configuration went to every host (fixed in 1.10.0), and the fix allows one only when a single host is
governed. A team whose workload reaches several systems still has to leave its credentials in the workload,
which is what the boundary is meant to end.

## Decision

1. **`intercept.hosts` names each host's own secrets:** a credential from a file, or a minted token, and a
   gateway token. A host's gateway is loaded by the same loader as any gateway, with that host's entry in
   place of the `gateway` section's secrets, so every rule about them holds here too.
2. **The host is the TLS server name.** It picks the gateway, and the gateway sends to that host alone. The
   request's `Host` header picks nothing.
3. **TLS only.** A host with a secret is never reached over plain HTTP. The workload shares the
   interceptor's network, so it could read a secret sent that way.
4. **Wrong is refused at start:** a host that is not governed, one named twice, a missing authority, a secret
   that cannot be read, and a secret for the whole gateway beside those of hosts.
5. **One gateway for each host and protocol,** however many connections arrive at once. Each keeps its own
   holds, retry records and evidence chain in a directory of its own.
6. **A hold runs only at the upstream it was made for.** The gateway compares the target the intent names with
   its own, so a shared directory and a shared boundary id are not enough to use an approval elsewhere.

## Alternatives

- **Environment variables for each host.** Host names do not fit in variable names, and a list of pairs
  would be a second format to check.
- **A wildcard or a default credential.** It would be sent to hosts nobody named, which is the problem
  fixed in 1.10.0.

## Limits

- What runs beside the workload can use the credential through the interceptor, within what policy allows.
  Reads are not decided.
- A host that repeats its request's headers in an answer shows the workload the credential, as with any relay.
- A host's rate limit is counted apart for TLS and plain HTTP. A host with a secret has only TLS.
- A replaced secret file is read at the next start.
- All hosts share one policy configuration, mode and identity section.
