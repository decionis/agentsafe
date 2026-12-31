# ADR 0015: the intent binds the whole request, headers included

Status: accepted, 2026-12-31. Amends steps 2 and 4 of
[ADR 0001](./0001-http-interception-ingress.md). It records a change that shipped in
`@decionis/agentsafe` 0.3.0.

## Problem

ADR 0001 bound the body by digest and left the headers out of the intent, because an
`Authorization` or `Cookie` header is the client's credential and must not reach the authority or
the evidence. That also left out headers that change what a request does, such as `Prefer` or
`If-Match`. They were relayed unchanged, and nothing in the intent said what they were.

## Decision

1. **Bind the complete request.** `context.request_sha256` is a SHA-256 over the method, path, raw
   query, the request's headers, the caller's address, whether the connection was
   encrypted, and the body bytes. With facts-only privacy (0.7.0 and later),
   `context.request_hmac_sha256` carries the same digest under a key only the gateway holds.
2. **Check it before dispatch.** The forwarding handler recomputes the digest on the request it
   holds. A difference fails with `PAYLOAD_BINDING_MISMATCH`, and nothing is sent.
3. **Send no other header values.** The intent still names the content type, the client's
   `Idempotency-Key` and, when configured, the principal header. For every other header, the
   authority and the evidence chain get the digest only.

## What this does not do

Policy cannot read any other header. It sees that the request is bound, not that it carries `Prefer`
or `If-Match`, so it cannot decide on one. If a header changes what an action means in your system,
remove or fix it in front of the gateway.

## Options considered

- **An allowlist of headers sent as intent parameters.** Policy could then decide on them. It needs
  a list per upstream, and a mistake in it could send a credential to the authority. It remains
  possible as an opt-in per route, and would need a decision of its own.
- **Dropping effect-bearing headers.** The gateway would change what the client asked for, and an
  `If-Match` that disappears turns a safe write into an unsafe one.

## Compatibility impact

None to clients or configuration. The intent's `context` has one more field, so the intent hash of
a request differs from the one 0.2.5 computed.
