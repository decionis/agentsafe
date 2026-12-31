# Agent identity from Keycard

Keycard says who is acting and for whom; your policy decides the exact action; only the exception
waits for a person. This demo runs that offline, with no account.

```bash
pnpm --filter @decionis/agent-safe-example-keycard demo
```

A local key stands in for a Keycard Zone. It mints RS256 access tokens in the shape Keycard issues
them: the person in `sub`, the agent application in RFC 8693's `act`. The demo writes the `coding`
preset, adds one rule (refuse any call not made by `release-assistant`), and signs the policy with
a key made for the run. It then starts `agentsafe proxy` in enforcement in front of a stand-in SQL
endpoint on `127.0.0.1` and makes six calls:

| Call               | Token               | Answer         | Why                                    |
| ------------------ | ------------------- | -------------- | -------------------------------------- |
| `SELECT count(*)`  | `release-assistant` | 200 `ALLOW`    | the agent is named; a read is allowed  |
| `SELECT count(*)`  | none                | 403 `BLOCK`    | no verified actor                      |
| `DROP TABLE users` | `release-assistant` | 403 `BLOCK`    | the `coding` preset refuses it         |
| `SELECT count(*)`  | `unknown-agent`     | 403 `BLOCK`    | the same person, an agent not named    |
| `SELECT count(*)`  | forged signature    | 401 `REFUSED`  | `SUBJECT_TOKEN_INVALID`, before policy |
| a scoped `DELETE`  | `release-assistant` | 202 `ESCALATE` | held for a person                      |

`agentsafe approve <hold id> --as reviewer` then answers the hold, and the held `DELETE` runs once.
The process exits non-zero if the gateway does not start or the approval fails.

## With a real Zone

Register the gateway in your Zone as a Resource, with the Zone Provider as its credential provider;
the Resource's identifier is the tokens' audience. Then point the gateway at the Zone:

```yaml
version: 2
authority:
  kind: policy
  policyBundle: /etc/agentsafe/policy.jws
  trustJwks: /etc/agentsafe/policy.jwks.json
subject:
  issuer: https://<zone-id>.keycard.cloud
  audience: https://agentsafe-gateway.example # the Resource identifier
  jwksUrl: https://<zone-id>.keycard.cloud/openidconnect/jwks
  claim: sub
```

and send the agent's Keycard access token in `AgentSafe-Subject-Token`. The demo does this for you
against your own Zone:

```bash
KEYCARD_ISSUER=https://<zone-id>.keycard.cloud \
KEYCARD_AUDIENCE=<the Resource identifier> \
KEYCARD_TOKEN=<an access token the Zone issued for that Resource> \
  pnpm --filter @decionis/agent-safe-example-keycard demo
```

The policy names the agent in the token's `act` (or `KEYCARD_AGENT`), and the `unknown-agent`
call, signed by the demo's own key, is refused before policy (`401`). [Agent identity from Keycard](../../docs/gateway/keycard.md) covers what is checked and
the limits.
