# A fresh token does not make an old task new

A refund must come from a task a person took part in creating, a short time ago. The agent can
exchange its token for a new one whenever it likes, so the token's `iat` says nothing about that.
This demo runs the difference offline, with no account.

```bash
pnpm --filter @decionis/agent-safe-example-taskbasis demo
```

A stand-in issuer signs ES256 tokens with the claims of
[draft-cadena-oauth-task-basis-02](https://datatracker.ietf.org/doc/draft-cadena-oauth-task-basis/02/):
`task_basis`, `txn` and `task_iat`. The gateway trusts it to say so (`subject.taskClaims: true`), and
a policy signed for the run decides each refund. The limit is 5 seconds instead of minutes, so the
task ages while the demo runs.

| Call                                 | Token age | Task age | Answer         | Why                                     |
| ------------------------------------ | --------- | -------- | -------------- | --------------------------------------- |
| first token of the task              | 0 s       | 0 s      | 201 `ALLOW`    | a recent task a person helped create    |
| same task, token exchanged just now  | 0 s       | 6 s      | 403 `BLOCK`    | the task is too old; its token is not   |
| new task, the person took part again | 0 s       | 0 s      | 201 `ALLOW`    | a new task                              |
| new task, started by the agent       | 0 s       | 0 s      | 403 `BLOCK`    | `task_basis` is `agent`                 |
| token that names no task             | 0 s       | none     | 403 `BLOCK`    | an absent claim is never read as human  |
| recent task, a large refund          | 0 s       | 0 s      | 202 `ESCALATE` | the task is not approval of this refund |

The second row is the point: a check on `iat` would have allowed it. The process exits non-zero if
any answer differs, or if the service made any refund but the two allowed.

The draft is an individual Internet-Draft, not a standard, and can change. The issuer here is a
stand-in: this shows what a receiver does with the claims, not that an issuer determined them
correctly. [How old the task is](../../docs/gateway/subject-sessions.md#how-old-the-task-is) has the
settings, the rules and the limits.
