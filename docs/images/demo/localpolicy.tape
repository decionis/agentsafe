# Your own policy, enforced with no Decionis account: `policy init --preset coding`, `policy sign`,
# then the gateway in front of a SQL-over-HTTP endpoint allowing a SELECT and refusing a
# DROP TABLE. Real output of the published runtime only.
#
# Render from the repository root after a release that ships `policy init --preset` (not 1.3.0):
#
#   vhs docs/images/demo/localpolicy.tape
#
# The hidden setup only prepares the scene: an empty directory, a stand-in upstream on port 4100
# that answers "ok", job-control messages off, and `query "<sql>"`, which is
#   curl -s -D - -o /dev/null -X POST http://127.0.0.1:8080/query \
#     -H 'content-type: application/json' -d '{"query": "<sql>"}'
# with its output cut to the status line and the agentsafe-decision, -state and -execution headers.

Output docs/images/demo/localpolicy.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 760
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 15

Hide
Type `export PS1='$ '; set +m; d=$(mktemp -d /tmp/agentsafe.XXXXXX); cd "$d"; node -e 'require("http").createServer((q, s) => s.end("ok\n")).listen(4100)' & query() { curl -s -D - -o /dev/null -X POST http://127.0.0.1:8080/query -H 'content-type: application/json' -d "{\"query\": \"$1\"}" | tr -d '\r' | grep -E '^HTTP|^agentsafe-(decision|state|execution):'; }; npx -y @decionis/agentsafe@1 --version >/dev/null 2>&1; clear`
Enter
Sleep 8s
Show

Sleep 500ms
Type "npx -y @decionis/agentsafe@1 policy init --preset coding"
Enter
Sleep 4s
Type "npx -y @decionis/agentsafe@1 policy sign policy.yaml"
Enter
Sleep 5s
Type "npx -y @decionis/agentsafe@1 proxy --upstream http://localhost:4100 --mode enforcement --policy-bundle policy.jws --trust-jwks policy.jwks.json > gateway.log 2>&1 &"
Enter
Sleep 6s
Type `query "SELECT count(*) FROM users"`
Enter
Sleep 2s
Type `query "DROP TABLE users"`
Enter
Sleep 9s
