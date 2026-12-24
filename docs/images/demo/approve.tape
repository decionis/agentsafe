# A hold your own policy raised, approved in the terminal: a DELETE with a WHERE, held by the
# coding preset, runs once on approval, and a second approval is refused. Real output of the
# published runtime only.
#
# Render from the repository root after a release that ships `policy init --preset` (not 1.3.0):
#
#   vhs docs/images/demo/approve.tape
#
# The hidden setup only prepares the scene: an empty directory with AGENTSAFE_HOME inside it, a
# stand-in upstream on port 4100 that answers "ok", job-control messages off, and the steps of
# localpolicy.tape run quietly: `policy init --preset coding`, `policy sign policy.yaml`, and
#   agentsafe proxy --upstream http://localhost:4100 --mode enforcement \
#     --policy-bundle policy.jws --trust-jwks policy.jwks.json
# in the background, its output to gateway.log.

Output docs/images/demo/approve.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 420
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 15

Hide
Type `export PS1='$ '; set +m; d=$(mktemp -d /tmp/agentsafe.XXXXXX); cd "$d"; export AGENTSAFE_HOME="$d/home"; node -e 'require("http").createServer((q, s) => s.end("ok\n")).listen(4100)' & npx -y @decionis/agentsafe@1 policy init --preset coding >/dev/null && npx -y @decionis/agentsafe@1 policy sign policy.yaml >/dev/null && (npx -y @decionis/agentsafe@1 proxy --upstream http://localhost:4100 --mode enforcement --policy-bundle policy.jws --trust-jwks policy.jwks.json > gateway.log 2>&1 &); sleep 6; clear`
Enter
Sleep 12s
Show

Sleep 500ms
Type `curl -s -X POST http://127.0.0.1:8080/query -H 'content-type: application/json' -d "{\"query\": \"DELETE FROM users WHERE last_login < '2024-01-01'\"}" | tee hold.json | jq '{verdict, execution, hold_id}'`
Enter
Sleep 3s
Type `npx -y @decionis/agentsafe@1 approve "$(jq -r .hold_id hold.json)" --as reviewer`
Enter
Sleep 4s
Type `npx -y @decionis/agentsafe@1 approve "$(jq -r .hold_id hold.json)" --as reviewer`
Enter
Sleep 8s
