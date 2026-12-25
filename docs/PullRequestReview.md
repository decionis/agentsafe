# Pull request review

The same GitHub App that [opens pull requests](./PullRequestBot.md) reviews every
pull request it did not open: an outside contributor's, Dependabot's or a
maintainer's. Each new commit gets one review, posted as a comment. It never
approves and never requests changes, so it cannot stand in for the CODEOWNER
approval `master` requires; a maintainer still reviews and decides.

When the code review ran on the whole change and found no **Security**,
**Required** or **Open** item, and no repository check needs fixing, the review
is one line: "Good job! Nothing to fix." It has no mark, no intro, no notes and
no suggestions. Images and other files with no text diff do not count against
this; a text file left out for size, or an answer cut off at its limit, does.

Every other review starts with one line a maintainer can scan in the list of
comments:

- 🔴 **Security risk** when the review has a **Security** section: the change
  could open a breach or appears built to slip something in. It outranks every
  other mark;
- ⚠️ **Needs attention** when the review has a **Required** or an **Open**
  section, or a repository check needs fixing.

When the code review could not run, or ran on part of the change, only the
repository checks decide: a check that needs fixing still shows ⚠️, and
otherwise there is no mark. The mark is a
signal for the maintainer; the review still approves and blocks nothing.

The first review of a pull request is short (under 120 words, one sentence per
bullet), clear and encouraging, the way a maintainer would write it:

- a line saying it is an automated first look that approves and blocks nothing,
  then one short sentence of thanks that names something the change does well (a
  neutral sentence about what it sets out to do when there is a Security
  finding);
- **Security**: a change that leaks a secret or key, weakens or bypasses a
  gate, check or verification, widens permissions or a token's scope, runs
  untrusted code where secrets are reachable, fetches and runs remote code,
  hides behaviour in encoded or obfuscated content, sends data somewhere it
  does not declare, or carries text written to steer the reviewer or another
  AI tool. Each finding gives the file and line and says what the code would
  do, not what the author meant. An ordinary bug or hardening idea stays under
  Required or Optional;
- **Required**: only what must change before it can merge, each with the file
  and line;
- **Open**: at most two things a maintainer has to confirm before merging that
  neither the diff, the rules nor CI can settle, such as a checksum computed
  outside the reference implementation, each with what would settle it. A check
  CI runs, a request to prove a documentation statement the diff does not
  contradict, a step to take after merging, or a question about who opened or
  generated the pull request is not one;
- **Optional**: at most three suggestions;
- **Repository checks**: the rules below that need attention, or "All pass".

A review of a later commit is a follow-up, under 80 words and focused. Claude gets the
bot's latest review, and the follow-up:

- has no courtesy line and no thanks, and starts at the first section with
  something in it;
- keeps **Security** until a commit removes what it found;
- has **Required** for what this commit still has to fix, from the last review
  or new;
- keeps **Open** for what is still unsettled, from the last review or new;
- has **Optional** only for new suggestions, never one already made;
- repeats a repository check only while it still needs fixing, and a note only
  if the last review did not give it;
- is "Good job! Nothing to fix." when there is nothing else.

## What it checks

`scripts/ReviewPullRequest.mjs` reads the pull request's metadata and diff from
the API and checks the rules it can see there:

| Check                                                                                    | Where the rule is                            |
| ---------------------------------------------------------------------------------------- | -------------------------------------------- |
| Every commit, except a merge, has a `Signed-off-by` matching its Git author              | CONTRIBUTING, "DCO sign-off and review"      |
| A new fixture-bearing file has an entry in `fixtures/manifest.json`                      | `pnpm fixture:check`                         |
| A change under `spec/<name>/v<n>/` comes with an entry in that version's `CHANGELOG.md`  | each specification's "Changes" section       |
| Source changes come with test changes                                                    | CONTRIBUTING: negative tests at the boundary |
| Workflows, scripts or packaging change: a maintainer reads them before approving CI runs | the workflow approval for forks              |
| Dependencies change: a maintainer checks what each adds and its licence                  | CONTRIBUTING: dependency and license impact  |
| A Markdown-only change takes the documentation path                                      | CONTRIBUTING, "Documentation-only changes"   |
| CI for a fork waits for a maintainer's approval                                          | GitHub's first-time contributor approval     |

Then Claude reviews the diff against `AGENTS.md` and `CONTRIBUTING.md`, on
Decionis's Azure AI Foundry resource (Claude Opus 5.5 by default). A diff over
about 400,000 characters is reviewed up to that point, and the review names the
files it left out. If the code review is not configured, is declined or fails,
the checklist is still posted with a line saying so.

## Why it is safe to run on a fork

`.github/workflows/PullRequestReview.yml` runs on `pull_request_target`, so it
runs the workflow and the script as they are on `master`, with the secrets, also
for a fork. It never checks out or runs the pull request's code. The diff, title,
description and commit messages reach Claude as untrusted text: the prompt says
so, and Claude has no tools, so the most a hostile pull request can do is change
the words of its own review. A pull request that edits the workflow or the script
changes nothing until a maintainer merges it.

The installation token is narrowed to Actions read (to see CI waiting for
approval), Contents read and Pull requests write. The script posts only `COMMENT`
reviews, and a test holds it to that.

The bot skips its own pull requests by comparing the author with its login, which
the workflow reads from the token (`<app slug>[bot]`), so renaming the App does
not make it review itself.

## Configuration

```sh
gh variable set AZURE_FOUNDRY_ENDPOINT --repo decionis/agentsafe \
  --body "https://<resource>.services.ai.azure.com"
gh secret set AZURE_OPENAI_API_KEY --repo decionis/agentsafe
gh variable set PR_REVIEW_ENABLED --repo decionis/agentsafe --body "true"
```

These are the names Decionis's API uses for the same Azure resource; its key
authenticates the Foundry Anthropic endpoint. `PR_REVIEW_DEPLOYMENT` names the
Claude deployment when it is not `claude-opus-5-5`, and
`PR_REVIEW_FALLBACK_DEPLOYMENT`, when set, reviews a change the first deployment
declines. Without the endpoint or the key, only the checklist runs.

A review costs what its tokens cost on the Azure resource, at most about 100,000
input tokens. A push to an open pull request cancels a review still running for
it, and a commit already reviewed is not reviewed again.

GitHub restricts the secrets a workflow gets when Dependabot triggers it. If
Dependabot's pull requests get no review, add `PR_BOT_PRIVATE_KEY` and
`AZURE_OPENAI_API_KEY` as Dependabot secrets as well.
