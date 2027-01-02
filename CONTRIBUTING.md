# Contributing to ACS

We're building trustworthy AI agents together. Your contributions make the future of agent observability and control possible.

**Before spending lots of time on something, ask for feedback on your idea first!**

Search existing issues and pull requests to avoid duplicating efforts.

## Current Priority Scope

Reviewed at each milestone. Current window: the open milestones on the [milestones page](https://github.com/GenAI-Security-Project/agent-control-standard/milestones). Next review December 9, 2026.

The project has one committed outcome:

> A runnable Guardian Agent reference implementation, benchmarked for interoperability
> against Microsoft Agent Governance Toolkit, in the hands of external evaluators within
> ninety days of the September 10, 2026 kick-off. Everything else either feeds that
> outcome or gets deferred.

Every issue and every pull request is accepted against that sentence. This section is the
only place that scope is stated, so if something here disagrees with a form, a template,
or a comment, this wins.

**In focus.** Work that feeds the runnable Guardian, the interoperability benchmark, or
the conformance evidence that makes either credible:

- The Claude Code, Cursor, and NVIDIA NAT adapters in `adapters/`
- The AGT reference implementation in `reference-implementations/agt/`
- Ports of that reference implementation to other runtimes: the Go Guardian in `reference-implementations/agt-go/`, and Python, Rust, or Codex
- Production-hardening it, including span batching and OpenTelemetry collection
- Bringing the specification text in line with the default-deny decision ([D-036](https://owasp-genai-acs.org/docs/decisions/#d-036-default-the-failure-posture-to-deny))
- Conformance claims against the [ACS-Core claim template](docs/spec/conformance-claim-template.md)
- A requirement-by-requirement ledger and behavioral tests for ACS-Core
- Closing the Cursor adapter's file-read gap
- Conformance and dogfooding reports that document where ACS fails in practice
- The public site, when a change helps an evaluator find, install, or run the Guardian
- The AgBOM workstream's mapping of AgBOM fields to CycloneDX 2.0, and the tools that check that mapping ([D-044](https://owasp-genai-acs.org/docs/decisions/#d-044-manage-agbom-as-an-acs-sub-stream-and-map-it-to-cyclonedx-first))

**Deferred to v0.2.0.** Real work, tracked, landing in a later release: async and composition,
streaming, batching semantics, recursive ask, quorum, multi-tenant isolation, the Cedar
binding, and AgBOM federation across A2A peers. Negative conformance vectors sit here
too.

One distinction, because it will otherwise get argued in a pull request. *Batching
semantics in the specification* is deferred. *Batching in the reference implementation*
is in focus, because it is exactly the production-hardening the project asked for. The
two share a word and nothing else.

**Out of scope.** What ACS leaves to deployments by design: the policy engine, the
signature algorithm, the transport, the authentication mechanism, and the policy content.
The specification is opinionated on the contract and permissive on the implementation.
That is a position, not a gap waiting to be filled.

A proposal that is deferred or out of scope is still worth filing. It gets a label and a
tracking issue rather than a close, because a finding the project cannot act on this
quarter is not a finding without value.

## How work gets accepted

Anyone may open an issue. Only an issue carrying `status:accepted` enters the backlog.

A pull request that changes behavior, alters normative text, or adds code references an
issue labeled `status:accepted` that a lead assigned to its author before the pull request
opened or reopened. An editorial correction does not: a typo, a grammar fix, a
broken link, or a formatting repair that leaves the meaning untouched needs no issue.
[Start From an Assigned Issue](./CODE_OF_CONDUCT.md#start-from-an-assigned-issue) in the
Code of Conduct owns this rule.

In the pull request's issue section, write `Closes`, `Fixes`, or `Resolves` before an issue
the change completes, and `Part of`, `Refs`, or `Contributes to` before one it only
advances, because the roadmap counts a closed issue as delivered.

A pull request opened before a lead assigned the work gets closed, with an invitation to
reopen once a lead assigns it. A bot adds `status:needs-triage` and one comment unless you
are a lead in [GOVERNANCE.md](./GOVERNANCE.md), a lead assigned you to an issue the pull
request references, or a lead has reviewed it. Start from an issue labeled `help wanted`,
and ask a lead to assign it to you, if you want work that is already accepted.

The Code of Conduct also limits how much you hold open at once, in
[Keep Your Queue Small](./CODE_OF_CONDUCT.md#keep-your-queue-small), and when you approve
or request changes, in
[Review When Asked, and Show Your Work](./CODE_OF_CONDUCT.md#review-when-asked-and-show-your-work).

We try to reply to new issues within about a week.

[Triage authority](./GOVERNANCE.md#triage-authority) in GOVERNANCE.md says who applies
`scope:`, `priority:`, `workstream:`, and `status:accepted`. No issue form can apply them,
which is what makes the rule hold rather than depend on everyone remembering it.

## Code of Conduct

This project follows our [Code of Conduct](./CODE_OF_CONDUCT.md). By participating, you agree to
uphold it.

It has two parts. Part 1 covers how we treat each other.
[Part 2](./CODE_OF_CONDUCT.md#part-2-how-work-enters-the-repository) covers how work enters the
repository: start from an assigned issue, keep your queue small, review when asked, and answer
for everything your account posts. Leads close work that falls outside it.

## How to Contribute

**Ideas**: Join issue discussions or start new ones. Your voice shapes ACS direction.

**Writing**: Expand documentation with your expertise. Clear explanations help everyone.

**Copy Editing**: Fix typos, clarify language, improve quality. Every word matters. Follow our [styling guide](./STYLE.md).

**Code**: Implement specifications, build tools, create examples.

**Standards**: Help Improve ACS, extend CycloneDX, SPDX, SWID for agent components.

## Local Development

```bash
uv pip install -e .          # install dependencies
uv run mkdocs serve          # preview docs at http://localhost:8000
uv run mkdocs build          # build static docs
uv run pytest -v             # run the guards (same command CI runs)
```

The guards in `tests/` check things the build itself will not catch, including spec heading structure, published schema URIs, and the third-party asset rules for the site. They run in the `test` job of `deploy-pages.yml`, and the build job depends on them, so a failing guard blocks the deploy rather than shipping a broken page.

Put new guards in `tests/`. Collection is scoped there by `testpaths` in `pyproject.toml`, so a test written anywhere else never runs in CI and will pass review looking like coverage it does not provide. A suite that needs dependencies outside `uv.lock` belongs in its own workflow with its own environment, because the deploy gate installs only what the lockfile carries.

For changes under `adapters/` (the reference adapters, example Guardian, and their test suites), run the adapter conformance gate before opening a PR — it lives in its own workflow (`.github/workflows/adapter_tests.yml`) with its own environment, per the rule above:

```bash
cd adapters                                         # its own uv project and lockfile
uv sync --locked --extra nat --group test
uv run python run_conformance.py claude codex cursor nat  # shared checks + those adapter suites
```

Without the NAT runtime, sync without `--extra nat` and leave `nat` off the command. The command reports passes, skips, and failures separately, and fails on any failure or unexpected skip. See `adapters/README.md` for what the suite proves and its scope.

`run_conformance.py` is not every adapter check. The same workflow also runs the example Guardian's suite (OPA backend, decision signing, `acs-verify`), the import-boundary check, the ML-DSA-65 and Go interop check, and the gateway's own suite, and it builds the package and checks the installed wheel outside the repository (`adapters/scripts/check_wheel.py`). Run the ones that cover your change:

```bash
cd adapters
uv run pytest tests/guardian -q                     # the example Guardian, OPA, signing, acs-verify
uv run lint-imports                                 # integrations -> client -> core
cd gateway && uv sync --locked && uv run pytest -v  # the gateway, its own uv project
```

The interop check needs the `pqc` extra and Go 1.27 or later. `adapters/README.md` lists the full set under "Run the checks".

For changes under `reference-implementations/`, each Guardian has its own toolchain and its own workflow:

```bash
cd reference-implementations/agt-go   # the Go Guardian
make setup                            # once: builds AGT's runtime library, fetches the pinned OPA
make check                            # the full quality gate, the shared conformance harness included

cd reference-implementations/agt      # the TypeScript Guardian
bun install --frozen-lockfile
bun test
```

The [Go Guardian README](./reference-implementations/agt-go/README.md) and the [TypeScript Guardian README](./reference-implementations/agt/README.md) list the toolchain versions each one needs.

For prose contributions, follow the [editorial style guide](./STYLE.md). For schema contributions, validate `specification/v0.1.0/acs_schema.json` against the JSON Schema spec before submitting.

All submissions go through GitHub pull request review. See [GitHub's PR guide](https://docs.github.com/en/pull-requests) if you're new to the workflow.

## Development Process

1. **Get the issue assigned to you** by a lead. Editorial fixes skip this step
2. **Fork the repository** and clone your fork
3. **Branch from `integration`.** Use `spec/`, `refimpl/`, `fix/`, or `docs/` followed by
   a short description
4. **Make your changes** following the style guide
5. **Sync with `integration` and run the guards** before you open anything. `uv run
   pytest -v` and `uv run mkdocs build --strict` both have to pass on your machine
6. **Sign your commits** with `git commit -s` (required by the DCO below). See
   [How to sign your commits](#how-to-sign-your-commits)
7. **Open a pull request against `integration`**
8. **Address review feedback** to land your change

A new page needs a titled `nav` entry in `mkdocs.yml`. A page outside `nav` and outside
the declared prefixes fails the guards, which the deploy runs before it builds.

Every pull request targets `integration`, documentation included, except 0.2 specification
work, which goes to `release/0.2` (below). `integration` is the default branch, so a pull request opened from the GitHub interface already targets it.
`main` publishes the site and all 44 schema `$id` URIs on merge, so it takes promotions
only, and a guard rejects anything else:

- A full promotion merges all of `integration` into `main`. A project lead opens it with
  the command the roadmap health issue prints, from their own machine, because the
  organization does not let a workflow open a pull request. The guard passes
  it only when `main` would equal `integration` afterwards. If it conflicts, or the guard
  says `main` differs, the lead runs `uv run python tools/promote_pr.py --full` instead. That
  builds `promote/full-<sha>`, which is `integration` with `main` merged in so that
  `integration` wins every difference.
- A single pull request promotion publishes one merged pull request before the next full
  promotion. A project lead runs `uv run python tools/promote_pr.py <number>`, which cuts
  `promote/pr-<number>` from `main`, copies the `integration` version of every file that
  pull request changed, and opens a pull request into `main`. The guard passes it only
  when every path it changes matches `integration` exactly, so `main` never holds anything
  `integration` lacks. When a later pull request edited the same file, its change
  publishes too, and the promotion's description names it. Release files
  (`version.txt`, `pyproject.toml`, `uv.lock`) and `.gitattributes`, `.gitmodules`, and
  `.lfsconfig` publish only through a full promotion. The roadmap counts the promoted
  work's issues as delivered at the next full promotion.

Every promotion merges with a merge commit. Whoever pushed its branch last cannot approve
it, so a different code owner of the changed paths does. The guard re-runs on its own when
`main` or `integration` moves. If its last run predates the latest change to either one,
re-run it before you merge, or close and reopen the pull request when GitHub no longer
offers a re-run. To take something off the site,
revert it on `integration` and promote the revert the same way. A full promotion also
restores anything a single promotion published that `integration` has since reverted.

Specification work for 0.2 goes to `release/0.2` instead
([D-052](https://owasp-genai-acs.org/docs/decisions/#d-052-land-02-specification-work-on-release02)). Target it
when your pull request changes normative text under `docs/spec/`, a schema under
`specification/`, or a conformance requirement, or when its issue is in the v0.2.0
milestone. Branch from `release/0.2`, sync with it, and open the pull request against it.
Code that carries out a specification change on `release/0.2` goes there with it. Other fixes
to shipped code and documentation stay on `integration`.

For changes to the schemas under `specification/`, the hook set, or the event catalog, open a
[Discussion](https://github.com/GenAI-Security-Project/agent-control-standard/discussions)
before submitting a PR. These affect downstream implementers and warrant a longer
conversation.

## How to sign your commits

Every commit in a pull request needs a sign-off, and the `dco` check fails the pull
request if one is missing. A sign-off is a `Signed-off-by:` line in the commit message,
where you state you have the right to submit the work under the
[DCO](#developers-certificate-of-origin-11). It is not a GPG or SSH signature, so you need
no keys.

### Set your name and email

Run these once on your computer. Git uses them to write the sign-off, and they become
public in the commit history.

```bash
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
git config user.name
```

The last command prints your name, so you can check it.

### Sign a new commit

```bash
git commit -s -m "Your message"
```

### Fix commits you already pushed

Run these from your pull request branch. The first command connects your copy to the
project, so skip it if Git says `upstream` already exists.

```bash
git remote add upstream https://github.com/GenAI-Security-Project/agent-control-standard.git
git fetch upstream
git rebase --signoff upstream/integration
git push --force-with-lease
```

The rebase adds the line to each commit and moves your branch onto the latest
`integration`. Merge commits on your branch go away, and that is fine. If Git says your branch has no
upstream branch, run `git push --force-with-lease origin HEAD`.

A rebase may stop on a conflict, which means you and the project changed the same lines.
Open each file Git lists and fix those lines. Then run `git add <file>` and
`git rebase --continue`, and repeat until the rebase finishes. To stop and go back to
where you started, run `git rebase --abort`.

### Sign automatically from now on

```bash
git config --global alias.cs 'commit -s'
git cs -m "Your message"
```

In VS Code, turn on the `Git: Always Sign Off` setting (`git.alwaysSignOff`).

Commits you make on the GitHub website get a sign-off for you, because this repository
requires it.

### Check that it worked

```bash
git log -1 --format=%B
```

The output is your last commit message, and it should end with
`Signed-off-by: Your Name <you@example.com>`. To check every commit on your branch, run
`git log --format=%B upstream/integration..HEAD`.

## Authorship and AI assistance

Commits land under human authorship. The DCO below is a certification about the origin of
code, and only a person can make one, so every commit carries a `Signed-off-by` line
naming a human who takes responsibility for what the commit contains. That requirement
does not move.

The rest of the trailers are your call. Many contributors here write with AI assistance.
If you want to record that with a `Co-Authored-By` trailer naming the tool, keep it. If
you would rather not, leave it off. Maintainers will not add one and will not remove one,
and its presence has no effect on how a change is reviewed.

A trailer naming a model certifies nothing and moves no responsibility. The human on the
`Signed-off-by` line answers for the change either way. Some employers require their
people to disclose AI assistance, and a visible trailer is the simplest way to satisfy
that. ACS is also a standard about agent provenance, and a project built on the premise
that you should be able to see what an agent did has no business erasing the record of
what an agent did to its own commits.

## What We Need

Start with [issues labeled `help wanted`](https://github.com/GenAI-Security-Project/agent-control-standard/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
Every one of them is already accepted. Ask a lead to assign one to you before you start.

The highest-value contribution right now is running ACS against a real harness and
documenting where it fails. Install the reference implementation, wire it to a coding
agent, and file a conformance report when the behavior and the specification disagree.
That is worth more to this project than a patch nobody asked for.

## Release Process

Project maintainers handle formal releases. Focus on contributing great features and fixes.

A release is tagged automatically. When a change to `version.txt` reaches `main`, the
`Tag release` workflow tags that commit `v<version>`. It refuses when `version.txt`,
`pyproject.toml`, and `uv.lock` disagree, so a mismatched release fails loudly instead of
shipping.

The release version also lives in four more files that the workflow does not check:
`adapters/pyproject.toml`, `adapters/uv.lock`, `adapters/gateway/pyproject.toml`, and
`adapters/gateway/uv.lock`. A release changes all seven together, so check the four by hand.

## Reporting Security Issues

**Do not file public issues for security vulnerabilities.** Use GitHub's [private vulnerability reporting](https://github.com/GenAI-Security-Project/agent-control-standard/security/advisories/new) to disclose privately. [SECURITY.md](./SECURITY.md) says how quickly we aim to respond, and we coordinate a fix and disclosure timeline with you.

## Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

- (a) The contribution was created in whole or in part by me and I have the right to
  submit it under the open source license indicated in the file; or

- (b) The contribution is based upon previous work that, to the best of my knowledge, is
  covered under an appropriate open source license and I have the right under that license
  to submit that work with modifications, whether created in whole or in part by me, under
  the same open source license (unless I am permitted to submit under a different
  license), as indicated in the file; or

- (c) The contribution was provided directly to me by some other person who certified
  (a), (b) or (c) and I have not modified it.

- (d) I understand and agree that this project and the contribution are public and that a
  record of the contribution (including all personal information I submit with it,
  including my sign-off) is maintained indefinitely and may be redistributed consistent
  with this project or the open source license(s) involved.

By contributing, you agree that your contributions will be licensed under the license that governs the file you touch. Code and schemas fall under the [Apache License 2.0](./LICENSE). Documentation falls under [CC BY-SA 4.0](./LICENSE-DOCS). See [LICENSING.md](./LICENSING.md) for the scope map.

This guide is based on [github-contributing](https://raw.githubusercontent.com/standard/.github/refs/heads/master/CONTRIBUTING.md).

## Community

- **[GitHub Discussions](https://github.com/GenAI-Security-Project/agent-control-standard/discussions)**: Ask questions, share ideas
- **[Issues](https://github.com/GenAI-Security-Project/agent-control-standard/issues)**: Report bugs, request features

We're building the future of AI agent observability and control. Join us.
