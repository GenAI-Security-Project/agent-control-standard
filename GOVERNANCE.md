# Governance

ACS is an OWASP project. This file records who leads the work, which workstream owns which surface, and how leadership changes.

## Project leads

| Role | Name |
| --- | --- |
| Project Lead | Kyriakos Lambros (Rock) ([@rocklambros](https://github.com/rocklambros)) |
| Project Lead | Ariel Fogel ([@afogel](https://github.com/afogel)) |
| Project Lead | Bar Kaduri ([@bar-capsule](https://github.com/bar-capsule)) |

## Workstream leads

Each workstream owns a slice of the standard and runs its own review. Two leads per
workstream keeps decisions moving when one is unavailable.

AgBOM, Reference Implementation, Documentation, and Testing and Validation run with one lead
each so far. The work in each continues, but it carries a single point of failure until somebody
takes the second seat.

Testing and Validation builds and runs the conformance suite in this repository: the
requirement ledger and behavioral tests in
[#33](https://github.com/GenAI-Security-Project/agent-control-standard/issues/33), the
negative vectors for v0.2.0 in
[#53](https://github.com/GenAI-Security-Project/agent-control-standard/issues/53), the CI job
that runs them against the reference Guardian, and the public registry of conformance
results once the suite exists. The Spec workstream still decides what conformant means and
versions the suite with each spec release, and whoever reviews a change still checks it
against the conformance requirements it touches.

The workstream was dropped on October 5, 2026
([#218](https://github.com/GenAI-Security-Project/agent-control-standard/pull/218)) and
returns because v0.1.0 shipped with no conformance suite, no registry, and no steward
([#19](https://github.com/GenAI-Security-Project/agent-control-standard/issues/19)); the
suite needs a named owner. A registry entry names the spec release it was measured against
by version and commit, the runner, and the operator who ran it, and the Spec workstream
signs off on the entry. Without those three, entries from different submitters are not
comparable. The verdict-evidence predicate in
[#297](https://github.com/GenAI-Security-Project/agent-control-standard/pull/297) is the
intended carrier for them.

| Workstream | Leads |
| --- | --- |
| AgBOM | Helen Oakley ([@e2hln](https://github.com/e2hln)) |
| Coding Agents | Almog Langleben ([@almogbhl](https://github.com/almogbhl)), Stefano Amorelli ([@stefanoamorelli](https://github.com/stefanoamorelli)) |
| Development (SDK) | Kyriakos Lambros (Rock) ([@rocklambros](https://github.com/rocklambros)), Fred Wilmot ([@fewdisc](https://github.com/fewdisc)) |
| Documentation | Lance Dye ([@Lrd0036](https://github.com/Lrd0036)) |
| Identity | Eva Benn ([@evabenn](https://github.com/evabenn)), Richard Bird ([@RbBuiltWrong](https://github.com/RbBuiltWrong)) |
| Outreach | Eva Benn ([@evabenn](https://github.com/evabenn)), Aruneesh Salhotra ([@aruneeshsalhotra](https://github.com/aruneeshsalhotra)) |
| Reference Implementation | Evgeniy Kokuykin ([@artmaro](https://github.com/artmaro)) |
| Spec | Bar Kaduri ([@bar-capsule](https://github.com/bar-capsule)), Ariel Fogel ([@afogel](https://github.com/afogel)) |
| Testing and Validation | Sankalp Gilda ([@astrogilda](https://github.com/astrogilda)) |

Eva Benn, Richard Bird, Aruneesh Salhotra, and Sankalp Gilda hold no write access, so a
project lead assigns, labels, and owns review for Identity, Outreach, and Testing and
Validation until write access exists, which includes the labels on conformance-area issues
that Triage authority below gives a workstream lead. The lead's code owner entry is added
in the pull request that grants write access.

## Triage authority

Workstream leads and the project leads apply the decision labels `scope:`, `priority:`, and
`workstream:`. No issue form can apply one.

Anyone holding the repository's `triage` role or higher accepts an issue, either by
applying `status:accepted` or by setting a milestone. The roadmap sync applies
`status:accepted` to a milestoned issue, so the two mean the same thing.

A workstream lead or a project lead may assign a volunteer or contributor to triage
alongside them. An assigned volunteer applies any label, decision labels included, and the
lead who assigned them reviews those calls and owns them. A project lead grants them the
repository's `triage` role and write access to the
[project board](https://github.com/orgs/GenAI-Security-Project/projects/9), and lists them
under Triage volunteers below.

An issue counts as delivered when the commit that closed it is on `main`, which happens at a
full promotion. A single pull request promotion publishes the content sooner and does not
count, because it copies files rather than commits. A close with no
pull request or commit behind it counts as delivered only when a project lead made it.
Anyone else's such close waits for a project lead to confirm it.

Minimum triage on a new issue is two labels, `scope:` and `status:`. `priority:` and
`workstream:` are enrichment applied to accepted work. Requiring four decisions per issue
is how a taxonomy stops getting used in month two.

`priority:P0` is reserved for work on the serial chain the Strategic Adoption Plan names:
the mandatory floor decision, the adapters, the installable Guardian, and the
interoperability benchmark. It does not mean important.

Issues get triaged as they come in. A project lead opens each promotion from `integration`
to `main`, full or for a single pull request, and it merges with a merge commit. Whoever
pushed a promotion's branch last cannot approve it, so a different code owner of the
changed paths does.

The pinned "Roadmap health" issue, rewritten nightly by the roadmap sweep, lists what
needs attention.

Repository admins can bypass the rulesets on `main`, `integration`, and `release/*`. The
health issue reports every bypassed merge and every direct push.

## Triage volunteers

A project lead adds a row when a volunteer accepts the `triage` role, and removes it when
they step back.

| Volunteer | Assigned by |
| --- | --- |
| Victor Hernandez ([@victorm-hernandez](https://github.com/victorm-hernandez)) | Kyriakos Lambros (Rock) |

## Origins

Michael Bargury ([@mbrg](https://github.com/mbrg)) and Ory Segal ([@oorryy](https://github.com/oorryy)) created ACS. Both remain project leaders.

## Why this roster and project.owasp.yaml differ

`project.owasp.yaml` feeds the OWASP Nest project index. Its schema caps `leaders` at five entries and gives each person a name, an email, a GitHub handle, and a Slack handle. No field carries a role, a workstream, or a founding credit.

That file therefore names five people: the three project leads and the two creators, which fills the cap. This file is the authoritative roster.

## How leadership changes

Existing leads propose additions and removals. The project leads confirm the change, then one of them opens a pull request that updates this file and `.github/CODEOWNERS` together. When the change touches a project lead or a creator, the same pull request updates `project.owasp.yaml`, since those are the only people it names.

The CODEOWNERS update is not optional. A lead who loses write access stops being a valid owner, and GitHub fails the entry silently rather than flagging it.

## Related

- [CONTRIBUTING.md](./CONTRIBUTING.md) covers how to get involved.
- [CONTRIBUTORS.md](./CONTRIBUTORS.md) credits contribution, not role.
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) applies to everyone here, leads included.
